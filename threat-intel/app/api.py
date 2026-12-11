"""FastAPI REST API, background worker loop, and built-in Triage Web Console.

Run locally:
    uvicorn app.api:app --reload --port 8001
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app.config import Settings
from app.db import Database
from app.enricher import ThreatIntelService
from app.feeds import is_valid_cidr, is_valid_domain, is_valid_ip

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


class CreateIOCRequest(BaseModel):
    indicator: str = Field(..., min_length=3, max_length=255)
    indicator_type: Literal["ip", "cidr", "domain"]
    threat_type: str = Field(..., min_length=2, max_length=64)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    confidence: int = Field(default=90, ge=0, le=100)
    source: str = Field(default="custom_lab_ioc", min_length=2, max_length=64)
    mitre_attack: str | None = Field(default="T1071", max_length=32)
    description: str = Field(..., min_length=5, max_length=1000)


class CreateNoteRequest(BaseModel):
    author: str = Field(default="Fathur (TI Analyst)", min_length=2, max_length=80)
    verdict: Literal["NEEDS_INVESTIGATION", "TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN"]
    note: str = Field(..., min_length=5, max_length=2000)
    recommended_action: str | None = Field(default=None, max_length=1000)
    triage_status: Literal[
        "OPEN", "INVESTIGATING", "TRUE_POSITIVE", "FALSE_POSITIVE", "RESOLVED"
    ] | None = None


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    db = Database(cfg.database_url)
    service = ThreatIntelService(db=db, settings=cfg)

    async def _worker_loop() -> None:
        sync_counter = 0
        sync_every_cycles = max(1, (cfg.sync_interval_minutes * 60) // max(1, cfg.scan_interval_seconds))
        while True:
            try:
                stats = await asyncio.to_thread(service.run_cycle)
                if stats["alerts_enriched"] or stats["alerts_created"]:
                    logger.info("TI cycle complete: %s", stats)
                sync_counter += 1
                if sync_counter >= sync_every_cycles:
                    sync_counter = 0
                    await asyncio.to_thread(service.sync_feeds)
            except Exception as exc:  # noqa: BLE001
                logger.exception("Error inside background TI worker: %s", exc)
            await asyncio.sleep(cfg.scan_interval_seconds)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        logger.info("Initializing Threat Intelligence service (backend=%s)", db.backend)
        await asyncio.to_thread(service.initialize, True)
        worker_task = None
        if cfg.enable_background_worker:
            worker_task = asyncio.create_task(_worker_loop())
        try:
            yield
        finally:
            if worker_task:
                worker_task.cancel()
                try:
                    await worker_task
                except asyncio.CancelledError:
                    pass

    app = FastAPI(
        title="Network Flow Watch — Threat Intelligence & Triage API",
        description="Modul Threat Intelligence Analyst (Fathur) untuk Idea 7: Network Flow Watch.",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.service = service

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def triage_console() -> str:
        if STATIC_INDEX.exists():
            return STATIC_INDEX.read_text(encoding="utf-8")
        return "<h1>Threat Intelligence API Running</h1><p>Visit <a href='/docs'>/docs</a>.</p>"

    @app.get("/health")
    def health() -> dict[str, Any]:
        stats = db.get_ti_stats()
        return {
            "status": "ok",
            "backend": db.backend,
            "active_iocs": stats["total_active_iocs"],
        }

    @app.get("/api/ti/stats")
    def get_ti_stats() -> dict[str, Any]:
        return db.get_ti_stats()

    @app.get("/api/ti/lookup")
    def lookup_indicator(
        ip: str | None = Query(default=None, description="IPv4/IPv6 address to check"),
        domain: str | None = Query(default=None, description="Domain or FQDN to check"),
    ) -> dict[str, Any]:
        if not ip and not domain:
            raise HTTPException(
                status_code=400, detail="Minimal parameter `ip` atau `domain` harus diisi."
            )
        return service.lookup(ip=ip, domain=domain)

    @app.post("/api/ti/iocs", status_code=201)
    def create_ioc(req: CreateIOCRequest) -> dict[str, Any]:
        if req.indicator_type == "ip" and not is_valid_ip(req.indicator):
            raise HTTPException(status_code=422, detail="Format IP tidak valid.")
        if req.indicator_type == "cidr" and not is_valid_cidr(req.indicator):
            raise HTTPException(status_code=422, detail="Format CIDR tidak valid (contoh: 203.0.113.0/24).")
        if req.indicator_type == "domain" and not is_valid_domain(req.indicator):
            raise HTTPException(status_code=422, detail="Format domain tidak valid.")
        saved = service.add_custom_ioc(req.model_dump())
        return {"status": "saved", "ioc": saved}

    @app.post("/api/ti/sync")
    def trigger_sync(include_public: bool = Query(default=True)) -> dict[str, Any]:
        result = service.sync_feeds(include_public=include_public)
        return {"status": "synced", **result}

    @app.post("/api/scan/run")
    def trigger_scan() -> dict[str, Any]:
        result = service.run_cycle()
        return {"status": "completed", **result}

    @app.get("/api/alerts")
    def get_alerts(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        alerts = service.list_alerts(limit=limit)
        return {"count": len(alerts), "alerts": alerts}

    @app.post("/api/alerts/{alert_id}/notes", status_code=201)
    def add_alert_note(alert_id: int, req: CreateNoteRequest) -> dict[str, Any]:
        try:
            saved = service.add_manual_note(
                alert_id=alert_id,
                author=req.author,
                verdict=req.verdict,
                note=req.note,
                recommended_action=req.recommended_action,
                triage_status=req.triage_status,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"status": "note_added", "note": saved}

    return app


app = create_app()
