"""Lightweight dual-backend database adapter (PostgreSQL for Azure/Docker, SQLite for local dev/tests).

All SQL queries in this service use `?` placeholders; when connected to PostgreSQL,
placeholders are safely translated to `%s` for psycopg2 parameterized execution.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Sequence


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


SQLITE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS known_assets (
    ip_address      TEXT PRIMARY KEY,
    hostname        TEXT NOT NULL,
    mac_address     TEXT,
    zone            TEXT NOT NULL,
    role            TEXT,
    is_authorized   INTEGER NOT NULL DEFAULT 1,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flows (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              TEXT NOT NULL,
    uid             TEXT UNIQUE,
    src_ip          TEXT NOT NULL,
    src_port        INTEGER,
    src_zone        TEXT NOT NULL DEFAULT 'unknown',
    dst_ip          TEXT NOT NULL,
    dst_port        INTEGER,
    dst_zone        TEXT NOT NULL DEFAULT 'unknown',
    proto           TEXT NOT NULL,
    service         TEXT,
    orig_bytes      INTEGER NOT NULL DEFAULT 0,
    resp_bytes      INTEGER NOT NULL DEFAULT 0,
    total_bytes     INTEGER NOT NULL DEFAULT 0,
    duration        REAL NOT NULL DEFAULT 0,
    conn_state      TEXT,
    dns_query       TEXT,
    dns_qtype       TEXT,
    ti_checked      INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows (ts);
CREATE INDEX IF NOT EXISTS idx_flows_ti_checked ON flows (ti_checked);

CREATE TABLE IF NOT EXISTS baseline_profiles (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    src_zone        TEXT NOT NULL,
    dst_zone        TEXT NOT NULL,
    hour_of_day     INTEGER NOT NULL,
    proto           TEXT NOT NULL DEFAULT 'all',
    avg_bytes       REAL NOT NULL DEFAULT 0,
    std_bytes       REAL NOT NULL DEFAULT 0,
    avg_flow_count  REAL NOT NULL DEFAULT 0,
    std_flow_count  REAL NOT NULL DEFAULT 0,
    sample_days     INTEGER NOT NULL DEFAULT 1,
    updated_at      TEXT NOT NULL,
    UNIQUE (src_zone, dst_zone, hour_of_day, proto)
);

CREATE TABLE IF NOT EXISTS threat_intel (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator       TEXT NOT NULL,
    indicator_type  TEXT NOT NULL,
    threat_type     TEXT NOT NULL,
    severity        TEXT NOT NULL,
    confidence      INTEGER NOT NULL DEFAULT 80,
    source          TEXT NOT NULL,
    mitre_attack    TEXT,
    description     TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_updated    TEXT NOT NULL,
    is_active       INTEGER NOT NULL DEFAULT 1,
    UNIQUE (indicator, source)
);

CREATE INDEX IF NOT EXISTS idx_ti_active_type ON threat_intel (indicator_type, is_active);
CREATE INDEX IF NOT EXISTS idx_ti_indicator ON threat_intel (indicator);

CREATE TABLE IF NOT EXISTS alerts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                  TEXT NOT NULL,
    flow_id             INTEGER REFERENCES flows(id) ON DELETE SET NULL,
    src_ip              TEXT NOT NULL,
    src_zone            TEXT NOT NULL DEFAULT 'unknown',
    dst_ip              TEXT NOT NULL,
    dst_zone            TEXT NOT NULL DEFAULT 'unknown',
    dst_port            INTEGER,
    proto               TEXT,
    dns_query           TEXT,
    alert_source        TEXT NOT NULL,
    scenario_tag        TEXT NOT NULL,
    threat_type         TEXT NOT NULL,
    severity            TEXT NOT NULL,
    policy_rule_id      TEXT,
    ti_matched          INTEGER NOT NULL DEFAULT 0,
    ti_indicator        TEXT,
    ti_source           TEXT,
    ti_confidence       INTEGER NOT NULL DEFAULT 0,
    mitre_attack        TEXT,
    summary             TEXT NOT NULL,
    analyst_note        TEXT,
    recommended_action  TEXT,
    triage_status       TEXT NOT NULL DEFAULT 'OPEN',
    enriched_by_ti      INTEGER NOT NULL DEFAULT 0,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts (ts);
CREATE INDEX IF NOT EXISTS idx_alerts_enriched ON alerts (enriched_by_ti);

CREATE TABLE IF NOT EXISTS alert_notes (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id            INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    author              TEXT NOT NULL,
    verdict             TEXT NOT NULL DEFAULT 'NEEDS_INVESTIGATION',
    note                TEXT NOT NULL,
    recommended_action  TEXT,
    created_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_notes_alert ON alert_notes (alert_id);
"""


class Database:
    """Thin parameterized database wrapper supporting SQLite and PostgreSQL."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        if database_url.startswith("sqlite:///"):
            self.backend = "sqlite"
            raw_path = database_url[len("sqlite:///") :]
            self.sqlite_path = raw_path
            if raw_path != ":memory:":
                Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
        elif database_url.startswith(("postgresql://", "postgres://")):
            self.backend = "postgres"
            self.sqlite_path = ""
        else:
            raise ValueError(
                f"Unsupported DATABASE_URL scheme: {database_url}. "
                "Use 'sqlite:///...' or 'postgresql://...'."
            )

    def _prepare_sql(self, sql: str) -> str:
        if self.backend == "postgres":
            return sql.replace("?", "%s")
        return sql

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self.backend == "sqlite":
            conn = sqlite3.connect(self.sqlite_path, timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            if self.sqlite_path != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        else:
            import psycopg2
            import psycopg2.extras

            conn = psycopg2.connect(
                self.database_url,
                cursor_factory=psycopg2.extras.RealDictCursor,
            )
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_schema(self) -> None:
        """Create required tables if running standalone SQLite or fresh PostgreSQL."""
        if self.backend == "sqlite":
            with self.connection() as conn:
                conn.executescript(SQLITE_SCHEMA_SQL)
        else:
            schema_file = (
                Path(__file__).resolve().parent.parent.parent / "docs" / "schema.sql"
            )
            if schema_file.exists():
                with self.connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(schema_file.read_text(encoding="utf-8"))

    def fetch_all(
        self, sql: str, params: Sequence[Any] = ()
    ) -> list[dict[str, Any]]:
        prepared = self._prepare_sql(sql)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(prepared, params)
            rows = cur.fetchall()
            return [dict(row) for row in rows]

    def fetch_one(
        self, sql: str, params: Sequence[Any] = ()
    ) -> dict[str, Any] | None:
        prepared = self._prepare_sql(sql)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(prepared, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        prepared = self._prepare_sql(sql)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(prepared, params)
            return cur.rowcount

    def executemany(
        self, sql: str, rows: Sequence[Sequence[Any]]
    ) -> int:
        if not rows:
            return 0
        prepared = self._prepare_sql(sql)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.executemany(prepared, rows)
            return cur.rowcount

    def insert_returning_id(
        self, sql: str, params: Sequence[Any] = ()
    ) -> int:
        """Execute an INSERT statement and return the generated integer primary key."""
        prepared = self._prepare_sql(sql)
        with self.connection() as conn:
            cur = conn.cursor()
            if self.backend == "postgres":
                cur.execute(f"{prepared.rstrip(';')} RETURNING id", params)
                row = cur.fetchone()
                return int(row["id"])
            cur.execute(prepared, params)
            return int(cur.lastrowid)

    # ------------------------------------------------------------------
    # Domain helper methods for Threat Intelligence & Alerts
    # ------------------------------------------------------------------

    def upsert_iocs(self, iocs: Sequence[dict[str, Any]]) -> int:
        """Insert or update IOC records in threat_intel table."""
        if not iocs:
            return 0
        now = utc_now_iso()
        sql = """
            INSERT INTO threat_intel (
                indicator, indicator_type, threat_type, severity,
                confidence, source, mitre_attack, description,
                first_seen, last_updated, is_active
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (indicator, source) DO UPDATE SET
                indicator_type = excluded.indicator_type,
                threat_type    = excluded.threat_type,
                severity       = excluded.severity,
                confidence     = excluded.confidence,
                mitre_attack   = excluded.mitre_attack,
                description    = excluded.description,
                last_updated   = excluded.last_updated,
                is_active      = excluded.is_active
        """
        active_val: Any = True if self.backend == "postgres" else 1
        params_list = [
            (
                item["indicator"].strip().lower(),
                item["indicator_type"].strip().lower(),
                item["threat_type"].strip(),
                item["severity"].strip().upper(),
                int(item.get("confidence", 80)),
                item["source"].strip(),
                item.get("mitre_attack"),
                item["description"].strip(),
                now,
                now,
                active_val,
            )
            for item in iocs
        ]
        self.executemany(sql, params_list)
        return len(params_list)

    def get_active_iocs(self) -> list[dict[str, Any]]:
        active_val: Any = True if self.backend == "postgres" else 1
        rows = self.fetch_all(
            """
            SELECT id, indicator, indicator_type, threat_type, severity,
                   confidence, source, mitre_attack, description,
                   first_seen, last_updated, is_active
            FROM threat_intel
            WHERE is_active = ?
            """,
            (active_val,),
        )
        for row in rows:
            row["is_active"] = bool(row["is_active"])
        return rows

    def get_ti_stats(self) -> dict[str, Any]:
        active_val: Any = True if self.backend == "postgres" else 1
        by_source = self.fetch_all(
            """
            SELECT source, indicator_type, COUNT(*) AS count
            FROM threat_intel
            WHERE is_active = ?
            GROUP BY source, indicator_type
            ORDER BY count DESC
            """,
            (active_val,),
        )
        total_row = self.fetch_one(
            "SELECT COUNT(*) AS total FROM threat_intel WHERE is_active = ?",
            (active_val,),
        )
        return {
            "total_active_iocs": int(total_row["total"]) if total_row else 0,
            "breakdown": by_source,
        }
