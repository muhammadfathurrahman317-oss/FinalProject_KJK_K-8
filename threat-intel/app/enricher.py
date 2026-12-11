"""Core Threat Intelligence processing engine:
1. Enriches pending alerts from Yusuf's Anomaly Engine (adds TI check + Note per Alert).
2. Scans unchecked flows from Naila's Flow Collector against the TI database (IP, CIDR, domain).
3. Correlates duplicate detections so Grafana shows clean, deduplicated alerts.
4. Manages manual analyst triage notes.
"""

from __future__ import annotations

import logging
from typing import Any

from app.config import Settings
from app.db import Database, utc_now_iso
from app.feeds import lookup_abuseipdb_optional, sync_all_feeds
from app.matcher import ThreatIntelMatcher, analyze_dns_query
from app.notes import build_threat_note, escalate_severity

logger = logging.getLogger(__name__)


class ThreatIntelService:
    """Orchestrates TI synchronization, flow scanning, alert enrichment, and triage notes."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.matcher = ThreatIntelMatcher()

    def initialize(self, sync_feeds: bool = True, include_public: bool | None = None) -> dict[str, Any]:
        """Initialize schema (for SQLite/fresh DB), optionally sync TI feeds, and build matcher index."""
        self.db.init_schema()
        sync_result: dict[str, Any] = {}
        if sync_feeds:
            sync_result = self.sync_feeds(include_public=include_public)
        else:
            self.reload_matcher()
        return sync_result

    def sync_feeds(self, include_public: bool | None = None) -> dict[str, Any]:
        """Sync public + custom feeds into DB and hot-reload the in-memory matcher."""
        result = sync_all_feeds(self.db, self.settings, include_public=include_public)
        self.reload_matcher()
        return result

    def reload_matcher(self) -> int:
        """Reload all active IOCs from DB into the in-memory matcher."""
        active_iocs = self.db.get_active_iocs()
        self.matcher.load(active_iocs)
        return len(active_iocs)

    def lookup(self, ip: str | None = None, domain: str | None = None) -> dict[str, Any]:
        """Perform an interactive TI lookup for an IP and/or domain."""
        ip_hit = self.matcher.match_ip(ip) if ip else None
        if ip and not ip_hit and self.settings.abuseipdb_api_key:
            abuse_ioc = lookup_abuseipdb_optional(ip, self.settings.abuseipdb_api_key)
            if abuse_ioc:
                self.db.upsert_iocs([abuse_ioc])
                self.reload_matcher()
                ip_hit = {**abuse_ioc, "match_type": "abuseipdb_live", "matched_value": ip}

        domain_hit = self.matcher.match_domain(domain) if domain else None
        dns_analysis = analyze_dns_query(
            domain,
            entropy_threshold=self.settings.dns_entropy_threshold,
            label_length_threshold=self.settings.dns_label_length_threshold,
        ) if domain else None

        return {
            "query": {"ip": ip, "domain": domain},
            "matched": bool(ip_hit or domain_hit),
            "ip_match": ip_hit,
            "domain_match": domain_hit,
            "dns_analysis": dns_analysis,
        }

    def add_custom_ioc(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Insert a single custom IOC into `threat_intel` and refresh the matcher."""
        record = {
            "indicator": payload["indicator"].strip().lower(),
            "indicator_type": payload["indicator_type"].strip().lower(),
            "threat_type": payload["threat_type"].strip(),
            "severity": payload.get("severity", "HIGH").strip().upper(),
            "confidence": int(payload.get("confidence", 90)),
            "source": payload.get("source", "custom_lab_ioc").strip(),
            "mitre_attack": payload.get("mitre_attack") or "T1071",
            "description": payload["description"].strip(),
        }
        self.db.upsert_iocs([record])
        self.reload_matcher()
        return record

    # ------------------------------------------------------------------
    # Core Pipeline: Alert Enrichment + Flow Scanning
    # ------------------------------------------------------------------

    def enrich_pending_alerts(self, limit: int = 200) -> int:
        """Enrich all alerts where enriched_by_ti = FALSE with TI check + Note per Alert."""
        false_val: Any = False if self.db.backend == "postgres" else 0
        true_val: Any = True if self.db.backend == "postgres" else 1

        pending = self.db.fetch_all(
            """
            SELECT * FROM alerts
            WHERE enriched_by_ti = ?
            ORDER BY ts ASC
            LIMIT ?
            """,
            (false_val, limit),
        )
        enriched_count = 0

        for alert in pending:
            dns_query = alert.get("dns_query")
            total_bytes: int | None = None
            if alert.get("flow_id"):
                flow_row = self.db.fetch_one(
                    "SELECT total_bytes, dns_query FROM flows WHERE id = ?",
                    (alert["flow_id"],),
                )
                if flow_row:
                    total_bytes = flow_row.get("total_bytes")
                    if not dns_query:
                        dns_query = flow_row.get("dns_query")

            ti_hit = self.matcher.match_flow(
                src_ip=alert.get("src_ip"),
                dst_ip=alert.get("dst_ip"),
                dns_query=dns_query,
            )

            # Optional external AbuseIPDB lookup for unknown public destination IPs
            if not ti_hit and self.settings.abuseipdb_api_key and alert.get("dst_ip"):
                abuse_ioc = lookup_abuseipdb_optional(
                    alert["dst_ip"], self.settings.abuseipdb_api_key
                )
                if abuse_ioc:
                    self.db.upsert_iocs([abuse_ioc])
                    self.reload_matcher()
                    ti_hit = {
                        **abuse_ioc,
                        "match_type": "abuseipdb_live",
                        "matched_value": alert["dst_ip"],
                        "matched_field": "dst_ip",
                    }

            dns_analysis = (
                analyze_dns_query(
                    dns_query,
                    entropy_threshold=self.settings.dns_entropy_threshold,
                    label_length_threshold=self.settings.dns_label_length_threshold,
                )
                if dns_query
                else None
            )

            note_bundle = build_threat_note(
                scenario_tag=alert.get("scenario_tag", "malicious_ip_contact"),
                src_ip=alert["src_ip"],
                src_zone=alert.get("src_zone", "unknown"),
                dst_ip=alert["dst_ip"],
                dst_zone=alert.get("dst_zone", "unknown"),
                proto=alert.get("proto"),
                dst_port=alert.get("dst_port"),
                total_bytes=total_bytes,
                dns_query=dns_query,
                dns_analysis=dns_analysis,
                ti_match=ti_hit,
            )

            new_alert_source = alert["alert_source"]
            new_severity = alert["severity"]
            if ti_hit and alert["alert_source"] == "anomaly_engine":
                new_alert_source = "correlated"
                new_severity = escalate_severity(alert["severity"], ti_hit["severity"])

            now = utc_now_iso()
            ti_matched_val: Any = (
                (True if ti_hit else False)
                if self.db.backend == "postgres"
                else (1 if ti_hit else 0)
            )
            self.db.execute(
                """
                UPDATE alerts SET
                    dns_query          = ?,
                    alert_source       = ?,
                    severity           = ?,
                    policy_rule_id     = COALESCE(policy_rule_id, ?),
                    ti_matched         = ?,
                    ti_indicator       = ?,
                    ti_source          = ?,
                    ti_confidence      = ?,
                    mitre_attack       = ?,
                    analyst_note       = ?,
                    recommended_action = ?,
                    enriched_by_ti     = ?,
                    updated_at         = ?
                WHERE id = ?
                """,
                (
                    dns_query,
                    new_alert_source,
                    new_severity,
                    note_bundle["policy_rule_id"],
                    ti_matched_val,
                    ti_hit["indicator"] if ti_hit else None,
                    ti_hit["source"] if ti_hit else None,
                    int(ti_hit["confidence"]) if ti_hit else 0,
                    note_bundle["mitre_attack"],
                    note_bundle["analyst_note"],
                    note_bundle["recommended_action"],
                    true_val,
                    now,
                    alert["id"],
                ),
            )

            self.db.execute(
                """
                INSERT INTO alert_notes (
                    alert_id, author, verdict, note, recommended_action, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["id"],
                    "ti-auto-enrichment",
                    note_bundle["verdict"],
                    note_bundle["analyst_note"],
                    note_bundle["recommended_action"],
                    now,
                ),
            )
            enriched_count += 1

        return enriched_count

    def scan_pending_flows(self, limit: int = 500) -> dict[str, int]:
        """Scan unchecked flows against Threat Intel DB and DNS smuggling heuristics."""
        false_val: Any = False if self.db.backend == "postgres" else 0
        true_val: Any = True if self.db.backend == "postgres" else 1

        pending_flows = self.db.fetch_all(
            """
            SELECT * FROM flows
            WHERE ti_checked = ?
            ORDER BY ts ASC
            LIMIT ?
            """,
            (false_val, limit),
        )

        scanned = 0
        alerts_created = 0
        correlated_skipped = 0

        for flow in pending_flows:
            scanned += 1
            dns_query = flow.get("dns_query")
            ti_hit = self.matcher.match_flow(
                src_ip=flow.get("src_ip"),
                dst_ip=flow.get("dst_ip"),
                dns_query=dns_query,
            )
            dns_analysis = (
                analyze_dns_query(
                    dns_query,
                    entropy_threshold=self.settings.dns_entropy_threshold,
                    label_length_threshold=self.settings.dns_label_length_threshold,
                )
                if dns_query
                else None
            )

            is_dns_smuggling = bool(
                (dns_analysis and dns_analysis["suspicious"])
                or (ti_hit and ti_hit.get("threat_type") == "dns_tunnel_domain")
            )

            if ti_hit or is_dns_smuggling:
                # Avoid duplicate alert if Yusuf's alert already references this flow_id
                existing = self.db.fetch_one(
                    "SELECT id FROM alerts WHERE flow_id = ?",
                    (flow["id"],),
                )
                if existing:
                    correlated_skipped += 1
                else:
                    scenario_tag = (
                        "dns_smuggling" if is_dns_smuggling else "malicious_ip_contact"
                    )
                    threat_type = (
                        ti_hit["threat_type"]
                        if ti_hit
                        else "dns_smuggling_heuristic"
                    )
                    severity = ti_hit["severity"] if ti_hit else "HIGH"

                    note_bundle = build_threat_note(
                        scenario_tag=scenario_tag,
                        src_ip=flow["src_ip"],
                        src_zone=flow.get("src_zone", "unknown"),
                        dst_ip=flow["dst_ip"],
                        dst_zone=flow.get("dst_zone", "unknown"),
                        proto=flow.get("proto"),
                        dst_port=flow.get("dst_port"),
                        total_bytes=flow.get("total_bytes"),
                        dns_query=dns_query,
                        dns_analysis=dns_analysis,
                        ti_match=ti_hit,
                    )

                    summary = (
                        f"Threat Intel hit ({ti_hit['source']}): {flow['src_ip']} -> "
                        f"{flow['dst_ip']} ({ti_hit['threat_type']})"
                        if ti_hit
                        else f"DNS Smuggling terdeteksi dari {flow['src_ip']} ke domain `{dns_query}`"
                    )
                    now = utc_now_iso()
                    ti_matched_val: Any = (
                        (True if ti_hit else False)
                        if self.db.backend == "postgres"
                        else (1 if ti_hit else 0)
                    )
                    alert_id = self.db.insert_returning_id(
                        """
                        INSERT INTO alerts (
                            ts, flow_id, src_ip, src_zone, dst_ip, dst_zone,
                            dst_port, proto, dns_query, alert_source, scenario_tag,
                            threat_type, severity, policy_rule_id, ti_matched,
                            ti_indicator, ti_source, ti_confidence, mitre_attack,
                            summary, analyst_note, recommended_action, triage_status,
                            enriched_by_ti, created_at, updated_at
                        ) VALUES (
                            ?, ?, ?, ?, ?, ?,
                            ?, ?, ?, ?, ?,
                            ?, ?, ?, ?,
                            ?, ?, ?, ?,
                            ?, ?, ?, ?,
                            ?, ?, ?
                        )
                        """,
                        (
                            flow["ts"],
                            flow["id"],
                            flow["src_ip"],
                            flow.get("src_zone", "unknown"),
                            flow["dst_ip"],
                            flow.get("dst_zone", "unknown"),
                            flow.get("dst_port"),
                            flow.get("proto"),
                            dns_query,
                            "threat_intel",
                            scenario_tag,
                            threat_type,
                            severity,
                            note_bundle["policy_rule_id"],
                            ti_matched_val,
                            ti_hit["indicator"] if ti_hit else None,
                            ti_hit["source"] if ti_hit else None,
                            int(ti_hit["confidence"]) if ti_hit else 0,
                            note_bundle["mitre_attack"],
                            summary,
                            note_bundle["analyst_note"],
                            note_bundle["recommended_action"],
                            "OPEN",
                            true_val,
                            now,
                            now,
                        ),
                    )
                    self.db.execute(
                        """
                        INSERT INTO alert_notes (
                            alert_id, author, verdict, note, recommended_action, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            alert_id,
                            "ti-auto-enrichment",
                            note_bundle["verdict"],
                            note_bundle["analyst_note"],
                            note_bundle["recommended_action"],
                            now,
                        ),
                    )
                    alerts_created += 1

            self.db.execute(
                "UPDATE flows SET ti_checked = ? WHERE id = ?",
                (true_val, flow["id"]),
            )

        return {
            "flows_scanned": scanned,
            "alerts_created": alerts_created,
            "correlated_skipped": correlated_skipped,
        }

    def run_cycle(self) -> dict[str, Any]:
        """Run one full enrichment + flow-scanning cycle."""
        enriched = self.enrich_pending_alerts()
        flow_stats = self.scan_pending_flows()
        return {
            "alerts_enriched": enriched,
            **flow_stats,
        }

    # ------------------------------------------------------------------
    # Alerts & Manual Analyst Triage Notes
    # ------------------------------------------------------------------

    def list_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.fetch_all(
            """
            SELECT * FROM alerts
            ORDER BY ts DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        )
        for row in rows:
            row["ti_matched"] = bool(row["ti_matched"])
            row["enriched_by_ti"] = bool(row["enriched_by_ti"])
            notes = self.db.fetch_all(
                """
                SELECT id, author, verdict, note, recommended_action, created_at
                FROM alert_notes
                WHERE alert_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (row["id"],),
            )
            row["notes"] = notes
        return rows

    def add_manual_note(
        self,
        *,
        alert_id: int,
        author: str,
        verdict: str,
        note: str,
        recommended_action: str | None = None,
        triage_status: str | None = None,
    ) -> dict[str, Any]:
        """Attach a manual analyst triage note and update alert status."""
        existing = self.db.fetch_one("SELECT id, analyst_note, recommended_action FROM alerts WHERE id = ?", (alert_id,))
        if not existing:
            raise LookupError(f"Alert id={alert_id} tidak ditemukan.")

        norm_verdict = verdict.strip().upper()
        status_map = {
            "TRUE_POSITIVE": "TRUE_POSITIVE",
            "FALSE_POSITIVE": "FALSE_POSITIVE",
            "BENIGN": "FALSE_POSITIVE",
            "NEEDS_INVESTIGATION": "INVESTIGATING",
        }
        new_status = (triage_status or status_map.get(norm_verdict, "INVESTIGATING")).upper()
        now = utc_now_iso()

        note_id = self.db.insert_returning_id(
            """
            INSERT INTO alert_notes (
                alert_id, author, verdict, note, recommended_action, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                author.strip(),
                norm_verdict,
                note.strip(),
                recommended_action.strip() if recommended_action else None,
                now,
            ),
        )

        # Update main alert row so Grafana immediately shows the analyst's latest note & verdict
        combined_note = f"[{author.strip()} · {norm_verdict}] {note.strip()}"
        final_action = (
            recommended_action.strip()
            if recommended_action
            else existing.get("recommended_action")
        )
        self.db.execute(
            """
            UPDATE alerts SET
                analyst_note       = ?,
                recommended_action = ?,
                triage_status      = ?,
                updated_at         = ?
            WHERE id = ?
            """,
            (combined_note, final_action, new_status, now, alert_id),
        )

        return {
            "id": note_id,
            "alert_id": alert_id,
            "author": author.strip(),
            "verdict": norm_verdict,
            "triage_status": new_status,
            "note": note.strip(),
            "recommended_action": final_action,
            "created_at": now,
        }
