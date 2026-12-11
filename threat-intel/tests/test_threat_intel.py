"""Comprehensive unit and integration tests for Fathur's Threat Intelligence module."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import Settings
from app.db import Database, utc_now_iso
from app.enricher import ThreatIntelService
from app.feeds import (
    load_custom_iocs,
    parse_hostfile_domains,
    parse_ip_list,
    parse_spamhaus_cidr,
)
from app.matcher import ThreatIntelMatcher, analyze_dns_query


class TestFeedParsers(unittest.TestCase):
    def test_parse_ip_list_ignores_comments_and_duplicates(self) -> None:
        raw = """
        # Feodo Tracker header
        185.220.101.42
        185.220.101.42
        not-an-ip
        45.155.205.99 # inline comment
        """
        meta = {
            "name": "feodo_tracker",
            "threat_type": "botnet_c2",
            "severity": "CRITICAL",
            "confidence": 95,
            "mitre_attack": "T1071.001",
            "description": "Botnet C2",
        }
        parsed = parse_ip_list(raw, meta, limit=100)
        self.assertEqual([item["indicator"] for item in parsed], ["185.220.101.42", "45.155.205.99"])
        self.assertTrue(all(item["indicator_type"] == "ip" for item in parsed))

    def test_parse_spamhaus_cidr(self) -> None:
        raw = """
        ; Spamhaus DROP List
        1.10.16.0/20 ; SBL256894
        203.0.113.5/24 ; SBL999999
        invalid_cidr ; SBL000
        """
        meta = {
            "name": "spamhaus_drop",
            "threat_type": "spamhaus_drop",
            "severity": "HIGH",
            "confidence": 92,
            "mitre_attack": "T1595",
            "description": "DROP CIDR",
        }
        parsed = parse_spamhaus_cidr(raw, meta, limit=100)
        self.assertEqual([item["indicator"] for item in parsed], ["1.10.16.0/20", "203.0.113.0/24"])

    def test_parse_hostfile_domains(self) -> None:
        raw = """
        # URLhaus hostfile
        127.0.0.1 localhost
        127.0.0.1 evil-dropper.example.org
        0.0.0.0 bad-c2.example.net # active
        127.0.0.1 evil-dropper.example.org
        """
        meta = {
            "name": "urlhaus_domains",
            "threat_type": "malware_host",
            "severity": "HIGH",
            "confidence": 90,
            "mitre_attack": "T1105",
            "description": "Malware host",
        }
        parsed = parse_hostfile_domains(raw, meta, limit=100)
        self.assertEqual(
            [item["indicator"] for item in parsed],
            ["evil-dropper.example.org", "bad-c2.example.net"],
        )

    def test_load_custom_lab_iocs(self) -> None:
        iocs = load_custom_iocs(ROOT_DIR / "data" / "custom_iocs.json")
        indicators = {item["indicator"] for item in iocs}
        self.assertIn("10.10.0.66", indicators)
        self.assertIn("10.10.0.77", indicators)
        self.assertIn("203.0.113.0/24", indicators)
        self.assertIn("exfil-c2.lab", indicators)


class TestMatcherAndDnsAnalysis(unittest.TestCase):
    def setUp(self) -> None:
        self.matcher = ThreatIntelMatcher(load_custom_iocs(ROOT_DIR / "data" / "custom_iocs.json"))

    def test_exact_ip_match(self) -> None:
        hit = self.matcher.match_ip("10.10.0.66")
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit["match_type"], "exact_ip")
        self.assertEqual(hit["severity"], "CRITICAL")

    def test_cidr_subnet_match(self) -> None:
        hit = self.matcher.match_ip("203.0.113.77")
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit["match_type"], "cidr_subnet")
        self.assertEqual(hit["indicator"], "203.0.113.0/24")

    def test_clean_ip_returns_none(self) -> None:
        self.assertIsNone(self.matcher.match_ip("10.40.0.10"))

    def test_domain_parent_suffix_match_for_dns_smuggling(self) -> None:
        hit = self.matcher.match_domain("4a6f686e5f736563726574.sub.exfil-c2.lab.")
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit["match_type"], "parent_domain_suffix")
        self.assertEqual(hit["indicator"], "exfil-c2.lab")

    def test_dns_entropy_heuristic(self) -> None:
        normal = analyze_dns_query("www.its.ac.id")
        self.assertFalse(normal["suspicious"])

        smuggling = analyze_dns_query(
            "a9f3c8e2b7d4109f8a6e2c4b7d1e9a0f3b8c5d2e1f.unknown-tunnel.example"
        )
        self.assertTrue(smuggling["suspicious"])
        self.assertGreaterEqual(smuggling["max_label_length"], 32)


class TestThreatIntelPipelineIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        db_file = Path(self.tmpdir.name) / "test.db"
        self.settings = Settings(
            database_url=f"sqlite:///{db_file}",
            custom_ioc_path=ROOT_DIR / "data" / "custom_iocs.json",
            enable_public_feeds=False,
            enable_background_worker=False,
            scan_interval_seconds=5,
            sync_interval_minutes=60,
            feed_timeout_seconds=5,
            max_entries_per_feed=500,
            dns_entropy_threshold=3.8,
            dns_label_length_threshold=32,
            abuseipdb_api_key="",
        )
        self.db = Database(self.settings.database_url)
        self.service = ThreatIntelService(db=self.db, settings=self.settings)
        self.service.initialize(sync_feeds=True, include_public=False)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _insert_flow(
        self,
        uid: str,
        src_ip: str,
        src_zone: str,
        dst_ip: str,
        dst_zone: str,
        dst_port: int = 443,
        proto: str = "tcp",
        total_bytes: int = 1024,
        dns_query: str | None = None,
    ) -> int:
        now = utc_now_iso()
        return self.db.insert_returning_id(
            """
            INSERT INTO flows (
                ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone,
                proto, service, orig_bytes, resp_bytes, total_bytes, duration,
                conn_state, dns_query, dns_qtype, ti_checked, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now, uid, src_ip, 50000, src_zone, dst_ip, dst_port, dst_zone,
                proto, "dns" if dns_query else "ssl",
                total_bytes, 0, total_bytes, 1.0, "SF", dns_query,
                "TXT" if dns_query else None, 0, now,
            ),
        )

    def test_normal_flow_creates_no_alert(self) -> None:
        fid = self._insert_flow("U-1", "10.40.0.10", "office_lan", "10.20.0.10", "dmz")
        stats = self.service.run_cycle()
        self.assertEqual(stats["flows_scanned"], 1)
        self.assertEqual(stats["alerts_created"], 0)
        flow = self.db.fetch_one("SELECT ti_checked FROM flows WHERE id = ?", (fid,))
        self.assertEqual(flow["ti_checked"], 1)

    def test_beaconing_alert_correlates_without_duplicate(self) -> None:
        fid = self._insert_flow("U-2", "10.40.0.10", "office_lan", "10.10.0.66", "internet")
        now = utc_now_iso()
        self.db.execute(
            """
            INSERT INTO alerts (
                ts, flow_id, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto,
                alert_source, scenario_tag, threat_type, severity, policy_rule_id,
                ti_matched, ti_confidence, summary, triage_status, enriched_by_ti,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now, fid, "10.40.0.10", "office_lan", "10.10.0.66", "internet", 443, "tcp",
                "anomaly_engine", "beaconing", "periodic_beaconing", "MEDIUM", "POL-03",
                0, 0, "Beaconing detected", "OPEN", 0, now, now,
            ),
        )

        stats = self.service.run_cycle()
        self.assertEqual(stats["alerts_enriched"], 1)
        self.assertEqual(stats["alerts_created"], 0)
        self.assertEqual(stats["correlated_skipped"], 1)

        alerts = self.service.list_alerts()
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual(a["alert_source"], "correlated")
        self.assertEqual(a["severity"], "CRITICAL")
        self.assertTrue(a["ti_matched"])
        self.assertEqual(a["ti_source"], "custom_lab_ioc")
        self.assertIn("POL-03", a["analyst_note"])
        self.assertEqual(len(a["notes"]), 1)

    def test_dns_smuggling_and_cidr_direct_detections(self) -> None:
        self._insert_flow(
            "U-DNS",
            "10.40.0.11",
            "office_lan",
            "10.20.0.53",
            "dmz",
            dst_port=53,
            proto="udp",
            dns_query="7365637265745f7061796c6f61645f64617461313233.exfil-c2.lab",
        )
        self._insert_flow("U-CIDR", "10.20.0.10", "dmz", "203.0.113.55", "internet", dst_port=8080)

        stats = self.service.run_cycle()
        self.assertEqual(stats["alerts_created"], 2)

        alerts = self.service.list_alerts()
        tags = {a["scenario_tag"] for a in alerts}
        self.assertEqual(tags, {"dns_smuggling", "malicious_ip_contact"})
        for a in alerts:
            self.assertTrue(a["ti_matched"])
            self.assertTrue(a["analyst_note"])
            self.assertTrue(a["recommended_action"])

    def test_new_device_without_ti_hit_still_gets_note_and_manual_triage(self) -> None:
        now = utc_now_iso()
        aid = self.db.insert_returning_id(
            """
            INSERT INTO alerts (
                ts, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto,
                alert_source, scenario_tag, threat_type, severity, policy_rule_id,
                ti_matched, ti_confidence, summary, triage_status, enriched_by_ti,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now, "10.40.0.99", "office_lan", "10.30.0.10", "data_zone", 5432, "tcp",
                "anomaly_engine", "new_device", "unauthorized_device", "MEDIUM", "POL-05",
                0, 0, "Unknown IP in Office LAN", "OPEN", 0, now, now,
            ),
        )

        self.service.run_cycle()
        alerts = self.service.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertFalse(alerts[0]["ti_matched"])
        self.assertIn("POL-05", alerts[0]["analyst_note"])
        self.assertEqual(len(alerts[0]["notes"]), 1)

        # Add manual triage note by Fathur
        saved = self.service.add_manual_note(
            alert_id=aid,
            author="Fathur (TI Analyst)",
            verdict="TRUE_POSITIVE",
            note="Rogue laptop terkonfirmasi tidak terdaftar di DHCP kantor.",
        )
        self.assertEqual(saved["triage_status"], "TRUE_POSITIVE")

        updated = self.service.list_alerts()[0]
        self.assertEqual(updated["triage_status"], "TRUE_POSITIVE")
        self.assertEqual(len(updated["notes"]), 2)
        self.assertIn("Rogue laptop", updated["analyst_note"])

    def test_add_custom_ioc_hot_reloads_matcher(self) -> None:
        self.assertIsNone(self.service.lookup(ip="198.51.100.99")["ip_match"])
        self.service.add_custom_ioc(
            {
                "indicator": "198.51.100.99",
                "indicator_type": "ip",
                "threat_type": "c2_server",
                "severity": "CRITICAL",
                "confidence": 99,
                "description": "Live demo added IOC.",
            }
        )
        res = self.service.lookup(ip="198.51.100.99")
        self.assertTrue(res["matched"])
        self.assertEqual(res["ip_match"]["severity"], "CRITICAL")


try:
    from fastapi.testclient import TestClient
    from app.api import create_app

    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


@unittest.skipUnless(HAS_FASTAPI, "FastAPI not installed in current interpreter")
class TestFastAPIEndpoints(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        db_file = Path(self.tmpdir.name) / "api_test.db"
        cfg = Settings(
            database_url=f"sqlite:///{db_file}",
            custom_ioc_path=ROOT_DIR / "data" / "custom_iocs.json",
            enable_public_feeds=False,
            enable_background_worker=False,
            scan_interval_seconds=5,
            sync_interval_minutes=60,
            feed_timeout_seconds=5,
            max_entries_per_feed=500,
            dns_entropy_threshold=3.8,
            dns_label_length_threshold=32,
            abuseipdb_api_key="",
        )
        self.app = create_app(cfg)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_console_health_lookup_and_custom_ioc(self) -> None:
        with TestClient(self.app) as client:
            # Built-in Web Console HTML
            home = client.get("/")
            self.assertEqual(home.status_code, 200)
            self.assertIn("Threat Intelligence", home.text)

            # Health & TI stats
            health = client.get("/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.json()["status"], "ok")
            self.assertGreaterEqual(health.json()["active_iocs"], 7)

            # Live lookup for lab C2 IP & DNS smuggling domain
            lookup_ip = client.get("/api/ti/lookup", params={"ip": "10.10.0.66"})
            self.assertEqual(lookup_ip.status_code, 200)
            self.assertTrue(lookup_ip.json()["matched"])

            lookup_dns = client.get(
                "/api/ti/lookup",
                params={"domain": "4a6f686e5f736563726574.exfil-c2.lab"},
            )
            self.assertEqual(lookup_dns.status_code, 200)
            self.assertTrue(lookup_dns.json()["matched"])

            # Add custom IOC via API
            created = client.post(
                "/api/ti/iocs",
                json={
                    "indicator": "198.51.100.123",
                    "indicator_type": "ip",
                    "threat_type": "c2_server",
                    "severity": "CRITICAL",
                    "confidence": 95,
                    "description": "Added through FastAPI endpoint test.",
                },
            )
            self.assertEqual(created.status_code, 201)
            self.assertTrue(
                client.get("/api/ti/lookup", params={"ip": "198.51.100.123"}).json()["matched"]
            )


if __name__ == "__main__":
    unittest.main()
