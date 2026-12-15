"""Opt-in integration tests. They only run against an explicitly disposable *test-named* DB."""

from __future__ import annotations

import os
import threading
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import psycopg2
from psycopg2.extensions import make_dsn

from app.baseline import BaselineBuilder
from app.db import Database


_candidate_dsn = os.getenv("TEST_DATABASE_URL", "")
_candidate_db = urlsplit(_candidate_dsn).path.rsplit("/", 1)[-1].lower()
_explicitly_disposable = os.getenv("ANOMALY_TEST_DATABASE_DISPOSABLE") == "YES"
DSN = _candidate_dsn if _explicitly_disposable and "test" in _candidate_db else None


@unittest.skipUnless(
    DSN,
    "Set TEST_DATABASE_URL to a disposable database whose name contains 'test' and "
    "ANOMALY_TEST_DATABASE_DISPOSABLE=YES",
)
class TestPostgresIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = "anomaly_test_" + uuid.uuid4().hex[:12]
        cls.schema_created = False
        try:
            with psycopg2.connect(DSN) as conn, conn.cursor() as cur:
                cur.execute(f'CREATE SCHEMA "{cls.schema}"')
                cls.schema_created = True
                cur.execute(f'SET search_path TO "{cls.schema}"')
                schema_sql = (Path(__file__).resolve().parents[2] / "docs" / "schema.sql").read_text(encoding="utf-8")
                cur.execute(schema_sql)
            cls.test_dsn = make_dsn(DSN, options=f"-c search_path={cls.schema}")
            cls.db = Database(cls.test_dsn)
        except Exception:
            if cls.schema_created:
                with psycopg2.connect(DSN) as conn, conn.cursor() as cur:
                    cur.execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.schema_created:
            with psycopg2.connect(DSN) as conn, conn.cursor() as cur:
                cur.execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')

    def insert_flow(self, ts, *, src_ip="10.40.0.99", dst_ip="10.10.0.66", src_zone="office_lan",
                    dst_zone="internet", proto="tcp", dst_port=443, orig_bytes=100):
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO flows(ts,src_ip,src_zone,dst_ip,dst_zone,dst_port,proto,orig_bytes)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                (ts, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto, orig_bytes),
            )
            return cur.fetchone()["id"]

    def alert(self, flow_id, ts, scenario="beaconing", src_ip="10.40.0.99", policy="POL-03"):
        return {"ts": ts, "flow_id": flow_id, "src_ip": src_ip, "src_zone": "office_lan",
                "dst_ip": "10.10.0.66", "dst_zone": "internet", "dst_port": 443,
                "proto": "tcp", "scenario_tag": scenario, "threat_type": "simulated_anomaly",
                "severity": "MEDIUM", "policy_rule_id": policy, "summary": "simulated test alert"}

    def test_baseline_refresh_uses_schema_and_excludes_anomaly_day_bucket(self):
        zone = ZoneInfo("Asia/Jakarta")
        now = datetime.now(timezone.utc)
        today = now.astimezone(zone).date()
        sample_ids = []
        for offset in range(1, 9):
            local_ts = datetime.combine(today - timedelta(days=offset), datetime.min.time(), zone).replace(hour=2, minute=10)
            sample_ids.append(self.insert_flow(local_ts.astimezone(timezone.utc), orig_bytes=offset * 100))
        anomalous_ts = datetime.combine(today - timedelta(days=1), datetime.min.time(), zone).replace(hour=2, minute=20).astimezone(timezone.utc)
        anomaly = self.alert(sample_ids[0], anomalous_ts, "night_upload", policy="POL-02")
        self.assertTrue(self.db.insert_alert(anomaly, f"night_upload:{sample_ids[0]}"))

        builder = BaselineBuilder(self.db, "Asia/Jakarta", 14, 7)
        self.assertGreaterEqual(builder.refresh(now), 1)
        profile = self.db.fetch_one(
            """SELECT avg_bytes,std_bytes,sample_days FROM baseline_profiles
               WHERE src_zone='office_lan' AND dst_zone='internet' AND hour_of_day=2 AND proto='tcp'"""
        )
        self.assertIsNotNone(profile)
        self.assertEqual(profile["sample_days"], 7)
        self.assertAlmostEqual(profile["avg_bytes"], 500.0)

    def test_closed_hour_aggregation_returns_sum_and_anchor(self):
        zone = ZoneInfo("Asia/Jakarta")
        local_now = datetime.now(timezone.utc).astimezone(zone)
        start = local_now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=2)
        first = self.insert_flow((start + timedelta(minutes=5)).astimezone(timezone.utc), orig_bytes=100)
        self.insert_flow((start + timedelta(minutes=20)).astimezone(timezone.utc), orig_bytes=200)
        result = self.db.fetch_hour_bucket("office_lan", "internet", "tcp",
                                           start.astimezone(timezone.utc),
                                           (start + timedelta(hours=1)).astimezone(timezone.utc))
        self.assertEqual(result["id"], first)
        self.assertEqual(result["orig_bytes"], 300)

    def test_beacon_query_fetches_groups_independently_and_skips_only_oversized_group(self):
        now = datetime.now(timezone.utc)
        window_start = datetime.fromtimestamp(int(now.timestamp() // 1800) * 1800, timezone.utc) + timedelta(seconds=30)
        candidates = []
        for group, dst_ip in enumerate(("10.10.0.66", "10.10.0.77")):
            for index in range(8):
                ts = window_start + timedelta(seconds=index * 30)
                fid = self.insert_flow(ts, dst_ip=dst_ip, dst_port=443 + group)
                candidates.append({"id": fid, "ts": ts, "src_ip": "10.40.0.99", "dst_ip": dst_ip,
                                   "dst_port": 443 + group, "proto": "tcp"})
        rows, skipped = self.db.fetch_beacon_windows(candidates, 30, 16)
        self.assertEqual(skipped, 0)
        self.assertEqual(len(rows), 16)
        truncated_rows, skipped = self.db.fetch_beacon_windows(candidates, 30, 4)
        self.assertEqual(skipped, 2)
        self.assertEqual(truncated_rows, [])

    def test_alert_writer_transaction_lock_and_new_device_reactivation(self):
        now = datetime.now(timezone.utc)
        flow_id = self.insert_flow(now - timedelta(minutes=5))
        record = self.alert(flow_id, now - timedelta(minutes=5), "new_device", policy="POL-05")
        outcomes = []
        threads = [threading.Thread(target=lambda: outcomes.append(self.db.insert_alert(record, "new_device:10.40.0.99"))
                                   ) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(outcomes), [False, True])

        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("""UPDATE alerts SET alert_source='correlated', enriched_by_ti=TRUE,
                          triage_status='RESOLVED', updated_at=NOW() WHERE flow_id=%s""", (flow_id,))
        self.assertFalse(self.db.insert_alert(record, "new_device:10.40.0.99"))  # old replay

        later_ts = datetime.now(timezone.utc) + timedelta(seconds=3)
        later_flow_id = self.insert_flow(later_ts)
        later = self.alert(later_flow_id, later_ts, "new_device", policy="POL-05")
        self.assertTrue(self.db.insert_alert(later, "new_device:10.40.0.99"))
        self.assertEqual(self.db.fetch_one("SELECT COUNT(*) AS n FROM alerts WHERE scenario_tag='new_device'")["n"], 2)

    def test_failed_statement_rolls_back_transaction(self):
        before = self.db.fetch_one("SELECT COUNT(*) AS n FROM alerts")["n"]
        with self.assertRaises(psycopg2.Error):
            with self.db.connection() as conn, conn.cursor() as cur:
                cur.execute("INSERT INTO alerts(ts,src_ip,src_zone,dst_ip,dst_zone,alert_source,scenario_tag,threat_type,severity,summary) VALUES (NOW(),'10.0.0.1','office_lan','10.0.0.2','internet','invalid','x','x','MEDIUM','x')")
        self.assertEqual(self.db.fetch_one("SELECT COUNT(*) AS n FROM alerts")["n"], before)


if __name__ == "__main__":
    unittest.main()
