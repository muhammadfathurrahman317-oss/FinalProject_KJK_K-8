from __future__ import annotations

import unittest
from datetime import datetime, timezone

from app.config import Settings
from app.worker import Worker


def dns_flow(fid: int) -> dict:
    return {"id": fid, "ts": datetime.now(timezone.utc), "src_ip": "10.40.0.10",
            "src_zone": "office_lan", "dst_ip": "10.20.0.53", "dst_zone": "dmz",
            "dst_port": 53, "proto": "udp", "service": "dns", "orig_bytes": 100,
            "dns_query": f"payload{fid:02d}" + "a" * 36 + ".example.lab"}


class FakeDatabase:
    def __init__(self, fail_at: str | None = None, flows: list[dict] | None = None):
        self.fail_at = fail_at
        self.flows = flows or [dns_flow(1)]
        self.inserted: set[tuple] = set()
        self.insert_calls = 0
        self.failed_once = False

    def fetch_all(self, sql, params=()):
        if "FROM flows WHERE id >" in sql:
            cursor, start, end, limit = params
            return [f for f in self.flows if f["id"] > cursor and start <= f["ts"] <= end][:limit]
        if "FROM baseline_profiles" in sql:
            if self.fail_at == "profiles":
                raise RuntimeError("simulated profiles read failure")
            return []
        if "FROM known_assets" in sql:
            if self.fail_at == "assets":
                raise RuntimeError("simulated inventory read failure")
            if self.fail_at == "empty_assets":
                return []
            return [{"ip_address": "10.40.0.10", "is_authorized": True}]
        if "FROM flows f" in sql:
            if self.fail_at == "baseline_refresh":
                raise RuntimeError("simulated baseline query failure")
            if self.fail_at == "baseline_write":
                return [dict(src_zone="office_lan", dst_zone="internet", hour_of_day=2,
                             proto="tcp", daily_bytes=100 + index, daily_flows=1) for index in range(7)]
            return []
        raise AssertionError(f"Unexpected query: {sql}")

    def fetch_hour_bucket(self, *args):
        return None

    def fetch_beacon_windows(self, *args):
        if self.fail_at == "beacon_read":
            raise RuntimeError("simulated beacon query failure")
        return [], 0

    def upsert_baselines(self, rows):
        if self.fail_at == "baseline_write":
            raise RuntimeError("simulated baseline upsert failure")
        return len(rows)

    def insert_alert(self, alert, lock_key):
        self.insert_calls += 1
        if self.fail_at == "alert_write" and not self.failed_once:
            self.failed_once = True
            raise RuntimeError("simulated alert write failure")
        if self.fail_at == "partial_alert_write" and self.insert_calls == 2 and not self.failed_once:
            self.failed_once = True
            raise RuntimeError("simulated second alert write failure")
        key = (alert["scenario_tag"], alert["flow_id"])
        if key in self.inserted:
            return False
        self.inserted.add(key)
        return True


def make_worker(db: FakeDatabase) -> Worker:
    settings = Settings(database_url="postgresql://test/db", batch_size=10,
                        baseline_refresh_seconds=3600, backfill_interval_seconds=3600)
    return Worker(db, settings)


class TestWorkerRetry(unittest.TestCase):
    def test_empty_inventory_skips_new_device_detection_without_blocking_other_work(self):
        db = FakeDatabase("empty_assets")
        worker = make_worker(db)

        stats = worker.cycle()

        self.assertEqual(stats["alerts_found"], 1)
        self.assertEqual(db.inserted, {("dns_smuggling", 1)})
        self.assertEqual(worker.last_id, 1)

    def test_required_read_and_write_failures_do_not_advance_any_cursor(self):
        for failure in ("profiles", "assets", "beacon_read", "alert_write", "baseline_refresh", "baseline_write"):
            with self.subTest(failure=failure):
                db = FakeDatabase(failure)
                worker = make_worker(db)
                with self.assertRaises(RuntimeError):
                    worker.cycle()
                self.assertEqual(worker.last_id, 0)
                self.assertEqual(worker.backfill_cursor, 0)
                self.assertFalse(worker.backfill_active)
                self.assertEqual(worker.last_backfill, 0.0)
                self.assertEqual(worker.last_baseline_refresh, 0.0)

    def test_retry_after_partial_alert_commit_is_idempotent(self):
        db = FakeDatabase("partial_alert_write", [dns_flow(1), dns_flow(2)])
        worker = make_worker(db)
        with self.assertRaises(RuntimeError):
            worker.cycle()
        self.assertEqual(worker.last_id, 0)
        self.assertEqual(len(db.inserted), 1)

        stats = worker.cycle()
        self.assertEqual(len(db.inserted), 2)
        self.assertEqual(worker.last_id, 2)
        self.assertEqual(stats["alerts_inserted"], 1)


if __name__ == "__main__":
    unittest.main()
