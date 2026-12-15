from __future__ import annotations

import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo

from app.baseline import baseline_threshold, calculate_profiles
from app.config import Settings
from app.detectors import beacon_groups, dns_alerts, dns_suspicious, new_device_alerts, night_bucket_alerts


def flow(fid: int, ts: datetime, **kwargs) -> dict:
    return {"id": fid, "ts": ts, "src_ip": "10.40.0.10", "src_zone": "office_lan",
            "dst_ip": "10.10.0.66", "dst_zone": "internet", "dst_port": 443,
            "proto": "tcp", "service": "ssl", "orig_bytes": 100, "dns_query": None, **kwargs}


class TestBaseline(unittest.TestCase):
    def test_daily_samples_are_not_zero_filled_and_require_minimum(self):
        rows = [dict(src_zone="office_lan", dst_zone="internet", hour_of_day=2, proto="tcp",
                     daily_bytes=value, daily_flows=2) for value in (100, 200, 300)]
        self.assertEqual(calculate_profiles(rows, 4), [])
        profile = calculate_profiles(rows, 3)[0]
        self.assertEqual(profile[:4], ("office_lan", "internet", 2, "tcp"))
        self.assertEqual(profile[4], 200)
        self.assertEqual(profile[8], 3)

    def test_threshold_rejects_insufficient_or_malformed_baseline(self):
        self.assertIsNone(baseline_threshold({"sample_days": 2, "avg_bytes": 1, "std_bytes": 1}, 3, 3))
        self.assertIsNone(baseline_threshold({"sample_days": 5, "avg_bytes": None, "std_bytes": 1}, 3, 3))


class TestDetectors(unittest.TestCase):
    zone = ZoneInfo("Asia/Jakarta")

    def test_night_upload_compares_hour_total_to_matching_profile(self):
        # 02:00 Asia/Jakarta; 19:00 UTC previous day.
        ts = datetime(2026, 1, 2, 19, 5, tzinfo=timezone.utc)
        records = [flow(1, ts), flow(2, ts + timedelta(minutes=5), orig_bytes=200)]
        profile = {("office_lan", "internet", 2, "tcp"): {"sample_days": 7, "avg_bytes": 200, "std_bytes": 0}}
        alerts = night_bucket_alerts(records, profile, self.zone, 22, 6, 3, 7)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["policy_rule_id"], "POL-02")
        self.assertEqual(night_bucket_alerts([flow(3, ts, orig_bytes=100)], profile, self.zone, 22, 6, 3, 7), [])
        self.assertEqual(night_bucket_alerts([flow(4, ts, orig_bytes=None)], profile, self.zone, 22, 6, 3, 7), [])
        invalid_profiles = [
            {**profile[('office_lan', 'internet', 2, 'tcp')], "std_bytes": -1},
            {**profile[('office_lan', 'internet', 2, 'tcp')], "avg_bytes": -1},
            {**profile[('office_lan', 'internet', 2, 'tcp')], "sample_days": 6},
        ]
        for invalid in invalid_profiles:
            with self.subTest(invalid=invalid):
                self.assertEqual(
                    night_bucket_alerts(records, {('office_lan', 'internet', 2, 'tcp'): invalid},
                                        self.zone, 22, 6, 3, 7),
                    [],
                )

    def test_beaconing_cv_and_normal_irregular_traffic(self):
        start = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        regular = [flow(i + 1, start + timedelta(minutes=i)) for i in range(8)]
        self.assertEqual(len(beacon_groups(regular, 30, 8, 0.1)), 1)
        irregular = [flow(i + 20, start + timedelta(seconds=v)) for i, v in enumerate((0, 5, 31, 39, 95, 101, 220, 223))]
        self.assertEqual(beacon_groups(irregular, 30, 8, 0.1), [])
        self.assertEqual(beacon_groups(regular[:3], 30, 8, 0.1), [])

    def test_dns_entropy_and_length_threshold(self):
        suspicious, entropy, length = dns_suspicious("aB129xYzQwErT7uP.test.lab", 16, 3.8)
        self.assertTrue(suspicious)
        self.assertGreater(entropy, 3.8)
        self.assertGreaterEqual(length, 16)
        self.assertFalse(dns_suspicious("www.example.com", 32, 3.8)[0])
        dns = flow(1, datetime.now(timezone.utc), service="dns", dns_query="4a6f686e446f655f5365637265745f44617461393837.exfil-c2.lab")
        self.assertEqual(len(dns_alerts([dns], 32, 3.8)), 1)
        self.assertEqual(dns_alerts([flow(3, datetime.now(timezone.utc), src_ip="bad-ip", service="dns",
                                          dns_query=dns["dns_query"])], 32, 3.8), [])
        self.assertEqual(dns_alerts([flow(2, datetime.now(timezone.utc), service="dns", dns_query=None)], 32, 3.8), [])
        for malformed in ("x" * 64 + ".example", "a..example", "!" * 40 + ".example", "x" * 250 + ".example"):
            self.assertFalse(dns_suspicious(malformed, 32, 3.8)[0], malformed)

    def test_invalid_ip_is_ignored_and_beacon_groups_are_independent(self):
        start = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        flows = []
        for group, dst in enumerate(("10.10.0.66", "10.10.0.77")):
            flows.extend(flow(group * 10 + i + 1, start + timedelta(minutes=i), dst_ip=dst) for i in range(8))
        flows.append(flow(100, start, src_ip="not-an-ip"))
        self.assertEqual(len(beacon_groups(flows, 30, 8, 0.1)), 2)
        self.assertEqual(new_device_alerts([flow(101, start, src_ip="invalid")], {}), [])

    def test_new_device_uses_ip_inventory_and_skips_authorized(self):
        ts = datetime.now(timezone.utc)
        flows = [flow(1, ts), flow(2, ts + timedelta(seconds=1), src_ip="10.40.0.99"),
                 flow(3, ts + timedelta(seconds=2), src_ip="10.40.0.100")]
        alerts = new_device_alerts(flows, {"10.40.0.10": True, "10.40.0.100": False})
        self.assertEqual([item["src_ip"] for item in alerts], ["10.40.0.99", "10.40.0.100"])
        self.assertTrue(all(item["policy_rule_id"] == "POL-05" for item in alerts))

    def test_bad_timestamps_and_missing_flow_data_do_not_alert(self):
        bad = flow(1, datetime.now(timezone.utc))
        bad["ts"] = "not-a-timestamp"
        bad["orig_bytes"] = None
        self.assertEqual(beacon_groups([bad], 30, 3, 0.1), [])
        self.assertEqual(new_device_alerts([bad], {}), [])


class TestConfiguration(unittest.TestCase):
    def test_float_thresholds_reject_non_finite_values(self):
        for name in ("BEACON_MAX_CV", "DNS_ENTROPY_THRESHOLD", "NIGHT_UPLOAD_STDDEV_MULTIPLIER"):
            for value in ("NaN", "inf", "-inf"):
                env = {"DATABASE_URL": "postgresql://test/db", name: value}
                with self.subTest(name=name, value=value), patch.dict(os.environ, env, clear=True):
                    with self.assertRaises(ValueError):
                        Settings.from_env()

if __name__ == "__main__":
    unittest.main()
