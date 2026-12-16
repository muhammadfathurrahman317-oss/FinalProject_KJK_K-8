from __future__ import annotations

import json
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, pstdev
from zoneinfo import ZoneInfo

from app.parser import parse_zeek_conn_line
from scripts.simulate_flows import generate_demo_flows


class TestSimulatorAnomalyTimestamps(unittest.TestCase):
    detection_zone = ZoneInfo("Asia/Jakarta")
    fixed_now = datetime(2026, 12, 16, 19, 30, tzinfo=timezone.utc)

    def scenario_flows(self, prefix: str, records: list[dict]) -> list[dict]:
        return [record for record in records if record["uid"].startswith(prefix)]

    def test_beacon_has_nine_regular_connections_in_one_detector_window(self):
        records = generate_demo_flows(normal_count=0, now=self.fixed_now)
        beacon_flows = self.scenario_flows("Cpol03", records)

        self.assertEqual(len(beacon_flows), 9)
        self.assertEqual(
            {
                (flow["src_ip"], flow["dst_ip"], flow["dst_port"], flow["proto"])
                for flow in beacon_flows
            },
            {("10.40.0.11", "10.10.0.66", 8443, "tcp")},
        )

        timestamps = [datetime.fromisoformat(flow["ts"]) for flow in beacon_flows]
        self.assertTrue(all(timestamp.utcoffset() is not None for timestamp in timestamps))
        window_ids = {int(timestamp.timestamp() // (30 * 60)) for timestamp in timestamps}
        self.assertEqual(len(window_ids), 1)

        intervals = [
            (later - earlier).total_seconds()
            for earlier, later in zip(timestamps, timestamps[1:])
        ]
        self.assertEqual(len(intervals), 8)
        self.assertEqual(set(intervals), {60.0})
        coefficient_of_variation = pstdev(intervals) / mean(intervals)
        self.assertLessEqual(coefficient_of_variation, 0.10)

    def test_night_upload_time_survives_collector_and_anomaly_timestamp_parsing(self):
        records = generate_demo_flows(normal_count=0, now=self.fixed_now)
        night_flow = self.scenario_flows("Cpol02", records)[0]
        generated_timestamp = datetime.fromisoformat(night_flow["ts"])

        self.assertIsNotNone(generated_timestamp.utcoffset())
        self.assertEqual(generated_timestamp, datetime(2026, 12, 15, 19, 15, tzinfo=timezone.utc))
        local_timestamp = generated_timestamp.astimezone(self.detection_zone)
        self.assertEqual(local_timestamp.isoformat(), "2026-12-16T02:15:00+07:00")
        self.assertTrue(local_timestamp.hour >= 22 or local_timestamp.hour < 6)

        zeek_line = json.dumps(
            {
                "ts": night_flow["ts"],
                "uid": night_flow["uid"],
                "id.orig_h": night_flow["src_ip"],
                "id.orig_p": night_flow["src_port"],
                "id.resp_h": night_flow["dst_ip"],
                "id.resp_p": night_flow["dst_port"],
                "proto": night_flow["proto"],
                "service": night_flow["service"],
                "orig_bytes": night_flow["orig_bytes"],
                "resp_bytes": night_flow["resp_bytes"],
            }
        )
        collector_flow = parse_zeek_conn_line(zeek_line)
        self.assertIsNotNone(collector_flow)
        self.assertEqual(collector_flow["ts"], night_flow["ts"])

        anomaly_engine_dir = Path(__file__).resolve().parents[2] / "anomaly-engine"
        parser_check = (
            "import sys; "
            "from zoneinfo import ZoneInfo; "
            "from app.detectors import parse_timestamp; "
            "value = parse_timestamp(sys.argv[1]); "
            "assert value is not None and value.utcoffset() is not None; "
            "local = value.astimezone(ZoneInfo('Asia/Jakarta')); "
            "assert local.hour == 2; "
            "print(value.isoformat() + '|' + local.isoformat())"
        )
        result = subprocess.run(
            [sys.executable, "-c", parser_check, collector_flow["ts"]],
            cwd=anomaly_engine_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("|2026-12-16T02:15:00+07:00", result.stdout)


if __name__ == "__main__":
    unittest.main()
