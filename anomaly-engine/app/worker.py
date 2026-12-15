"""Bounded polling worker; commits in-memory cursors only after a full cycle succeeds."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from app.baseline import BaselineBuilder
from app.config import Settings
from app.db import Database
from app.detectors import beacon_groups, dns_alerts, new_device_alerts, night_bucket_alerts, parse_timestamp

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("anomaly_engine")


class Worker:
    def __init__(self, db: Database, settings: Settings):
        self.db, self.settings = db, settings
        self.zone = ZoneInfo(settings.timezone)
        self.baseline = BaselineBuilder(db, settings.timezone, settings.baseline_lookback_days,
                                        settings.baseline_min_sample_days)
        self.last_id = 0
        self.backfill_cursor = 0
        self.backfill_active = False
        self.last_backfill = 0.0
        self.last_baseline_refresh = 0.0

    def cycle(self) -> dict[str, int]:
        now = datetime.now(timezone.utc)
        monotonic = time.monotonic()
        cutoff = now - timedelta(hours=self.settings.replay_overlap_hours)
        # Reserve part of the bounded work budget for a rolling historical backfill.
        live_limit = max(1, self.settings.batch_size // 2)
        backfill_limit = self.settings.batch_size - live_limit
        live_rows = self.db.fetch_all(
            """SELECT id, ts, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto,
                      service, orig_bytes, resp_bytes, total_bytes, duration, dns_query
               FROM flows WHERE id > %s AND ts >= %s AND ts <= %s
               ORDER BY id ASC LIMIT %s""",
            (self.last_id, cutoff, now, live_limit),
        )
        next_last_id = max((int(row["id"]) for row in live_rows), default=self.last_id)

        next_backfill_active = self.backfill_active
        next_backfill_cursor = self.backfill_cursor
        next_last_backfill = self.last_backfill
        if not next_backfill_active and monotonic - self.last_backfill >= self.settings.backfill_interval_seconds:
            next_backfill_active, next_backfill_cursor = True, 0
        backfill_rows: list[dict] = []
        if next_backfill_active:
            backfill_rows = self.db.fetch_all(
                """SELECT id, ts, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto,
                          service, orig_bytes, resp_bytes, total_bytes, duration, dns_query
                   FROM flows WHERE id > %s AND ts >= %s AND ts <= %s
                   ORDER BY id ASC LIMIT %s""",
                (next_backfill_cursor, now - timedelta(hours=self.settings.backfill_lookback_hours),
                 now, backfill_limit),
            )
            if backfill_rows:
                next_backfill_cursor = max(int(row["id"]) for row in backfill_rows)
                if len(backfill_rows) < backfill_limit:
                    next_backfill_active, next_backfill_cursor, next_last_backfill = False, 0, monotonic
            else:
                next_backfill_active, next_backfill_cursor, next_last_backfill = False, 0, monotonic

        flow_map = {int(row["id"]): row for row in (*live_rows, *backfill_rows)}
        flows = [flow_map[key] for key in sorted(flow_map)]

        profiles = self.db.fetch_all(
            """SELECT src_zone, dst_zone, hour_of_day, proto, avg_bytes, std_bytes,
                      sample_days, updated_at FROM baseline_profiles"""
        )
        fresh_after = now - timedelta(hours=self.settings.baseline_max_age_hours)
        profiles = [row for row in profiles if row.get("updated_at") and row["updated_at"] >= fresh_after]
        profile_map = {(row["src_zone"], row["dst_zone"], int(row["hour_of_day"]), row["proto"]): row
                       for row in profiles}

        # Resolve each candidate against its complete, closed local-hour bucket.
        hour_buckets = {}
        local_now = now.astimezone(self.zone)
        current_hour = local_now.replace(minute=0, second=0, microsecond=0)
        for flow in flows:
            ts = parse_timestamp(flow.get("ts"))
            if (not ts or flow.get("src_zone") not in {"data_zone", "office_lan"}
                    or flow.get("dst_zone") != "internet" or not flow.get("proto")):
                continue
            local = ts.astimezone(self.zone)
            bucket_start = local.replace(minute=0, second=0, microsecond=0)
            key = (flow["src_zone"], flow["dst_zone"], flow["proto"], bucket_start)
            if bucket_start < current_hour and key not in hour_buckets:
                complete = self.db.fetch_hour_bucket(
                    *key[:3], bucket_start.astimezone(timezone.utc),
                    (bucket_start + timedelta(hours=1)).astimezone(timezone.utc),
                )
                if complete:
                    hour_buckets[key] = complete
        findings = night_bucket_alerts(
            list(hour_buckets.values()), profile_map, self.zone, self.settings.night_start_hour,
            self.settings.night_end_hour, self.settings.night_stddev_multiplier,
            self.settings.baseline_min_sample_days,
        )

        beacon_flows, incomplete_groups = self.db.fetch_beacon_windows(
            flows, self.settings.beacon_window_minutes, self.settings.beacon_max_flows_per_group
        )
        if incomplete_groups:
            logger.warning("Skipped %d beacon endpoint windows exceeding BEACON_MAX_FLOWS_PER_GROUP=%d",
                           incomplete_groups, self.settings.beacon_max_flows_per_group)
        findings += beacon_groups(beacon_flows, self.settings.beacon_window_minutes,
                                  self.settings.beacon_min_observations, self.settings.beacon_max_cv)
        findings += dns_alerts(flows, self.settings.dns_label_length_threshold,
                               self.settings.dns_entropy_threshold)

        try:
            asset_rows = self.db.fetch_all("SELECT ip_address, is_authorized FROM known_assets")
        except Exception:
            logger.exception("known_assets read failed; retrying this batch without advancing its cursor")
            raise
        if not asset_rows:
            logger.warning("known_assets is empty; skipping new_device detection")
        else:
            assets = {row["ip_address"]: bool(row["is_authorized"]) for row in asset_rows}
            findings += new_device_alerts(flows, assets)

        inserted = 0
        for alert in findings:
            lock_key = (f"new_device:{alert['src_ip']}" if alert["scenario_tag"] == "new_device"
                        else f"{alert['scenario_tag']}:{alert['flow_id']}")
            try:
                inserted += int(self.db.insert_alert(alert, lock_key))
            except Exception:
                logger.exception("Alert write failed; retrying batch without advancing its cursor")
                raise

        refreshed = 0
        refresh_baseline = monotonic - self.last_baseline_refresh >= self.settings.baseline_refresh_seconds
        if refresh_baseline:
            try:
                refreshed = self.baseline.refresh(now)
            except Exception:
                logger.exception("Baseline refresh failed; retrying batch without advancing its cursor")
                raise

        # Publish cursors and timers only after every required read/write succeeded.
        self.last_id = next_last_id
        self.backfill_cursor = next_backfill_cursor
        self.backfill_active = next_backfill_active
        self.last_backfill = next_last_backfill
        if refresh_baseline:
            self.last_baseline_refresh = monotonic
        return {"flows_read": len(flows), "alerts_found": len(findings),
                "alerts_inserted": inserted, "baseline_profiles_upserted": refreshed,
                "backfill_active": int(self.backfill_active)}

    def run_forever(self) -> None:
        logger.info("Anomaly engine started timezone=%s; replay overlap=%sh; backfill=%sh every %ss",
                    self.settings.timezone, self.settings.replay_overlap_hours,
                    self.settings.backfill_lookback_hours, self.settings.backfill_interval_seconds)
        while True:
            try:
                logger.info("Cycle complete: %s", self.cycle())
            except Exception:
                logger.exception("Worker cycle failed; cursors were not advanced")
            time.sleep(self.settings.poll_interval_seconds)


def main() -> None:
    settings = Settings.from_env()
    Worker(Database(settings.database_url), settings).run_forever()


if __name__ == "__main__":
    main()
