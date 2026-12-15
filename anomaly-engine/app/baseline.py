"""Daily/hourly baseline aggregation using only completed observed days."""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, time, timedelta, timezone
from statistics import mean, pstdev
from zoneinfo import ZoneInfo

from app.db import Database


def calculate_profiles(rows: list[dict], minimum_days: int) -> list[tuple]:
    """Reduce daily buckets to schema profiles; absent days are never zero-filled."""
    grouped: dict[tuple, list[tuple[float, float]]] = defaultdict(list)
    for row in rows:
        try:
            key = (row["src_zone"], row["dst_zone"], int(row["hour_of_day"]), row["proto"])
            byte_count, flow_count = float(row["daily_bytes"]), float(row["daily_flows"])
        except (KeyError, TypeError, ValueError):
            continue
        if not math.isfinite(byte_count) or not math.isfinite(flow_count) or byte_count < 0 or flow_count <= 0:
            continue
        grouped[key].append((byte_count, flow_count))
    result = []
    for key, samples in grouped.items():
        if len(samples) < minimum_days:
            continue
        bytes_daily, flows_daily = zip(*samples)
        result.append((*key, mean(bytes_daily), pstdev(bytes_daily), mean(flows_daily),
                       pstdev(flows_daily), len(samples)))
    return result


class BaselineBuilder:
    def __init__(self, db: Database, timezone_name: str, lookback_days: int, minimum_days: int):
        self.db = db
        self.zone = ZoneInfo(timezone_name)
        self.lookback_days = lookback_days
        self.minimum_days = minimum_days

    def refresh(self, now: datetime | None = None) -> int:
        local_now = (now or datetime.now(timezone.utc)).astimezone(self.zone)
        end_local = datetime.combine(local_now.date(), time.min, self.zone)
        start_local = end_local - timedelta(days=self.lookback_days)
        rows = self.db.fetch_all(
            """SELECT f.src_zone, f.dst_zone,
                      EXTRACT(HOUR FROM (f.ts AT TIME ZONE %s))::int AS hour_of_day,
                      f.proto,
                      (f.ts AT TIME ZONE %s)::date AS sample_date,
                      SUM(f.orig_bytes)::double precision AS daily_bytes,
                      COUNT(*)::double precision AS daily_flows
               FROM flows f
               WHERE f.ts >= %s AND f.ts < %s AND f.ts < %s
                 AND f.orig_bytes IS NOT NULL
                 AND NOT EXISTS (
                   SELECT 1 FROM alerts a
                   JOIN flows anomalous ON anomalous.id = a.flow_id
                   WHERE a.alert_source IN ('anomaly_engine','correlated')
                     AND a.scenario_tag IN ('night_upload','beaconing','dns_smuggling','new_device')
                     AND anomalous.src_zone = f.src_zone
                     AND anomalous.dst_zone = f.dst_zone
                     AND anomalous.proto = f.proto
                     AND (anomalous.ts AT TIME ZONE %s)::date = (f.ts AT TIME ZONE %s)::date
                     AND EXTRACT(HOUR FROM (anomalous.ts AT TIME ZONE %s)) =
                         EXTRACT(HOUR FROM (f.ts AT TIME ZONE %s))
                 )
               GROUP BY f.src_zone, f.dst_zone, f.proto, sample_date, hour_of_day""",
            (self.zone.key, self.zone.key, start_local.astimezone(timezone.utc),
             end_local.astimezone(timezone.utc), end_local.astimezone(timezone.utc),
             self.zone.key, self.zone.key, self.zone.key, self.zone.key),
        )
        profiles = self.db.upsert_baselines(calculate_profiles(rows, self.minimum_days))
        return profiles


def baseline_threshold(profile: dict, multiplier: float, minimum_days: int) -> float | None:
    try:
        if int(profile["sample_days"]) < minimum_days:
            return None
        avg, std = float(profile["avg_bytes"]), float(profile["std_bytes"])
        if not math.isfinite(avg) or not math.isfinite(std) or avg < 0 or std < 0:
            return None
        return avg + multiplier * std
    except (KeyError, TypeError, ValueError):
        return None
