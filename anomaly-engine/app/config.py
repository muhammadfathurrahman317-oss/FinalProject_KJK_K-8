"""Validated environment configuration for the anomaly engine."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def _int(name: str, default: int, minimum: int = 1) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not math.isfinite(value) or value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return value


def _float(name: str, default: float, minimum: float = 0.0) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be numeric") from exc
    if not math.isfinite(value) or value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return value


@dataclass(frozen=True)
class Settings:
    database_url: str
    timezone: str = "Asia/Jakarta"
    baseline_lookback_days: int = 14
    baseline_min_sample_days: int = 7
    baseline_refresh_seconds: int = 3600
    baseline_max_age_hours: int = 48
    poll_interval_seconds: int = 10
    batch_size: int = 500
    replay_overlap_hours: int = 48
    backfill_lookback_hours: int = 168
    backfill_interval_seconds: int = 3600
    night_start_hour: int = 22
    night_end_hour: int = 6
    night_stddev_multiplier: float = 3.0
    beacon_window_minutes: int = 30
    beacon_min_observations: int = 8
    beacon_max_cv: float = 0.10
    beacon_max_flows_per_group: int = 128
    dns_label_length_threshold: int = 32
    dns_entropy_threshold: float = 3.8

    @classmethod
    def from_env(cls) -> "Settings":
        database_url = os.getenv("DATABASE_URL", "").strip()
        if not database_url.startswith(("postgresql://", "postgres://")):
            raise ValueError("DATABASE_URL must use postgresql:// or postgres://")
        timezone = os.getenv("DETECTION_TIMEZONE", "Asia/Jakarta").strip()
        try:
            ZoneInfo(timezone)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"Unknown DETECTION_TIMEZONE: {timezone}") from exc
        start = _int("NIGHT_WINDOW_START_HOUR", 22, 0)
        end = _int("NIGHT_WINDOW_END_HOUR", 6, 0)
        if start > 23 or end > 23 or start == end:
            raise ValueError("Night window hours must be different values in 0..23")
        return cls(
            database_url=database_url,
            timezone=timezone,
            baseline_lookback_days=_int("BASELINE_LOOKBACK_DAYS", 14),
            baseline_min_sample_days=_int("BASELINE_MIN_SAMPLE_DAYS", 7),
            baseline_refresh_seconds=_int("BASELINE_REFRESH_SECONDS", 3600),
            baseline_max_age_hours=_int("BASELINE_MAX_AGE_HOURS", 48),
            poll_interval_seconds=_int("POLL_INTERVAL_SECONDS", 10),
            batch_size=_int("FLOW_BATCH_SIZE", 500, 2),
            replay_overlap_hours=_int("FLOW_REPLAY_OVERLAP_HOURS", 48),
            backfill_lookback_hours=_int("BACKFILL_LOOKBACK_HOURS", 168),
            backfill_interval_seconds=_int("BACKFILL_INTERVAL_SECONDS", 3600),
            night_start_hour=start,
            night_end_hour=end,
            night_stddev_multiplier=_float("NIGHT_UPLOAD_STDDEV_MULTIPLIER", 3.0),
            beacon_window_minutes=_int("BEACON_WINDOW_MINUTES", 30),
            beacon_min_observations=_int("BEACON_MIN_OBSERVATIONS", 8, 3),
            beacon_max_cv=_float("BEACON_MAX_CV", 0.10),
            beacon_max_flows_per_group=_int("BEACON_MAX_FLOWS_PER_GROUP", 128),
            dns_label_length_threshold=_int("DNS_LABEL_LENGTH_THRESHOLD", 32),
            dns_entropy_threshold=_float("DNS_ENTROPY_THRESHOLD", 3.8),
        )
