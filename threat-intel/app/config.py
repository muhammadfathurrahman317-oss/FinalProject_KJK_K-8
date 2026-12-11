"""Configuration loaded from environment variables with safe defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SQLITE_PATH = BASE_DIR / "data" / "local_dev.db"
DEFAULT_CUSTOM_IOC_PATH = BASE_DIR / "data" / "custom_iocs.json"


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str
    custom_ioc_path: Path
    enable_public_feeds: bool
    enable_background_worker: bool
    scan_interval_seconds: int
    sync_interval_minutes: int
    feed_timeout_seconds: int
    max_entries_per_feed: int
    dns_entropy_threshold: float
    dns_label_length_threshold: int
    abuseipdb_api_key: str

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_url=os.getenv(
                "DATABASE_URL", f"sqlite:///{DEFAULT_SQLITE_PATH}"
            ),
            custom_ioc_path=Path(
                os.getenv("CUSTOM_IOC_PATH", str(DEFAULT_CUSTOM_IOC_PATH))
            ),
            enable_public_feeds=_as_bool(os.getenv("ENABLE_PUBLIC_FEEDS"), True),
            enable_background_worker=_as_bool(
                os.getenv("ENABLE_BACKGROUND_WORKER"), True
            ),
            scan_interval_seconds=int(os.getenv("SCAN_INTERVAL_SECONDS", "5")),
            sync_interval_minutes=int(os.getenv("SYNC_INTERVAL_MINUTES", "60")),
            feed_timeout_seconds=int(os.getenv("FEED_TIMEOUT_SECONDS", "15")),
            max_entries_per_feed=int(os.getenv("MAX_ENTRIES_PER_FEED", "3000")),
            dns_entropy_threshold=float(os.getenv("DNS_ENTROPY_THRESHOLD", "3.8")),
            dns_label_length_threshold=int(
                os.getenv("DNS_LABEL_LENGTH_THRESHOLD", "32")
            ),
            abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY", "").strip(),
        )
