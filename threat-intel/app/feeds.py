"""Threat Intelligence feed collector (public OSINT feeds + custom lab IOCs).

Public feeds used (all free, no API key required):
- Feodo Tracker (abuse.ch): active botnet Command & Control (C2) IPv4 addresses
- Spamhaus DROP: hijacked/malicious CIDR netblocks
- Emerging Threats Compromised IPs: known compromised attacking hosts
- URLhaus Hostfile (abuse.ch): active malware distribution domains

Plus optional AbuseIPDB single-IP lookup when ABUSEIPDB_API_KEY is configured,
and local custom lab IOCs (data/custom_iocs.json) for deterministic demo testing.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from app.config import Settings
from app.db import Database

logger = logging.getLogger(__name__)

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)

PUBLIC_FEEDS: list[dict[str, Any]] = [
    {
        "name": "feodo_tracker",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "parser": "ip_list",
        "threat_type": "botnet_c2",
        "severity": "CRITICAL",
        "confidence": 95,
        "mitre_attack": "T1071.001",
        "description": "IP terindikasi sebagai server C2 botnet aktif berdasarkan Feodo Tracker (abuse.ch).",
    },
    {
        "name": "spamhaus_drop",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "parser": "spamhaus_cidr",
        "threat_type": "spamhaus_drop",
        "severity": "HIGH",
        "confidence": 92,
        "mitre_attack": "T1595",
        "description": "Rentang CIDR berbahaya / dibajak berdasarkan daftar Spamhaus DROP.",
    },
    {
        "name": "emerging_threats",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "parser": "ip_list",
        "threat_type": "compromised_host",
        "severity": "HIGH",
        "confidence": 85,
        "mitre_attack": "T1595",
        "description": "IP host terkompromi yang dilaporkan aktif menyerang (Emerging Threats).",
    },
    {
        "name": "urlhaus_domains",
        "url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt",
        "parser": "hostfile_domains",
        "threat_type": "malware_host",
        "severity": "HIGH",
        "confidence": 90,
        "mitre_attack": "T1105",
        "description": "Domain distribusi malware aktif dari URLhaus (malware-filter mirror).",
    },
]


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_valid_cidr(value: str) -> bool:
    if "/" not in value:
        return False
    try:
        ipaddress.ip_network(value.strip(), strict=False)
        return True
    except ValueError:
        return False


def is_valid_domain(value: str) -> bool:
    cleaned = value.strip().lower().rstrip(".")
    return bool(DOMAIN_REGEX.match(cleaned))


def parse_ip_list(raw_text: str, feed_meta: dict[str, Any], limit: int) -> list[dict[str, Any]]:
    """Parse plain-text newline-delimited IP lists (ignoring `#` comments)."""
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in raw_text.splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned or cleaned in seen:
            continue
        if is_valid_ip(cleaned):
            seen.add(cleaned)
            items.append(
                {
                    "indicator": cleaned,
                    "indicator_type": "ip",
                    "threat_type": feed_meta["threat_type"],
                    "severity": feed_meta["severity"],
                    "confidence": feed_meta["confidence"],
                    "source": feed_meta["name"],
                    "mitre_attack": feed_meta["mitre_attack"],
                    "description": feed_meta["description"],
                }
            )
            if len(items) >= limit:
                break
    return items


def parse_spamhaus_cidr(
    raw_text: str, feed_meta: dict[str, Any], limit: int
) -> list[dict[str, Any]]:
    """Parse Spamhaus DROP format (`1.10.16.0/20 ; SBL256894`)."""
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in raw_text.splitlines():
        cleaned = line.split(";", 1)[0].strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        if is_valid_cidr(cleaned):
            normalized = str(ipaddress.ip_network(cleaned, strict=False))
            if normalized in seen:
                continue
            seen.add(normalized)
            items.append(
                {
                    "indicator": normalized,
                    "indicator_type": "cidr",
                    "threat_type": feed_meta["threat_type"],
                    "severity": feed_meta["severity"],
                    "confidence": feed_meta["confidence"],
                    "source": feed_meta["name"],
                    "mitre_attack": feed_meta["mitre_attack"],
                    "description": feed_meta["description"],
                }
            )
            if len(items) >= limit:
                break
    return items


def parse_hostfile_domains(
    raw_text: str, feed_meta: dict[str, Any], limit: int
) -> list[dict[str, Any]]:
    """Parse hosts-file format (`127.0.0.1 malicious.example.com`)."""
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    ignored = {"localhost", "localhost.localdomain", "broadcasthost"}
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("!", "#")):
            continue
        cleaned = stripped.split("#", 1)[0].strip()
        if not cleaned:
            continue
        parts = cleaned.split()
        candidate = parts[1] if len(parts) >= 2 else parts[0]
        candidate = candidate.lower().rstrip(".")
        if candidate in ignored or candidate in seen:
            continue
        if is_valid_domain(candidate):
            seen.add(candidate)
            items.append(
                {
                    "indicator": candidate,
                    "indicator_type": "domain",
                    "threat_type": feed_meta["threat_type"],
                    "severity": feed_meta["severity"],
                    "confidence": feed_meta["confidence"],
                    "source": feed_meta["name"],
                    "mitre_attack": feed_meta["mitre_attack"],
                    "description": feed_meta["description"],
                }
            )
            if len(items) >= limit:
                break
    return items


def load_custom_iocs(path: Path) -> list[dict[str, Any]]:
    """Load local custom lab IOCs from JSON file."""
    if not path.exists():
        logger.warning("Custom IOC file not found: %s", path)
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    valid: list[dict[str, Any]] = []
    for item in data:
        itype = item.get("indicator_type", "").lower()
        ind = item.get("indicator", "").strip()
        if itype == "ip" and not is_valid_ip(ind):
            continue
        if itype == "cidr" and not is_valid_cidr(ind):
            continue
        if itype == "domain" and not is_valid_domain(ind):
            continue
        valid.append(item)
    return valid


def fetch_url_text(url: str, timeout: int) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "NetworkFlowWatch-TI/1.0 (ITS Network Security Lab)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def sync_all_feeds(
    db: Database,
    settings: Settings,
    include_public: bool | None = None,
) -> dict[str, Any]:
    """Synchronize custom lab IOCs and (optionally) public OSINT feeds into DB."""
    use_public = settings.enable_public_feeds if include_public is None else include_public
    summary: dict[str, Any] = {"sources": {}, "total_upserted": 0, "errors": []}

    # 1. Always load Custom Lab IOCs first (guarantees demo readiness even offline)
    custom_iocs = load_custom_iocs(settings.custom_ioc_path)
    custom_count = db.upsert_iocs(custom_iocs)
    summary["sources"]["custom_lab_ioc"] = custom_count
    summary["total_upserted"] += custom_count

    if not use_public:
        return summary

    parsers = {
        "ip_list": parse_ip_list,
        "spamhaus_cidr": parse_spamhaus_cidr,
        "hostfile_domains": parse_hostfile_domains,
    }

    # 2. Fetch public OSINT feeds with graceful fallback per feed
    for feed in PUBLIC_FEEDS:
        name = feed["name"]
        try:
            raw_text = fetch_url_text(feed["url"], timeout=settings.feed_timeout_seconds)
            parser_fn = parsers[feed["parser"]]
            parsed = parser_fn(raw_text, feed, limit=settings.max_entries_per_feed)
            count = db.upsert_iocs(parsed)
            summary["sources"][name] = count
            summary["total_upserted"] += count
            logger.info("Synced %d IOCs from %s", count, name)
        except Exception as exc:  # noqa: BLE001 — partial feed failure must not crash service
            msg = f"{name}: {exc}"
            logger.warning("Failed to fetch public feed %s", msg)
            summary["sources"][name] = 0
            summary["errors"].append(msg)

    return summary


def lookup_abuseipdb_optional(ip: str, api_key: str, timeout: int = 8) -> dict[str, Any] | None:
    """Optional live reputation check via AbuseIPDB for public routable IPs only."""
    if not api_key:
        return None
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return None
    # Never send private/lab IPs to external third-party APIs
    if not ip_obj.is_global:
        return None

    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": "90"})
    req = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/check?{query}",
        headers={"Key": api_key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        data = payload.get("data", {})
        score = int(data.get("abuseConfidenceScore", 0))
        if score < 25:
            return None
        severity = "CRITICAL" if score >= 85 else ("HIGH" if score >= 50 else "MEDIUM")
        return {
            "indicator": ip,
            "indicator_type": "ip",
            "threat_type": "abuseipdb_reported",
            "severity": severity,
            "confidence": score,
            "source": "abuseipdb",
            "mitre_attack": "T1595",
            "description": (
                f"AbuseIPDB melaporkan IP ini dengan skor kepercayaan {score}% "
                f"({data.get('totalReports', 0)} laporan, ISP: {data.get('isp', 'unknown')})."
            ),
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("AbuseIPDB optional lookup failed for %s: %s", ip, exc)
        return None
