"""Pure detection helpers. They do not access or mutate shared data."""

from __future__ import annotations

import math
import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from statistics import mean, pstdev
from typing import Any

from app.baseline import baseline_threshold

INTERNAL_ZONES = {"office_lan", "dmz", "data_zone"}


def _valid_flow_ips(flow: dict) -> bool:
    try:
        source, destination = flow["src_ip"], flow["dst_ip"]
        if not isinstance(source, str) or not isinstance(destination, str):
            return False
        ipaddress.ip_address(source)
        ipaddress.ip_address(destination)
        return True
    except (KeyError, TypeError, ValueError):
        return False


def parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime) or value.tzinfo is None:
        return None
    return value


def night_bucket_alerts(flows: list[dict], profiles: dict[tuple, dict], zone, start_hour: int,
                        end_hour: int, multiplier: float, minimum_days: int) -> list[dict]:
    buckets: dict[tuple, list[dict]] = defaultdict(list)
    incomplete: set[tuple] = set()
    for flow in flows:
        ts = parse_timestamp(flow.get("ts"))
        if not ts or not _valid_flow_ips(flow) or flow.get("src_zone") not in {"data_zone", "office_lan"} or flow.get("dst_zone") != "internet":
            continue
        local = ts.astimezone(zone)
        if not (local.hour >= start_hour or local.hour < end_hour):
            continue
        try:
            key = (flow["src_zone"], flow["dst_zone"], local.hour, flow["proto"])
        except (KeyError, TypeError):
            continue
        try:
            byte_count = flow.get("orig_bytes")
            if byte_count is None or int(byte_count) < 0:
                incomplete.add((local.date(), *key))
                continue
        except (TypeError, ValueError, OverflowError):
            incomplete.add((local.date(), *key))
            continue
        buckets[(local.date(), *key)].append(flow)
    alerts = []
    for (_date, *key), records in buckets.items():
        if (_date, *key) in incomplete:
            continue
        profile = profiles.get(tuple(key))
        if not profile:
            continue
        try:
            threshold = baseline_threshold(profile, multiplier, minimum_days)
            if threshold is None:
                continue
            total = sum(int(row["orig_bytes"]) for row in records)
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
        if not math.isfinite(threshold) or threshold < 0 or total <= threshold:
            continue
        anchor = min(records, key=lambda row: row["id"])
        alerts.append(make_alert(anchor, "night_upload", "off_hours_exfiltration", "HIGH", "POL-02",
                                 f"Hourly upload total {total} bytes exceeded comparable baseline threshold {threshold:.0f} bytes."))
    return alerts


def beacon_groups(flows: list[dict], window_minutes: int, minimum: int, max_cv: float) -> list[dict]:
    groups: dict[tuple, list[tuple[datetime, dict]]] = defaultdict(list)
    window = timedelta(minutes=window_minutes)
    for flow in flows:
        ts = parse_timestamp(flow.get("ts"))
        if not ts or not _valid_flow_ips(flow) or flow.get("src_zone") not in INTERNAL_ZONES or flow.get("dst_zone") != "internet":
            continue
        try:
            key = (flow["src_ip"], flow["dst_ip"], flow.get("dst_port"), flow.get("proto"))
        except (KeyError, TypeError):
            continue
        groups[key].append((ts, flow))
    alerts = []
    for (src_ip, dst_ip, _port, _proto), records in groups.items():
        records.sort(key=lambda item: item[0])
        # Fixed epoch-aligned windows yield the same dedupe anchor after restart.
        windows: dict[int, list[tuple[datetime, dict]]] = defaultdict(list)
        for item in records:
            index = int(item[0].timestamp() // window.total_seconds())
            windows[index].append(item)
        for sample in windows.values():
            if len(sample) < minimum:
                continue
            intervals = [(sample[i + 1][0] - sample[i][0]).total_seconds() for i in range(len(sample) - 1)]
            if not intervals or any(delta <= 0 for delta in intervals):
                continue
            average = mean(intervals)
            cv = pstdev(intervals) / average if average else math.inf
            if cv <= max_cv:
                anchor = min((row for _, row in sample), key=lambda row: row["id"])
                alerts.append(make_alert(anchor, "beaconing", "periodic_beaconing", "MEDIUM", "POL-03",
                                         f"Repeated external connections have interval CV {cv:.3f} across {len(sample)} observations."))
    return alerts


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text.lower())
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def dns_suspicious(query: Any, length_threshold: int, entropy_threshold: float) -> tuple[bool, float, int]:
    if not isinstance(query, str):
        return False, 0.0, 0
    name = query[:-1] if query.endswith(".") else query
    if not name or len(name) > 253:
        return False, 0.0, 0
    raw_labels = name.split(".")
    if len(raw_labels) < 2 or any(not label for label in raw_labels):
        return False, 0.0, 0
    labels = []
    for raw_label in raw_labels:
        try:
            label = raw_label.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False, 0.0, 0
        if len(label) > 63 or label.startswith("-") or label.endswith("-") or not re.fullmatch(r"[a-z0-9_-]+", label):
            return False, 0.0, 0
        labels.append(label)
    if len(".".join(labels)) > 253:
        return False, 0.0, 0
    label = max(labels[:-1], key=len)
    entropy = shannon_entropy(label)
    return len(label) >= length_threshold or entropy >= entropy_threshold, entropy, len(label)


def dns_alerts(flows: list[dict], length_threshold: int, entropy_threshold: float) -> list[dict]:
    alerts = []
    for flow in flows:
        query = flow.get("dns_query")
        suspicious, entropy, length = dns_suspicious(query, length_threshold, entropy_threshold)
        if (suspicious and flow.get("service") == "dns" and parse_timestamp(flow.get("ts"))
                and _valid_flow_ips(flow)):
            alerts.append(make_alert(flow, "dns_smuggling", "dns_tunneling_indicator", "MEDIUM", "POL-04",
                                     f"DNS label indicator: length={length}, Shannon entropy={entropy:.3f} bits/character.", query))
    return alerts


def new_device_alerts(flows: list[dict], assets: dict[str, bool]) -> list[dict]:
    alerts = []
    seen_ips = set()
    normalized_assets = {}
    for asset_ip, authorized in assets.items():
        try:
            normalized_assets[ipaddress.ip_address(asset_ip).compressed] = authorized
        except (TypeError, ValueError):
            continue

    def order_key(row: dict) -> tuple:
        parsed = parse_timestamp(row.get("ts"))
        return (parsed is None, parsed.timestamp() if parsed else 0, row.get("id", 0))

    for flow in sorted(flows, key=order_key):
        if flow.get("src_zone") not in INTERNAL_ZONES or not parse_timestamp(flow.get("ts")) or not _valid_flow_ips(flow):
            continue
        ip = ipaddress.ip_address(flow["src_ip"]).compressed
        if normalized_assets.get(ip) is True or ip in seen_ips:
            continue
        seen_ips.add(ip)
        status = "not registered" if ip not in normalized_assets else "marked unauthorized"
        normalized_flow = {**flow, "src_ip": ip}
        alerts.append(make_alert(normalized_flow, "new_device", "unauthorized_device", "MEDIUM", "POL-05",
                                 f"Source IP {ip} is {status} in known_assets (IP is a temporary device identity)."))
    return alerts


def make_alert(flow: dict, scenario: str, threat_type: str, severity: str, policy: str,
               summary: str, dns_query: str | None = None) -> dict:
    return {"ts": flow["ts"], "flow_id": flow.get("id"), "src_ip": flow["src_ip"],
            "src_zone": flow.get("src_zone") or "unknown", "dst_ip": flow["dst_ip"],
            "dst_zone": flow.get("dst_zone") or "unknown", "dst_port": flow.get("dst_port"),
            "proto": flow.get("proto"), "dns_query": dns_query or flow.get("dns_query"),
            "scenario_tag": scenario, "threat_type": threat_type, "severity": severity,
            "policy_rule_id": policy, "summary": summary}
