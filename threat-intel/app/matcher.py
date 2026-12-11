"""Fast in-memory Threat Intelligence matcher + DNS smuggling entropy analyzer.

Supports:
- O(1) exact IPv4 / IPv6 matching
- CIDR subnet matching using Python's built-in `ipaddress` module
- Exact domain & parent-domain suffix matching (catches random subdomains in DNS smuggling)
- Shannon entropy & label-length heuristics for DNS query smuggling inspection
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter
from typing import Any

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _rank_ioc(ioc: dict[str, Any]) -> tuple[int, int]:
    return (
        SEVERITY_RANK.get(str(ioc.get("severity", "LOW")).upper(), 1),
        int(ioc.get("confidence", 0)),
    )


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def analyze_dns_query(
    query: str | None,
    entropy_threshold: float = 3.8,
    label_length_threshold: int = 32,
) -> dict[str, Any]:
    """Analyze a DNS query name for DNS smuggling / tunneling characteristics."""
    if not query or not query.strip():
        return {
            "suspicious": False,
            "query": None,
            "max_label_length": 0,
            "max_label_entropy": 0.0,
            "total_length": 0,
        }

    cleaned = query.strip().lower().rstrip(".")
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    # Inspect subdomain labels (everything except the last 2 TLD/base labels if present)
    subdomain_labels = labels[:-2] if len(labels) > 2 else labels[:1]
    max_len = max((len(lbl) for lbl in subdomain_labels), default=0)
    max_ent = max((shannon_entropy(lbl) for lbl in subdomain_labels), default=0.0)

    is_suspicious = (
        max_len >= label_length_threshold
        or (max_len >= 18 and max_ent >= entropy_threshold)
        or len(cleaned) >= 80
    )
    return {
        "suspicious": is_suspicious,
        "query": cleaned,
        "max_label_length": max_len,
        "max_label_entropy": round(max_ent, 2),
        "total_length": len(cleaned),
    }


class ThreatIntelMatcher:
    """In-memory index over active rows from the `threat_intel` table."""

    def __init__(self, iocs: list[dict[str, Any]] | None = None) -> None:
        self.ip_map: dict[str, dict[str, Any]] = {}
        self.cidr_list: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, dict[str, Any]]] = []
        self.domain_map: dict[str, dict[str, Any]] = {}
        if iocs:
            self.load(iocs)

    def load(self, iocs: list[dict[str, Any]]) -> None:
        """Rebuild fast lookup structures from a list of IOC dicts."""
        ip_map: dict[str, dict[str, Any]] = {}
        cidr_list: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, dict[str, Any]]] = []
        domain_map: dict[str, dict[str, Any]] = {}

        for raw in iocs:
            if not raw.get("is_active", True):
                continue
            itype = str(raw["indicator_type"]).lower()
            ind = str(raw["indicator"]).strip().lower().rstrip(".")

            if itype == "ip":
                prev = ip_map.get(ind)
                if prev is None or _rank_ioc(raw) > _rank_ioc(prev):
                    ip_map[ind] = raw
            elif itype == "cidr":
                try:
                    net = ipaddress.ip_network(ind, strict=False)
                    cidr_list.append((net, raw))
                except ValueError:
                    continue
            elif itype == "domain":
                prev = domain_map.get(ind)
                if prev is None or _rank_ioc(raw) > _rank_ioc(prev):
                    domain_map[ind] = raw

        # Sort CIDRs highest severity/confidence first so first match is strongest
        cidr_list.sort(key=lambda pair: _rank_ioc(pair[1]), reverse=True)

        self.ip_map = ip_map
        self.cidr_list = cidr_list
        self.domain_map = domain_map

    def match_ip(self, ip: str | None) -> dict[str, Any] | None:
        """Check an IP against exact IP entries first, then CIDR ranges."""
        if not ip:
            return None
        cleaned = ip.strip().lower()
        exact = self.ip_map.get(cleaned)
        if exact is not None:
            return {**exact, "match_type": "exact_ip", "matched_value": cleaned}

        try:
            ip_obj = ipaddress.ip_address(cleaned)
        except ValueError:
            return None

        for net, ioc in self.cidr_list:
            if ip_obj.version == net.version and ip_obj in net:
                return {**ioc, "match_type": "cidr_subnet", "matched_value": cleaned}
        return None

    def match_domain(self, domain: str | None) -> dict[str, Any] | None:
        """Check a domain against exact match or parent-domain suffix match."""
        if not domain:
            return None
        cleaned = domain.strip().lower().rstrip(".")
        if not cleaned:
            return None

        parts = cleaned.split(".")
        # Walk from full FQDN up to 2-label parent domain (e.g., a.b.exfil-c2.lab -> exfil-c2.lab)
        for idx in range(len(parts) - 1):
            candidate = ".".join(parts[idx:])
            ioc = self.domain_map.get(candidate)
            if ioc is not None:
                match_type = "exact_domain" if idx == 0 else "parent_domain_suffix"
                return {**ioc, "match_type": match_type, "matched_value": cleaned}
        return None

    def match_flow(
        self,
        src_ip: str | None,
        dst_ip: str | None,
        dns_query: str | None = None,
    ) -> dict[str, Any] | None:
        """Return the highest-priority TI hit across dst_ip, src_ip, and dns_query."""
        candidates: list[dict[str, Any]] = []

        dst_hit = self.match_ip(dst_ip)
        if dst_hit:
            candidates.append({**dst_hit, "matched_field": "dst_ip"})

        src_hit = self.match_ip(src_ip)
        if src_hit:
            candidates.append({**src_hit, "matched_field": "src_ip"})

        dns_hit = self.match_domain(dns_query)
        if dns_hit:
            candidates.append({**dns_hit, "matched_field": "dns_query"})

        if not candidates:
            return None

        candidates.sort(key=_rank_ioc, reverse=True)
        return candidates[0]
