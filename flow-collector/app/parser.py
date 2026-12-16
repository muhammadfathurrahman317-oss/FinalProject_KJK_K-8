import ipaddress
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.config import ZONE_CIDRS


def fallback_zone_from_ip(ip_str: str) -> str:
    """Memetakan IP ke 5 zona sesuai schema.sql jika belum ada di known_assets."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        for zone_name, cidrs in ZONE_CIDRS.items():
            for cidr in cidrs:
                if ip_obj in ipaddress.ip_network(cidr, strict=False):
                    return zone_name
        if not ip_obj.is_private:
            return "internet"
        return "unknown"
    except ValueError:
        return "unknown"


def _epoch_to_iso(ts_val: Any) -> str:
    if isinstance(ts_val, str) and "T" in ts_val:
        return ts_val
    try:
        return datetime.fromtimestamp(float(ts_val), tz=timezone.utc).isoformat()
    except (ValueError, TypeError):
        return datetime.now(timezone.utc).isoformat()


def parse_zeek_conn_line(line: str) -> Optional[Dict[str, Any]]:
    """Parsing 1 baris Zeek conn.log (JSON atau TSV) ke kolom tabel flows."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    if line.startswith("{"):
        try:
            d = json.loads(line)
            uid = d.get("uid")
            if not uid:
                return None

            orig_bytes = int(d.get("orig_bytes") or 0)
            resp_bytes = int(d.get("resp_bytes") or 0)
            service_raw = d.get("service")
            conn_state_raw = d.get("conn_state")

            return {
                "ts": _epoch_to_iso(d.get("ts")),
                "uid": str(uid)[:64],
                "src_ip": str(d.get("id.orig_h", "0.0.0.0")),
                "src_port": int(d.get("id.orig_p") or 0),
                "dst_ip": str(d.get("id.resp_h", "0.0.0.0")),
                "dst_port": int(d.get("id.resp_p") or 0),
                "proto": str(d.get("proto") or "tcp").lower()[:16],
                "service": str(service_raw).lower()[:32] if service_raw else None,
                "orig_bytes": orig_bytes,
                "resp_bytes": resp_bytes,
                "total_bytes": orig_bytes + resp_bytes,
                "duration": float(d.get("duration") or 0.0),
                "conn_state": str(conn_state_raw)[:16] if conn_state_raw else None,
                "dns_query": None,
                "dns_qtype": None,
            }
        except (json.JSONDecodeError, ValueError, TypeError):
            return None

    cols = line.split("\t")
    if len(cols) < 12:
        return None
    try:
        orig_bytes = 0 if cols[9] == "-" else int(cols[9])
        resp_bytes = 0 if cols[10] == "-" else int(cols[10])
        duration = 0.0 if cols[8] == "-" else float(cols[8])
        service = None if cols[7] == "-" else cols[7].lower()[:32]
        conn_state = None if cols[11] == "-" else cols[11][:16]

        return {
            "ts": _epoch_to_iso(cols[0]),
            "uid": cols[1][:64],
            "src_ip": cols[2],
            "src_port": int(cols[3]),
            "dst_ip": cols[4],
            "dst_port": int(cols[5]),
            "proto": cols[6].lower()[:16],
            "service": service,
            "orig_bytes": orig_bytes,
            "resp_bytes": resp_bytes,
            "total_bytes": orig_bytes + resp_bytes,
            "duration": duration,
            "conn_state": conn_state,
            "dns_query": None,
            "dns_qtype": None,
        }
    except (ValueError, IndexError):
        return None


def parse_zeek_dns_line(line: str) -> Optional[Dict[str, Any]]:
    """Parsing 1 baris Zeek dns.log (JSON atau TSV) untuk memperkaya dns_query & dns_qtype."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    if line.startswith("{"):
        try:
            d = json.loads(line)
            uid = d.get("uid")
            query = d.get("query")
            if not uid or not query:
                return None

            qtype_raw = d.get("qtype_name")
            return {
                "ts": _epoch_to_iso(d.get("ts")),
                "uid": str(uid)[:64],
                "src_ip": str(d.get("id.orig_h", "0.0.0.0")),
                "src_port": int(d.get("id.orig_p") or 0),
                "dst_ip": str(d.get("id.resp_h", "0.0.0.0")),
                "dst_port": int(d.get("id.resp_p") or 53),
                "proto": str(d.get("proto") or "udp").lower()[:16],
                "service": "dns",
                "orig_bytes": 0,
                "resp_bytes": 0,
                "total_bytes": 0,
                "duration": 0.0,
                "conn_state": None,
                "dns_query": str(query),
                "dns_qtype": str(qtype_raw)[:16] if qtype_raw else None,
            }
        except (json.JSONDecodeError, ValueError, TypeError):
            return None

    cols = line.split("\t")
    if len(cols) < 10 or cols[9] == "-":
        return None
    try:
        qtype_name = cols[13][:16] if len(cols) > 13 and cols[13] != "-" else None
        return {
            "ts": _epoch_to_iso(cols[0]),
            "uid": cols[1][:64],
            "src_ip": cols[2],
            "src_port": int(cols[3]),
            "dst_ip": cols[4],
            "dst_port": int(cols[5] or 53),
            "proto": (cols[6] or "udp").lower()[:16],
            "service": "dns",
            "orig_bytes": 0,
            "resp_bytes": 0,
            "total_bytes": 0,
            "duration": 0.0,
            "conn_state": None,
            "dns_query": cols[9],
            "dns_qtype": qtype_name,
        }
    except (ValueError, IndexError):
        return None