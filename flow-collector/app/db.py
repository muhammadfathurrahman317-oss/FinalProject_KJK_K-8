import time
from typing import Any, Dict, List
import psycopg2
from psycopg2.extras import execute_values

from app.config import DATABASE_URL
from app.parser import fallback_zone_from_ip

_ASSET_CACHE: Dict[str, str] = {}
_LAST_CACHE_REFRESH: float = 0.0
CACHE_TTL_SEC = 15.0


def get_connection():
    return psycopg2.connect(DATABASE_URL)


def wait_for_db(max_retries: int = 30, delay: float = 2.0) -> None:
    """Menunggu container postgres siap menerima koneksi."""
    for attempt in range(1, max_retries + 1):
        try:
            with get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1;")
            return
        except psycopg2.OperationalError as exc:
            print(f"[DB] Menunggu PostgreSQL siap ({attempt}/{max_retries}): {exc}")
            time.sleep(delay)
    raise RuntimeError("Gagal terhubung ke PostgreSQL setelah beberapa percobaan.")


def _refresh_asset_cache(conn) -> None:
    global _ASSET_CACHE, _LAST_CACHE_REFRESH
    now = time.time()
    if (now - _LAST_CACHE_REFRESH) < CACHE_TTL_SEC and _ASSET_CACHE:
        return
    with conn.cursor() as cur:
        cur.execute("SELECT ip_address, zone FROM known_assets;")
        _ASSET_CACHE = {row[0]: row[1] for row in cur.fetchall()}
    _LAST_CACHE_REFRESH = now


def resolve_zone(ip_address: str, conn) -> str:
    """Ambil zona dari known_assets, atau fallback CIDR (tanpa auto-insert agar POL-05 berfungsi)."""
    _refresh_asset_cache(conn)
    if ip_address in _ASSET_CACHE:
        return _ASSET_CACHE[ip_address]
    return fallback_zone_from_ip(ip_address)


def _deduplicate_batch_by_uid(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Menggabungkan entri conn.log dan dns.log yang memiliki uid sama dalam 1 batch."""
    by_uid: Dict[str, Dict[str, Any]] = {}
    for rec in records:
        uid = rec.get("uid")
        if not uid:
            continue
        if uid not in by_uid:
            by_uid[uid] = dict(rec)
        else:
            existing = by_uid[uid]
            if rec.get("total_bytes", 0) > 0:
                existing["orig_bytes"] = rec["orig_bytes"]
                existing["resp_bytes"] = rec["resp_bytes"]
                existing["total_bytes"] = rec["total_bytes"]
                existing["duration"] = rec["duration"]
                existing["conn_state"] = rec.get("conn_state") or existing.get("conn_state")
            if rec.get("service") and (not existing.get("service") or existing.get("service") == "dns"):
                existing["service"] = rec["service"]
            if rec.get("dns_query"):
                existing["dns_query"] = rec["dns_query"]
            if rec.get("dns_qtype"):
                existing["dns_qtype"] = rec["dns_qtype"]
    return list(by_uid.values())


def upsert_flows(records: List[Dict[str, Any]]) -> int:
    """Menyimpan batch flow records ke tabel `flows` dengan ti_checked = FALSE."""
    if not records:
        return 0

    with get_connection() as conn:
        seen_known_ips = set()
        for rec in records:
            src_ip = rec["src_ip"]
            dst_ip = rec["dst_ip"]
            rec["src_zone"] = resolve_zone(src_ip, conn)
            rec["dst_zone"] = resolve_zone(dst_ip, conn)
            if src_ip in _ASSET_CACHE:
                seen_known_ips.add(src_ip)
            if dst_ip in _ASSET_CACHE:
                seen_known_ips.add(dst_ip)

        deduped = _deduplicate_batch_by_uid(records)
        if not deduped:
            return 0

        insert_columns = """
            (ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone,
             proto, service, orig_bytes, resp_bytes, total_bytes, duration,
             conn_state, dns_query, dns_qtype, ti_checked)
        """

        values = [
            (
                r["ts"],
                r["uid"],
                r["src_ip"],
                r["src_port"],
                r["src_zone"],
                r["dst_ip"],
                r["dst_port"],
                r["dst_zone"],
                r["proto"],
                r["service"],
                r["orig_bytes"],
                r["resp_bytes"],
                r["total_bytes"],
                r["duration"],
                r["conn_state"],
                r["dns_query"],
                r["dns_qtype"],
                False,
            )
            for r in deduped
        ]

        query_upsert = f"""
            INSERT INTO flows {insert_columns}
            VALUES %s
            ON CONFLICT (uid) DO UPDATE SET
                ts          = LEAST(flows.ts, EXCLUDED.ts),
                service     = COALESCE(NULLIF(EXCLUDED.service, 'dns'), flows.service, EXCLUDED.service),
                orig_bytes  = GREATEST(flows.orig_bytes, EXCLUDED.orig_bytes),
                resp_bytes  = GREATEST(flows.resp_bytes, EXCLUDED.resp_bytes),
                total_bytes = GREATEST(flows.total_bytes, EXCLUDED.total_bytes),
                duration    = GREATEST(flows.duration, EXCLUDED.duration),
                conn_state  = COALESCE(EXCLUDED.conn_state, flows.conn_state),
                dns_query   = COALESCE(EXCLUDED.dns_query, flows.dns_query),
                dns_qtype   = COALESCE(EXCLUDED.dns_qtype, flows.dns_qtype),
                ti_checked  = CASE
                    WHEN EXCLUDED.dns_query IS NOT NULL AND flows.dns_query IS NULL THEN FALSE
                    ELSE flows.ti_checked
                END;
        """

        with conn.cursor() as cur:
            execute_values(cur, query_upsert, values)
            if seen_known_ips:
                cur.execute(
                    "UPDATE known_assets SET last_seen = NOW() WHERE ip_address = ANY(%s);",
                    (list(seen_known_ips),),
                )

        conn.commit()
        return len(deduped)