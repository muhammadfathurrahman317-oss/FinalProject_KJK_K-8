"""PostgreSQL access layer. All input values use bound parameters."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

import psycopg2
from psycopg2.extras import RealDictCursor


class Database:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    @contextmanager
    def connection(self) -> Iterator[Any]:
        conn = psycopg2.connect(self.dsn, cursor_factory=RealDictCursor)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def fetch_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            return [dict(row) for row in cur.fetchall()]

    def fetch_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            row = cur.fetchone()
            return dict(row) if row else None

    def upsert_baselines(self, profiles: list[tuple[Any, ...]]) -> int:
        if not profiles:
            return 0
        sql = """
            INSERT INTO baseline_profiles
                (src_zone, dst_zone, hour_of_day, proto, avg_bytes, std_bytes,
                 avg_flow_count, std_flow_count, sample_days, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
            ON CONFLICT (src_zone, dst_zone, hour_of_day, proto) DO UPDATE SET
                avg_bytes = EXCLUDED.avg_bytes,
                std_bytes = EXCLUDED.std_bytes,
                avg_flow_count = EXCLUDED.avg_flow_count,
                std_flow_count = EXCLUDED.std_flow_count,
                sample_days = EXCLUDED.sample_days,
                updated_at = NOW()
        """
        with self.connection() as conn, conn.cursor() as cur:
            cur.executemany(sql, profiles)
        return len(profiles)

    def fetch_hour_bucket(self, src_zone: str, dst_zone: str, proto: str,
                          start_utc: datetime, end_utc: datetime) -> dict[str, Any] | None:
        """Return full bucket sum and deterministic anchor flow for one closed hour."""
        sql = """SELECT f.id, f.ts, f.src_ip, f.src_zone, f.dst_ip, f.dst_zone, f.dst_port,
                        f.proto, f.service, b.total_bytes AS orig_bytes, f.dns_query
                 FROM flows f JOIN (
                   SELECT MIN(id) AS anchor_id, SUM(orig_bytes)::bigint AS total_bytes
                   FROM flows WHERE src_zone = %s AND dst_zone = %s AND proto = %s
                     AND ts >= %s AND ts < %s
                 ) b ON b.anchor_id = f.id"""
        return self.fetch_one(sql, (src_zone, dst_zone, proto, start_utc, end_utc))

    def fetch_beacon_windows(
        self, candidates: list[dict[str, Any]], window_minutes: int, max_flows_per_group: int
    ) -> tuple[list[dict[str, Any]], int]:
        """Fetch candidate endpoint windows, with a cap applied independently per group."""
        seconds = window_minutes * 60
        windows: set[tuple[Any, ...]] = set()
        for flow in candidates:
            ts = flow.get("ts")
            if not isinstance(ts, datetime) or ts.tzinfo is None:
                continue
            index = int(ts.timestamp() // seconds)
            start = datetime.fromtimestamp(index * seconds, timezone.utc)
            windows.add((flow["src_ip"], flow["dst_ip"], flow.get("dst_port"), flow["proto"],
                         start, start + timedelta(seconds=seconds)))
        if not windows:
            return [], 0

        values_sql = ", ".join([
            "(%s::varchar(45), %s::varchar(45), %s::integer, %s::varchar(16), %s::timestamptz, %s::timestamptz)"
        ] * len(windows))
        params: list[Any] = [value for row in windows for value in row]
        params.append(max_flows_per_group + 1)
        sql = f"""WITH requested(src_ip,dst_ip,dst_port,proto,window_start,window_end) AS
                    (VALUES {values_sql}), ranked AS (
                  SELECT f.id, f.ts, f.src_ip, f.src_zone, f.dst_ip, f.dst_zone,
                         f.dst_port, f.proto, r.window_start,
                         COUNT(*) OVER (PARTITION BY r.src_ip,r.dst_ip,r.dst_port,r.proto,r.window_start) AS group_count,
                         ROW_NUMBER() OVER (PARTITION BY r.src_ip,r.dst_ip,r.dst_port,r.proto,r.window_start
                                            ORDER BY f.ts,f.id) AS row_number
                  FROM requested r JOIN flows f
                    ON f.src_ip = r.src_ip AND f.dst_ip = r.dst_ip
                   AND f.dst_port IS NOT DISTINCT FROM r.dst_port AND f.proto = r.proto
                   AND f.ts >= r.window_start AND f.ts < r.window_end
                  WHERE f.src_zone IN ('office_lan','dmz','data_zone') AND f.dst_zone = 'internet'
                )
                SELECT * FROM ranked WHERE row_number <= %s
                ORDER BY window_start,src_ip,dst_ip,dst_port,proto,ts,id"""
        rows = self.fetch_all(sql, tuple(params))
        incomplete = set()
        complete_rows = []
        for row in rows:
            key = (row["src_ip"], row["dst_ip"], row["dst_port"], row["proto"], row["window_start"])
            if int(row["group_count"]) > max_flows_per_group:
                incomplete.add(key)
            else:
                complete_rows.append(row)
        if incomplete:
            complete_rows = [row for row in complete_rows
                             if (row["src_ip"], row["dst_ip"], row["dst_port"], row["proto"], row["window_start"]) not in incomplete]
        return complete_rows, len(incomplete)

    def insert_alert(self, alert: dict[str, Any], lock_key: str) -> bool:
        """Serialize an idempotency key, then insert only if absent."""
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (lock_key,))
            if alert["scenario_tag"] == "new_device":
                cur.execute(
                    """SELECT 1 FROM alerts a
                       WHERE a.alert_source IN ('anomaly_engine','correlated')
                         AND a.scenario_tag = %s AND a.src_ip = %s
                         AND (a.triage_status IN ('OPEN','INVESTIGATING')
                              OR a.flow_id = %s OR %s <= a.updated_at) LIMIT 1""",
                    (alert["scenario_tag"], alert["src_ip"], alert["flow_id"], alert["ts"]),
                )
            else:
                cur.execute(
                    """SELECT 1 FROM alerts WHERE alert_source IN ('anomaly_engine','correlated')
                       AND scenario_tag = %s AND flow_id = %s LIMIT 1""",
                    (alert["scenario_tag"], alert["flow_id"]),
                )
            if cur.fetchone():
                return False
            cur.execute(
                """INSERT INTO alerts
                   (ts, flow_id, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto,
                    dns_query, alert_source, scenario_tag, threat_type, severity,
                    policy_rule_id, summary, enriched_by_ti, created_at, updated_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s,
                           'anomaly_engine', %s, %s, %s, %s, %s, FALSE, NOW(), NOW())""",
                (alert["ts"], alert["flow_id"], alert["src_ip"], alert["src_zone"],
                 alert["dst_ip"], alert["dst_zone"], alert["dst_port"], alert["proto"],
                 alert.get("dns_query"), alert["scenario_tag"], alert["threat_type"],
                 alert["severity"], alert["policy_rule_id"], alert["summary"]),
            )
        return True
