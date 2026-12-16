import os
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone
from psycopg2.extras import RealDictCursor

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.db import get_connection, upsert_flows, wait_for_db

NORMAL_FLOWS = [
    ("10.40.0.10", "10.20.0.10", 80, "tcp", "http", "SF"),          # office_lan -> dmz
    ("10.40.0.11", "10.20.0.53", 53, "udp", "dns", "SF"),           # office_lan -> dmz DNS
    ("10.20.0.10", "10.30.0.10", 5432, "tcp", "postgresql", "SF"),  # dmz -> data_zone
    ("10.40.0.10", "10.10.0.10", 443, "tcp", "ssl", "SF"),          # office_lan -> internet
    ("10.50.0.10", "10.20.0.10", 22, "tcp", "ssh", "SF"),           # mgmt_zone -> dmz
]

BENIGN_DOMAINS = [
    ("portal.its.ac.id", "A"),
    ("api.internal.local", "A"),
    ("repo.ubuntu.com", "AAAA"),
]


def generate_demo_flows(normal_count: int = 60):
    now = datetime.now(timezone.utc)
    records = []

    # 1. Trafik normal
    for _ in range(normal_count):
        src_ip, dst_ip, dst_port, proto, service, state = random.choice(NORMAL_FLOWS)
        ts = (now - timedelta(minutes=random.randint(1, 180))).isoformat()
        orig_bytes = random.randint(400, 60_000)
        resp_bytes = random.randint(1_500, 350_000)
        dns_query, dns_qtype = (None, None)
        if service == "dns":
            dns_query, dns_qtype = random.choice(BENIGN_DOMAINS)

        records.append(
            {
                "ts": ts,
                "uid": f"Cnorm{uuid.uuid4().hex[:13]}",
                "src_ip": src_ip,
                "src_port": random.randint(40000, 65000),
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "proto": proto,
                "service": service,
                "orig_bytes": orig_bytes,
                "resp_bytes": resp_bytes,
                "total_bytes": orig_bytes + resp_bytes,
                "duration": round(random.uniform(0.02, 5.0), 3),
                "conn_state": state,
                "dns_query": dns_query,
                "dns_qtype": dns_qtype,
            }
        )

    # 2. POL-01: Malicious IP Contact (10.40.0.10 -> 10.10.0.66)
    records.append(
        {
            "ts": now.isoformat(),
            "uid": f"Cpol01{uuid.uuid4().hex[:12]}",
            "src_ip": "10.40.0.10",
            "src_port": 51001,
            "dst_ip": "10.10.0.66",
            "dst_port": 4444,
            "proto": "tcp",
            "service": "ssl",
            "orig_bytes": 4200,
            "resp_bytes": 18500,
            "total_bytes": 22700,
            "duration": 3.4,
            "conn_state": "SF",
            "dns_query": None,
            "dns_qtype": None,
        }
    )

    # 3. POL-02: Night Upload (data_zone 10.30.0.10 -> 10.10.0.77 ~150 MB)
    night_ts = now.replace(hour=2, minute=15, second=0, microsecond=0).isoformat()
    records.append(
        {
            "ts": night_ts,
            "uid": f"Cpol02{uuid.uuid4().hex[:12]}",
            "src_ip": "10.30.0.10",
            "src_port": 51234,
            "dst_ip": "10.10.0.77",
            "dst_port": 443,
            "proto": "tcp",
            "service": "ssl",
            "orig_bytes": 157_286_400,
            "resp_bytes": 12_040,
            "total_bytes": 157_298_440,
            "duration": 42.5,
            "conn_state": "SF",
            "dns_query": None,
            "dns_qtype": None,
        }
    )

    # 4. POL-03: Beaconing (6 koneksi periodik setiap 60 detik ke 10.10.0.66)
    for i in range(6):
        beacon_ts = (now - timedelta(seconds=60 * (6 - i))).isoformat()
        records.append(
            {
                "ts": beacon_ts,
                "uid": f"Cpol03{uuid.uuid4().hex[:12]}",
                "src_ip": "10.40.0.11",
                "src_port": 52000 + i,
                "dst_ip": "10.10.0.66",
                "dst_port": 8443,
                "proto": "tcp",
                "service": "ssl",
                "orig_bytes": 512,
                "resp_bytes": 256,
                "total_bytes": 768,
                "duration": 0.15,
                "conn_state": "SF",
                "dns_query": None,
                "dns_qtype": None,
            }
        )

    # 5. POL-04: DNS Smuggling (subdomain panjang TXT query)
    records.append(
        {
            "ts": now.isoformat(),
            "uid": f"Cpol04{uuid.uuid4().hex[:12]}",
            "src_ip": "10.40.0.11",
            "src_port": 53112,
            "dst_ip": "10.10.0.77",
            "dst_port": 53,
            "proto": "udp",
            "service": "dns",
            "orig_bytes": 340,
            "resp_bytes": 120,
            "total_bytes": 460,
            "duration": 0.04,
            "conn_state": "SF",
            "dns_query": "a9f8e7d6c5b4a39281706f5e4d3c2b1a9f8e7d6c5b4a3928170.exfil.lab-c2.local",
            "dns_qtype": "TXT",
        }
    )

    # 6. POL-05: New Device (10.40.0.99 belum terdaftar di known_assets)
    records.append(
        {
            "ts": now.isoformat(),
            "uid": f"Cpol05{uuid.uuid4().hex[:12]}",
            "src_ip": "10.40.0.99",
            "src_port": 49152,
            "dst_ip": "10.30.0.10",
            "dst_port": 5432,
            "proto": "tcp",
            "service": "postgresql",
            "orig_bytes": 1200,
            "resp_bytes": 4800,
            "total_bytes": 6000,
            "duration": 0.45,
            "conn_state": "SF",
            "dns_query": None,
            "dns_qtype": None,
        }
    )

    return records


def print_top_talks(limit: int = 5):
    with get_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT src_ip, src_zone, dst_ip, dst_zone, proto, flow_count, total_bytes
                FROM v_who_talks_to_whom
                ORDER BY total_bytes DESC
                LIMIT %s;
                """,
                (limit,),
            )
            for row in cur.fetchall():
                print(
                    f"{row['src_ip']} ({row['src_zone']}) -> {row['dst_ip']} ({row['dst_zone']}) | "
                    f"{row['proto']} | {row['flow_count']} flows | {row['total_bytes']} bytes"
                )


if __name__ == "__main__":
    wait_for_db()
    flows = generate_demo_flows(normal_count=60)
    saved = upsert_flows(flows)
    print(f"[Simulator Naila] Berhasil memasukkan {saved} flow records (normal + POL-01..05).\n")
    print("=== Top 5 Who-Talks-To-Whom (View Rifki) ===")
    print_top_talks(limit=5)