"""End-to-end standalone demo simulator for Idea 7: Network Flow Watch (Threat Intel Module).

Simulates:
- Normal baseline flows (no false alarms)
- Card 1: Beaconing (Yusuf anomaly + Fathur C2 TI correlation)
- Card 2: Night upload (Yusuf anomaly + Fathur Exfiltration TI correlation)
- Card 3: DNS smuggling (Direct TI parent-domain suffix match + Shannon entropy)
- Card 4: New device (Yusuf anomaly + Fathur behavioral triage note + manual analyst note)
- Bonus : CIDR subnet Threat Intel hit (203.0.113.45 -> 203.0.113.0/24)

Usage:
    python3 scripts/simulate_demo.py --offline
    python3 scripts/simulate_demo.py --online
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import Settings
from app.db import Database, utc_now_iso
from app.enricher import ThreatIntelService


def seed_demo_traffic(db: Database) -> dict[str, int]:
    """Insert realistic flows (from Naila) and anomaly alerts (from Yusuf) for all 4 Idea 7 cards."""
    now = utc_now_iso()
    flow_ids: dict[str, int] = {}

    sample_flows = [
        # Normal traffic (should NOT trigger alerts)
        (
            "normal_web",
            "2026-12-11T09:10:00+00:00",
            "UID-NORM-001",
            "10.40.0.10", 51200, "office_lan",
            "10.20.0.10", 443, "dmz",
            "tcp", "ssl", 2400, 18500, 20900, 1.2, "SF", None, None,
        ),
        (
            "normal_dns",
            "2026-12-11T09:11:00+00:00",
            "UID-NORM-002",
            "10.40.0.10", 53120, "office_lan",
            "10.20.0.53", 53, "dmz",
            "udp", "dns", 72, 128, 200, 0.02, "SF", "www.its.ac.id", "A",
        ),
        # Card 1: Beaconing (Office PC -> C2 server 10.10.0.66)
        (
            "beaconing",
            "2026-12-11T10:00:00+00:00",
            "UID-CARD-BEACON-001",
            "10.40.0.10", 49812, "office_lan",
            "10.10.0.66", 443, "internet",
            "tcp", "ssl", 512, 256, 768, 0.4, "SF", None, None,
        ),
        # Card 2: Night upload (Data zone DB -> external exfil host 10.10.0.77 at 02:15)
        (
            "night_upload",
            "2026-12-11T02:15:00+00:00",
            "UID-CARD-NIGHT-001",
            "10.30.0.10", 44120, "data_zone",
            "10.10.0.77", 443, "internet",
            "tcp", "ssl", 157286400, 8192, 157294592, 48.2, "SF", None, None,
        ),
        # Card 3: DNS smuggling (High-entropy hex payload subdomain to exfil-c2.lab)
        (
            "dns_smuggling",
            "2026-12-11T11:20:00+00:00",
            "UID-CARD-DNS-001",
            "10.40.0.11", 55421, "office_lan",
            "10.20.0.53", 53, "dmz",
            "udp", "dns", 180, 96, 276, 0.05, "SF",
            "4a6f686e446f655f5365637265745f44617461393837.exfil-c2.lab", "TXT",
        ),
        # Card 4: New device (Unknown rogue IP 10.40.0.99 probing Data Zone DB)
        (
            "new_device",
            "2026-12-11T11:30:00+00:00",
            "UID-CARD-NEWDEV-001",
            "10.40.0.99", 60122, "office_lan",
            "10.30.0.10", 5432, "data_zone",
            "tcp", "postgres", 640, 128, 768, 0.9, "REJ", None, None,
        ),
        # Bonus: Direct TI CIDR Subnet Hit (DMZ web -> 203.0.113.45 in 203.0.113.0/24)
        (
            "cidr_hit",
            "2026-12-11T11:45:00+00:00",
            "UID-CIDR-001",
            "10.20.0.10", 39441, "dmz",
            "203.0.113.45", 8080, "internet",
            "tcp", "http", 1420, 4096, 5516, 1.8, "SF", None, None,
        ),
    ]

    false_val = False if db.backend == "postgres" else 0
    for key, *cols in sample_flows:
        fid = db.insert_returning_id(
            """
            INSERT INTO flows (
                ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone,
                proto, service, orig_bytes, resp_bytes, total_bytes, duration,
                conn_state, dns_query, dns_qtype, ti_checked, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (*cols, false_val, now),
        )
        flow_ids[key] = fid

    # Simulate Yusuf's Anomaly Engine alerts (enriched_by_ti = FALSE)
    yusuf_alerts = [
        (
            "2026-12-11T10:00:05+00:00",
            flow_ids["beaconing"],
            "10.40.0.10", "office_lan", "10.10.0.66", "internet", 443, "tcp", None,
            "anomaly_engine", "beaconing", "periodic_beaconing", "MEDIUM", "POL-03",
            "Interval koneksi sangat teratur setiap 60 detik (jitter < 2%) dari 10.40.0.10 ke 10.10.0.66.",
        ),
        (
            "2026-12-11T02:15:10+00:00",
            flow_ids["night_upload"],
            "10.30.0.10", "data_zone", "10.10.0.77", "internet", 443, "tcp", None,
            "anomaly_engine", "night_upload", "off_hours_exfiltration", "HIGH", "POL-02",
            "Lonjakan upload 150 MB pukul 02:15 UTC dari Data Zone (baseline jam malam < 2 MB).",
        ),
        (
            "2026-12-11T11:30:05+00:00",
            flow_ids["new_device"],
            "10.40.0.99", "office_lan", "10.30.0.10", "data_zone", 5432, "tcp", None,
            "anomaly_engine", "new_device", "unauthorized_device", "MEDIUM", "POL-05",
            "IP 10.40.0.99 tidak terdaftar di known_assets dan mencoba mengakses port 5432 Data Zone.",
        ),
    ]

    for row in yusuf_alerts:
        db.execute(
            """
            INSERT INTO alerts (
                ts, flow_id, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto, dns_query,
                alert_source, scenario_tag, threat_type, severity, policy_rule_id,
                ti_matched, ti_confidence, summary, triage_status, enriched_by_ti,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8],
                row[9], row[10], row[11], row[12], row[13],
                false_val, 0, row[14], "OPEN", false_val, now, now,
            ),
        )

    return flow_ids


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulasi Demo Modul Threat Intelligence (Idea 7)")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Hanya sinkronisasi Custom Lab IOC tanpa menghubungi public internet feeds.",
    )
    parser.add_argument(
        "--db",
        default=str(ROOT_DIR / "data" / "demo_simulation.db"),
        help="Path file SQLite untuk simulasi (akan di-reset setiap run).",
    )
    args = parser.parse_args()

    db_path = Path(args.db)
    if db_path.exists():
        db_path.unlink()

    settings = Settings(
        database_url=f"sqlite:///{db_path}",
        custom_ioc_path=ROOT_DIR / "data" / "custom_iocs.json",
        enable_public_feeds=not args.offline,
        enable_background_worker=False,
        scan_interval_seconds=5,
        sync_interval_minutes=60,
        feed_timeout_seconds=12,
        max_entries_per_feed=1000,
        dns_entropy_threshold=3.8,
        dns_label_length_threshold=32,
        abuseipdb_api_key="",
    )

    db = Database(settings.database_url)
    service = ThreatIntelService(db=db, settings=settings)

    print("=== 1. Inisialisasi DB & Sinkronisasi Threat Intelligence ===")
    sync_stats = service.initialize(sync_feeds=True, include_public=not args.offline)
    print(f"Sync summary : {sync_stats}")
    print(f"TI DB stats  : {db.get_ti_stats()}\n")

    print("=== 2. Memasukkan Simulasi Flow (Naila) & Anomaly Alerts (Yusuf) ===")
    seed_demo_traffic(db)

    print("=== 3. Menjalankan Threat Intel Enrichment & Flow Scanner (Fathur) ===")
    cycle = service.run_cycle()
    print(f"Cycle result : {cycle}\n")

    # Demonstrasi tambah catatan manual analis pada alert 'new_device'
    alerts = service.list_alerts()
    for a in alerts:
        if a["scenario_tag"] == "new_device":
            service.add_manual_note(
                alert_id=a["id"],
                author="Fathur (TI Analyst)",
                verdict="TRUE_POSITIVE",
                note=(
                    "Diverifikasi bersama admin jaringan: MAC address milik 10.40.0.99 tidak terdaftar "
                    "di aset kantor. Perangkat dikarantina dari Office LAN."
                ),
            )

    print("=== 4. Hasil Akhir Alerts + Informasi Ancaman & Note per Alert ===")
    final_alerts = service.list_alerts()
    for alert in final_alerts:
        print("-" * 88)
        print(
            f"Alert #{alert['id']} | {alert['severity']:8s} | {alert['scenario_tag']:20s} | "
            f"Policy: {alert['policy_rule_id']} | MITRE: {alert['mitre_attack']}"
        )
        print(
            f"Flow     : {alert['src_ip']} ({alert['src_zone']}) -> "
            f"{alert['dst_ip']}:{alert['dst_port']} ({alert['dst_zone']}) [{alert['proto']}]"
        )
        if alert["dns_query"]:
            print(f"DNS      : {alert['dns_query']}")
        print(
            f"Source   : {alert['alert_source']} | TI Matched: {alert['ti_matched']} "
            f"| Indicator: {alert['ti_indicator']} ({alert['ti_source']}, conf={alert['ti_confidence']}%)"
        )
        print(f"Status   : {alert['triage_status']} | Riwayat catatan: {len(alert['notes'])}")
        print(f"Note     : {alert['analyst_note']}")
        print(f"Action   : {alert['recommended_action']}")

    print("-" * 88)
    print(f"Total alerts terverifikasi: {len(final_alerts)} (semua memiliki catatan ancaman).")
    print(f"Database demo tersimpan di: {db_path}")


if __name__ == "__main__":
    main()
