"""Policy-mapped Threat Context & Analyst Triage Note Generator ('a note per alert').

Maps every alert (including all 4 Idea 7 cards: Beaconing, Night upload,
DNS smuggling, New device, plus direct Threat Intel hits) to:
- Written Security Policy ID (POL-01 .. POL-05)
- MITRE ATT&CK technique ID
- Clear Bahasa Indonesia analyst note & recommended containment action
"""

from __future__ import annotations

from typing import Any

POLICY_CATALOG: dict[str, dict[str, str]] = {
    "malicious_ip_contact": {
        "policy_rule_id": "POL-01",
        "mitre_attack": "T1071",
        "label": "Kontak ke Alamat Berbahaya (Threat Intel Hit)",
    },
    "night_upload": {
        "policy_rule_id": "POL-02",
        "mitre_attack": "T1041",
        "label": "Night Upload / Dugaan Eksfiltrasi Data",
    },
    "beaconing": {
        "policy_rule_id": "POL-03",
        "mitre_attack": "T1071.001",
        "label": "C2 Beaconing (Koneksi Periodik Mencurigakan)",
    },
    "dns_smuggling": {
        "policy_rule_id": "POL-04",
        "mitre_attack": "T1048.003",
        "label": "DNS Smuggling / DNS Tunneling",
    },
    "new_device": {
        "policy_rule_id": "POL-05",
        "mitre_attack": "T1200",
        "label": "Perangkat Baru Tidak Terdaftar (Rogue Device)",
    },
}

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def escalate_severity(current: str, ti_severity: str | None) -> str:
    """Return the higher severity between anomaly severity and TI severity (bumping correlated hits)."""
    cur = current.upper() if current else "MEDIUM"
    if not ti_severity:
        return cur
    ti = ti_severity.upper()
    cur_idx = SEVERITY_ORDER.index(cur) if cur in SEVERITY_ORDER else 1
    ti_idx = SEVERITY_ORDER.index(ti) if ti in SEVERITY_ORDER else 1
    # Correlated hit (both anomaly AND TI match) escalates at least to HIGH
    best_idx = max(cur_idx, ti_idx, 2)
    return SEVERITY_ORDER[best_idx]


def _format_bytes(num_bytes: int | None) -> str:
    if not num_bytes:
        return "0 B"
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{num_bytes} B"


def build_threat_note(
    *,
    scenario_tag: str,
    src_ip: str,
    src_zone: str,
    dst_ip: str,
    dst_zone: str,
    proto: str | None = None,
    dst_port: int | None = None,
    total_bytes: int | None = None,
    dns_query: str | None = None,
    dns_analysis: dict[str, Any] | None = None,
    ti_match: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Generate structured policy_rule_id, mitre_attack, verdict, analyst_note, and recommended_action."""
    tag = (scenario_tag or "malicious_ip_contact").lower()
    policy = POLICY_CATALOG.get(tag, POLICY_CATALOG["malicious_ip_contact"])
    policy_rule_id = policy["policy_rule_id"]
    mitre = (ti_match or {}).get("mitre_attack") or policy["mitre_attack"]
    endpoint_str = f"{dst_ip}:{dst_port}" if dst_port else dst_ip

    # Build TI context sentence
    if ti_match:
        ti_sentence = (
            f"COCOK DENGAN THREAT INTEL: `{ti_match['indicator']}` ({ti_match['match_type']} "
            f"pada `{ti_match['matched_field']}`) teridentifikasi sebagai `{ti_match['threat_type']}` "
            f"dari sumber `{ti_match['source']}` (confidence {ti_match['confidence']}%, "
            f"severity {ti_match['severity']}). Keterangan feed: {ti_match['description']}"
        )
        verdict = "TRUE_POSITIVE" if int(ti_match.get("confidence", 0)) >= 80 else "NEEDS_INVESTIGATION"
    else:
        ti_sentence = (
            "Hasil cek Threat Intel: IP/domain belum tercatat pada database IOC publik maupun custom lab saat ini; "
            "deteksi berbasis penyimpangan perilaku/baseline jaringan."
        )
        verdict = "NEEDS_INVESTIGATION"

    # Scenario-specific forensic explanation & action
    if tag == "beaconing":
        behavior_note = (
            f"[{policy_rule_id} · {mitre}] Host {src_ip} ({src_zone}) melakukan komunikasi periodik (beaconing) "
            f"ke {endpoint_str} ({dst_zone}, proto={proto or 'tcp'}). Pola interval teratur sangat khas "
            f"untuk callback malware Command & Control (C2). {ti_sentence}"
        )
        action = (
            f"1) Blokir egress ke {dst_ip} di Router/Firewall (nftables); "
            f"2) Isolasi host {src_ip} dari jaringan produksi; "
            f"3) Periksa proses aktif, cron job, dan artifact malware pada host sumber."
        )

    elif tag == "night_upload":
        vol = _format_bytes(total_bytes) if total_bytes else "volume jauh di atas baseline"
        behavior_note = (
            f"[{policy_rule_id} · {mitre}] Terdeteksi unggahan data tidak wajar pada jam malam ({vol}) "
            f"dari {src_ip} ({src_zone}) menuju {endpoint_str} ({dst_zone}). Aktivitas ini melanggar kebijakan "
            f"pembatasan transfer keluar di luar jam operasional dan mengindikasikan potensi data exfiltration. "
            f"{ti_sentence}"
        )
        action = (
            f"1) Putus sesi aktif & blokir sementara transfer keluar dari {src_ip} ke {dst_ip}; "
            f"2) Audit log akses database/file server di {src_zone} untuk mengetahui data apa yang keluar; "
            f"3) Verifikasi ke pemilik sistem apakah ada backup terjadwal resmi."
        )

    elif tag == "dns_smuggling":
        dns_detail = ""
        if dns_query:
            if dns_analysis and dns_analysis.get("max_label_length", 0) > 0:
                dns_detail = (
                    f" Query DNS teramati: `{dns_query}` "
                    f"(panjang label maks={dns_analysis['max_label_length']} karakter, "
                    f"entropi Shannon={dns_analysis['max_label_entropy']} bit/karakter)."
                )
            else:
                dns_detail = f" Query DNS teramati: `{dns_query}`."
        behavior_note = (
            f"[{policy_rule_id} · {mitre}] Terdeteksi indikasi DNS Smuggling / Tunneling dari {src_ip} ({src_zone}) "
            f"melalui resolver {endpoint_str}.{dns_detail} Subdomain panjang berentropi tinggi lazim dipakai untuk "
            f"menyelundupkan data terenkode (hex/base64) melewati firewall. {ti_sentence}"
        )
        action = (
            f"1) Blokir domain tujuan di DNS resolver (sinkhole/RPZ) dan batasi DNS egress hanya ke resolver resmi; "
            f"2) Periksa proses pengirim query DNS pada host {src_ip}; "
            f"3) Dekode sampel subdomain dari log Zeek `dns.log` untuk menilai dampak kebocoran data."
        )

    elif tag == "new_device":
        behavior_note = (
            f"[{policy_rule_id} · {mitre}] Muncul perangkat baru yang belum terdaftar di inventaris `known_assets`: "
            f"{src_ip} pada zona {src_zone}, berkomunikasi ke {endpoint_str} ({dst_zone}). "
            f"Perangkat tak dikenal berisiko menjadi rogue device, BYOD ilegal, atau titik awal lateral movement. "
            f"{ti_sentence}"
        )
        action = (
            f"1) Karantina IP/port switch milik {src_ip} hingga identitas perangkat diverifikasi; "
            f"2) Cocokkan MAC address & log DHCP dengan tim IT/pemilik perangkat; "
            f"3) Jika sah, daftarkan ke tabel `known_assets` dan tandai alert sebagai FALSE_POSITIVE."
        )

    else:  # Direct malicious_ip_contact
        vol = f" (total {_format_bytes(total_bytes)})" if total_bytes else ""
        dns_extra = f" via query DNS `{dns_query}`" if dns_query else ""
        behavior_note = (
            f"[{policy_rule_id} · {mitre}] Terdeteksi komunikasi langsung antara {src_ip} ({src_zone}) "
            f"dan {endpoint_str} ({dst_zone}, proto={proto or 'unknown'}){vol}{dns_extra}. "
            f"{ti_sentence}"
        )
        action = (
            f"1) Blokir indikator berbahaya `{(ti_match or {}).get('indicator', dst_ip)}` pada firewall/DNS; "
            f"2) Investigasi host internal {src_ip} apakah sudah terkompromi; "
            f"3) Simpan bukti flow Zeek & Loki log untuk dokumentasi insiden."
        )

    return {
        "policy_rule_id": policy_rule_id,
        "mitre_attack": mitre,
        "verdict": verdict,
        "analyst_note": behavior_note,
        "recommended_action": action,
    }
