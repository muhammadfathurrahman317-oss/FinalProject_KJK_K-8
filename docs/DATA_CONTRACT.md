# Kontrak Data & Arsitektur — Idea 7: Network Flow Watch

Dokumen ini menjadi acuan integrasi antar 5 modul dalam proyek **Network Flow Watch** (Mata Kuliah *Network Security* ET234302, ITS). Skema database lengkap tersedia di [`docs/schema.sql`](./schema.sql).

---

## 1. Arsitektur Sistem (Azure B2s · Docker Compose)

```mermaid
flowchart LR
    subgraph Zones["Network Zones"]
        INT["Internet<br/>10.10.0.0/24"]
        DMZ["DMZ<br/>10.20.0.0/24"]
        DATA["Data Zone<br/>10.30.0.0/24"]
        LAN["Office LAN<br/>10.40.0.0/24"]
    end

    RTR["Router & Firewall<br/>nftables · Mahrinza"]
    SEN["Sensor: Zeek<br/>conn.log & dns.log · Mahrinza"]

    INT --- RTR
    DMZ --- RTR
    DATA --- RTR
    LAN --- RTR
    RTR -->|mirror / SPAN| SEN

    subgraph MGMT["Mgmt Zone (10.50.0.0/24)"]
        FC["Flow Collector<br/>Naila"]
        DB[("PostgreSQL 16<br/>flows, baseline,<br/>threat_intel, alerts")]
        AN["Baseline & Anomaly Engine<br/>Yusuf"]
        TI["Threat Intel & Triage Notes<br/>Fathur · :8001"]
        LOKI["Loki + Promtail<br/>Raw Logs · Rifki"]
        GRAF["Grafana Dashboard & Alerts<br/>Rifki · :3000"]
    end

    SEN -->|JSON logs| FC
    SEN -->|raw logs| LOKI
    RTR -->|firewall logs| LOKI
    FC -->|INSERT flows| DB
    DB -->|READ flows| AN
    AN -->|INSERT anomaly alerts| DB
    DB <-->|Scan flows & enrich alerts| TI
    DB -->|SQL datasource| GRAF
    LOKI -->|LogQL datasource| GRAF
```

---

## 2. Usulan Pembagian Zona & IP Lab

> Subnet berikut dapat disesuaikan dengan konfigurasi akhir **Mahrinza**. Selama semua layanan membaca pemetaan dari tabel `known_assets` / `.env`, integrasi tetap berjalan mulus.

| Zona | Subnet | Contoh Host | Catatan Policy |
| :--- | :--- | :--- | :--- |
| `internet` | `10.10.0.0/24` | `10.10.0.10` (user normal), `10.10.0.66` (simulasi C2), `10.10.0.77` (simulasi Exfil/DNS) | Untrusted; IP attacker masuk Custom IOC lab |
| `dmz` | `10.20.0.0/24` | `10.20.0.10` (web app), `10.20.0.53` (DNS) | Hanya port layanan publik yang diizinkan |
| `data_zone` | `10.30.0.0/24` | `10.30.0.10` (database sensitif) | **Dilarang** melakukan upload langsung ke `internet` |
| `office_lan` | `10.40.0.0/24` | `10.40.0.10`, `10.40.0.11`, `10.40.0.99` (rogue/new device) | Hanya perangkat terdaftar di `known_assets` |
| `mgmt_zone` | `10.50.0.0/24` | Zeek, PostgreSQL, Loki, Grafana, Collector, Anomaly, Threat Intel | Akses terbatas admin monitoring |

---

## 3. Written Security Policy → Alert Mapping (Rubrik *Accuracy*)

Setiap alert di sistem **wajib** merujuk ke salah satu kode policy (`policy_rule_id`) berikut agar terhubung jelas dari kebijakan ke deteksi (*NIST CSF 2.0: Detect & Respond*):

| Policy ID | Skenario Uji (Slide 17) | Kebijakan Tertulis | Indikator Deteksi | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| `POL-01` | **Malicious IP Contact** | Tidak boleh ada komunikasi (inbound/outbound) ke IP, CIDR, atau domain pada database Threat Intelligence. | Match `src_ip`, `dst_ip`, atau `dns_query` terhadap tabel `threat_intel`. | `T1071`, `T1595` |
| `POL-02` | **Night upload** | Data Zone dan Office LAN tidak boleh mengunggah volume data besar di luar jam kerja (22:00–06:00) atau melebihi baseline. | Lonjakan `orig_bytes` jauh di atas `baseline_profiles` pada jam malam. | `T1041`, `T1029` |
| `POL-03` | **Beaconing** | Host internal tidak boleh mengirim koneksi periodik berulang (heartbeat/C2 callback) ke alamat eksternal tak dikenal/berbahaya. | Interval koneksi reguler (jitter rendah) + cek reputasi IP tujuan di TI. | `T1071.001` |
| `POL-04` | **DNS smuggling** | Query DNS tidak boleh digunakan untuk menyembunyikan/menyelundupkan data keluar (subdomain panjang/entropi tinggi/domain terlarang). | Subdomain panjang/entropi tinggi (`dns.log`) dan/atau suffix match domain di TI. | `T1048.003`, `T1071.004` |
| `POL-05` | **New device** | Hanya perangkat yang terdaftar di `known_assets` yang diizinkan aktif di jaringan internal. | Muncul `src_ip` baru di `office_lan`/`dmz`/`data_zone` yang tidak terdaftar. | `T1200`, `T1046` |

---

## 4. Kontrak Data Antar Anggota Tim

### A. Mahrinza (Sensor & Router) → Naila (Flow Collector)
- Zeek dikonfigurasi mengeluarkan log JSON (`redef LogAscii::use_json = T;`) ke shared volume `/logs/zeek/`:
  - `conn.log`: `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `service`, `orig_bytes`, `resp_bytes`, `duration`, `conn_state`.
  - `dns.log`: `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `query`, `qtype_name`.

### B. Naila (Flow Collector) → PostgreSQL `flows`
Naila mem-parsing log Zeek dan melakukan `INSERT` ke tabel `flows` dengan `ti_checked = FALSE`:

```json
{
  "ts": "2026-12-11T02:15:00Z",
  "uid": "CYx9k12AbCdEf",
  "src_ip": "10.30.0.10",
  "src_port": 51234,
  "src_zone": "data_zone",
  "dst_ip": "10.10.0.77",
  "dst_port": 443,
  "dst_zone": "internet",
  "proto": "tcp",
  "service": "ssl",
  "orig_bytes": 157286400,
  "resp_bytes": 12040,
  "total_bytes": 157298440,
  "duration": 42.5,
  "conn_state": "SF",
  "dns_query": null,
  "dns_qtype": null
}
```
> Untuk entri dari `dns.log`, isi `proto = "udp"`, `dst_port = 53`, `service = "dns"`, `dns_query = "<subdomain.domain>"`, `dns_qtype = "TXT"` atau `"A"`.

### C. Yusuf (Anomaly Engine) → PostgreSQL `alerts`
Saat Yusuf mendeteksi anomali dari 4 skenario uji, Yusuf cukup `INSERT` ke tabel `alerts` dengan:
- `alert_source = 'anomaly_engine'`
- `scenario_tag` ∈ `{'night_upload', 'beaconing', 'dns_smuggling', 'new_device'}`
- `enriched_by_ti = FALSE`

Modul **Fathur (`threat-intel`)** otomatis memantau semua baris `alerts WHERE enriched_by_ti = FALSE`, melakukan pengecekan TI (IP, CIDR, domain), menaikkan severity jika ada TI match (`alert_source = 'correlated'`), serta mengisi `analyst_note`, `recommended_action`, `mitre_attack`, `policy_rule_id`, dan mencatat riwayat di `alert_notes`.

### D. Fathur (Threat Intelligence Analyst) → Database & REST API (`:8001`)
1. **Sinkronisasi Feed Otomatis ke `threat_intel`:**
   - **Feed Publik (Real):** Feodo Tracker (C2 IPs), Spamhaus DROP (CIDR berbahaya), URLhaus / Emerging Threats (malicious hosts/domains).
   - **Custom Lab IOC (`threat-intel/data/custom_iocs.json`):** Daftar IP & domain simulasi lab untuk memastikan demo live 4 skenario berjalan deterministik tanpa menghubungi server malware asli.
2. **Enrichment Otomatis:**
   - Memindai `flows WHERE ti_checked = FALSE` untuk deteksi langsung komunikasi ke IP/CIDR/domain berbahaya.
   - Memperkaya `alerts WHERE enriched_by_ti = FALSE` dari Yusuf sehingga **setiap alert pasti memiliki hasil cek TI dan catatan analis (*a note per alert*)**.
3. **REST API & Mini Triage UI (`http://threat-intel:8001`):**
   - `GET /` — Halaman Web Konsol Threat Intel & Triage Note (interaktif saat demo).
   - `GET /health` — Health check container.
   - `GET /api/ti/stats` — Statistik IOC aktif per sumber & tipe.
   - `GET /api/ti/lookup?ip=...&domain=...` — Cek reputasi IP/CIDR/domain secara instan.
   - `POST /api/ti/iocs` — Tambah IOC baru (mis. saat demo live).
   - `POST /api/ti/sync` — Paksa sinkronisasi ulang feed publik & custom IOC.
   - `GET /api/alerts` — Daftar alert lengkap dengan status TI & catatan analis.
   - `POST /api/alerts/{alert_id}/notes` — Tambah catatan triage manual oleh analis (`TRUE_POSITIVE` / `FALSE_POSITIVE` / `NEEDS_INVESTIGATION`).
   - `POST /api/scan/run` — Jalankan satu siklus pemindaian flow & enrichment alert secara on-demand.

### E. Rifki (Dashboard & Integration) ← PostgreSQL & Loki
Rifki dapat langsung menghubungkan Grafana ke PostgreSQL (`network_flow_watch`) dan memakai query siap pakai:

```sql
-- Panel 1: Who-Talks-To-Whom (Top Conversations)
SELECT src_ip, src_zone, dst_ip, dst_zone, proto, flow_count, total_bytes, last_seen, has_ti_hit
FROM v_who_talks_to_whom
ORDER BY total_bytes DESC
LIMIT 50;

-- Panel 2: Live Alerts dengan Info Ancaman & Catatan Analis
SELECT waktu_kejadian, ip_sumber, ip_tujuan, jenis_ancaman, severity,
       policy_rule_id, ti_matched, ti_source, mitre_attack,
       keterangan_ancaman, recommended_action, triage_status
FROM v_alerts_dashboard
LIMIT 100;

-- Panel 3: Ringkasan Database Threat Intelligence
SELECT source, indicator_type, COUNT(*) AS total_iocs
FROM threat_intel
WHERE is_active = TRUE
GROUP BY source, indicator_type
ORDER BY total_iocs DESC;
```

---

## 5. Integrasi ke `docker-compose.yml` Tim

Contoh potongan service `postgres` dan `threat-intel` yang tinggal digabung oleh Rifki & Mahrinza ke `docker-compose.yml` utama:

```yaml
services:
  postgres:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: network_flow_watch
      POSTGRES_USER: nfw
      POSTGRES_PASSWORD: nfw_secret_change_me
    volumes:
      - pg_data:/var/lib/postgresql/data
      - ./docs/schema.sql:/docker-entrypoint-initdb.d/01_schema.sql:ro
    networks:
      - mgmt_zone
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U nfw -d network_flow_watch"]
      interval: 5s
      timeout: 5s
      retries: 10

  threat-intel:
    build: ./threat-intel
    environment:
      DATABASE_URL: postgresql://nfw:nfw_secret_change_me@postgres:5432/network_flow_watch
      SCAN_INTERVAL_SECONDS: "5"
      SYNC_INTERVAL_MINUTES: "60"
      ENABLE_PUBLIC_FEEDS: "true"
    ports:
      - "8001:8001"
    depends_on:
      postgres:
        condition: service_healthy
    networks:
      - mgmt_zone
    restart: unless-stopped
```
