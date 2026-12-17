# FinalProject_KJK_K-8 — Network Flow Watch (Idea 7)

**Mata Kuliah:** Network Security (`ET234302`) · FTEIC · Institut Teknologi Sepuluh Nopember (ITS)  
**Kelompok:** 8 · *Know Who Talks to Whom, and When It Changes*  
**Dokumentasi Terkait:** [Kontrak Data](docs/DATA_CONTRACT.md) · [Skema PostgreSQL](docs/schema.sql) · [Network & Sensor](docs/NETWORK_SENSOR.md) · [Flow Collector](flow-collector/README.md) · [Anomaly Engine](anomaly-engine/README.md) · [Threat Intelligence](threat-intel/README.md)

> [!IMPORTANT]
> **Modul Belajar & Panduan Demo Week 16:**  
> README ini sekaligus berfungsi sebagai **modul belajar terpadu Kelompok 8** untuk memahami arsitektur proyek dari nol, membedah kode per modul, melatih alur demo live, serta mempersiapkan ujian lisan individu (*Level of Understanding* — 20 poin).

---

## Ringkasan Cepat & Struktur Repositori

```text
FinalProject_KJK_K-8/
├── network/ & sensor/       # Mahrinza: 5 zona Linux namespace, firewall nftables, TC Mirred, Zeek JSON
├── flow-collector/          # Naila   : Parser Zeek conn.log & dns.log -> PostgreSQL `flows`
├── anomaly-engine/          # Yusuf   : Baseline WIB (`baseline_profiles`) & 4 detektor POL-02..POL-05
├── threat-intel/            # Fathur  : Database 3.012 IOC, matcher in-memory, Note per Alert & Console :8001
├── grafana/ loki/ promtail/ # Rifki   : Dashboard 18 panel (:3000), Loki raw logs, Alerting & Docker Compose
├── db/ & docs/              # Skema PostgreSQL bersama, seed dummy, kontrak data & dokumentasi tim
├── docker-compose.yml       # Orkestrasi full stack (~1,9 GB RAM untuk Azure VM B2s 4 GB)
├── start-lab.sh / stop-lab.sh / generate-traffic.sh
```

**Menjalankan Stack (Azure VM Ubuntu / Linux):**
```bash
cp .env.example .env         # sesuaikan password database & Grafana
./start-lab.sh               # menyalakan 5 zona jaringan, firewall nftables, & sensor Zeek
docker compose up -d --build # menyalakan PostgreSQL, Flow Collector, Anomaly Engine, Threat Intel, Loki, Grafana
./generate-traffic.sh all    # menjalankan simulasi trafik normal + 4 kartu skenario uji
```
- **Grafana Dashboard:** `http://<HOST>:3000`
- **Threat Intel & Alert Triage Console:** `http://<HOST>:8001` (Swagger API: `/docs`)

---

## Bab 1 · Peta Besar & Konsep Dasar (Dari Nol)

### 1.1 Masalah Apa yang Diselesaikan Proyek Ini?
Firewall bertugas memblokir port yang dilarang. Namun, **bagaimana jika malware sudah masuk ke dalam PC karyawan**, lalu mencuri data pelan-pelan lewat port yang *memang diizinkan* (HTTP `80`, HTTPS `443`, atau DNS `53`)?

**Network Flow Watch** menjawab masalah tersebut: sistem mengawasi seluruh lalu lintas antar-zona (*"Know who talks to whom, and when it changes"*), tanpa perlu mengintip isi file/chat—cukup mencatat metadata **"amplop"** setiap koneksi (**Network Flow**), mendeteksi saat polanya menyimpang, mencocokkannya ke daftar alamat berbahaya (**Threat Intelligence**), dan memberi **catatan ancaman (*Note per Alert*)**.

### 1.2 Analogi Gedung Kantor & Alur 5 Anggota

```mermaid
flowchart LR
    M["1. Mahrinza (Gerbang & CCTV) - 5 Zona, nftables, Zeek"]
    N["2. Naila (Buku Tamu) - Parse JSON ke tabel flows"]
    Y["3. Yusuf (Pengamat Normal) - Baseline & 4 Detektor Anomali"]
    F["4. Fathur (Daftar DPO & Laporan) - 3.012 IOC & Note per Alert"]
    R["5. Rifki (Ruang Kontrol) - Grafana :3000, Loki & Alerting"]

    M --> N --> Y --> F --> R
    N --> F
    N --> R
```

| Anggota | Peran | Analogi | Output Utama |
| :--- | :--- | :--- | :--- |
| **Mahrinza** | Network & Sensor Engineer | Pemasang gerbang & CCTV | 5 zona jaringan, firewall `nftables`, port mirror TC Mirred, sensor **Zeek** (`conn.log`, `dns.log`) |
| **Naila** | Network Flow & Data Engineer | Petugas buku tamu | Data flow rapi di PostgreSQL tabel `flows` & inventaris `known_assets` (`flow-collector/`) |
| **Yusuf** | Baseline & Anomaly Engineer | Pengamat kebiasaan normal | Profil normal `baseline_profiles` & deteksi 4 anomali (`POL-02`–`POL-05`) ke tabel `alerts` |
| **Fathur** | Threat Intelligence Analyst | Pemegang daftar DPO & penulis laporan | Database `threat_intel` (3.012 IOC), korelasi alert, **Note per Alert** (`alert_notes`), & Console `:8001` |
| **Rifki** | Dashboard & Integration Engineer | Layar ruang kontrol | `docker-compose.yml` Azure B2s, **Grafana (`:3000`)**, Loki, & Grafana Alerting |

### 1.3 Hubungan dengan Materi Kuliah (NIST CSF 2.0 & Rubrik)
- **Identify & Protect (Weeks 9–12):** Inventaris aset (`known_assets`), pemisahan 5 zona jaringan (`internet`, `dmz`, `data_zone`, `office_lan`, `mgmt_zone`), dan firewall default-deny `nftables`.  
  *(Pemisahan `mgmt_zone` mencegah penyerang yang berhasil masuk ke Office LAN/DMZ mematikan Zeek/Grafana atau menghapus log.)*
- **Detect & Respond (Weeks 13–14 — Inti Idea 7):** Sensor Zeek menangkap flow & DNS, `anomaly-engine` mendeteksi penyimpangan baseline, `threat-intel` melakukan *Threat Intel check + Note per Alert*, dan Grafana menampilkan dashboard + alert otomatis.
- **Bobot Penilaian Demo Week 16:**
  1. *Program Execution* (**30 poin**) — berjalan live di Azure VM (`B2s` 2 vCPU, 4 GB RAM).
  2. *Accuracy* (**20 poin**) — setiap tes & alert cocok dengan *security policy* tertulis.
  3. *Level of Understanding* (**20 poin — dinilai per orang**) — mampu menjelaskan modul & kode masing-masing.
  4. *Report* (**15 poin**) — laporan PDF jelas, setiap temuan dilengkapi bukti (*proof*).
  5. *Subjective Points* (**15 poin**) — kontribusi (`git log` pada Private Repo yang meng-invite `Arrizki16`) & kerja sama tim.

### 1.4 Kamus Istilah Penting (1 Kalimat per Istilah)
- **Network Flow:** Ringkasan metadata koneksi jaringan (IP asal, IP tujuan, port, protokol, jumlah byte, durasi) tanpa isi payload.
- **Baseline:** Pola lalu lintas normal harian (rata-rata & standar deviasi volume/jumlah koneksi) per pasangan zona dan jam.
- **IOC (*Indicator of Compromise*):** Alamat atau jejak berbahaya yang diketahui milik penyerang (IP, subnet CIDR, atau nama domain).
- **Threat Intelligence (TI):** Database IOC yang dilengkapi konteks (jenis ancaman, sumber, *severity*, *confidence*, dan kode MITRE ATT&CK).
- **CIDR Subnet:** Rentang banyak alamat IP sekaligus, misalnya `203.0.113.0/24` mencakup `203.0.113.0` sampai `203.0.113.255`.
- **C2 (*Command & Control*) & Beaconing:** Server pengendali malware dan sinyal "lapor" berkala yang dikirim komputer terinfeksi dengan jeda waktu sangat teratur.
- **DNS Smuggling / Tunneling:** Penyelundupan data rahasia dengan menyisipkan data terenkode (hex/base64) ke dalam subdomain query DNS yang panjang dan acak.
- **Entropi Shannon:** Ukuran tingkat keacakan huruf pada suatu string; teks normal (`www.its.ac.id`) entropinya rendah, sedangkan data terenkode acak entropinya tinggi ($\ge 3{,}8$ bit/karakter).
- **Correlated Alert:** Alert yang terkonfirmasi oleh **dua lapisan sekaligus** (anomali perilaku dari `anomaly-engine` **dan** cocok dengan IOC di `threat-intel`).
- **True Positive vs False Positive:** *True Positive* = alert benar-benar serangan/pelanggaran; *False Positive* = alert salah tangkap (aktivitas ternyata sah, mis. laptop karyawan baru).
- **Parameterized SQL:** Cara menulis query database memakai placeholder (`?` / `%s`) agar input pengguna tidak bisa dieksekusi sebagai perintah SQL (mencegah **SQL Injection**).

---

## Bab 2 · Memahami 4 Kartu Skenario Uji & Policy (`POL-01`–`POL-05`)

Setiap alert terhubung langsung ke **Written Security Policy** ([docs/DATA_CONTRACT.md](docs/DATA_CONTRACT.md)) dan teknik **MITRE ATT&CK**:

| Policy | Kartu Uji | MITRE | Simulasi Trafik | Peran Anomaly Engine (Yusuf) | Peran Threat Intel & Note (Fathur) | Mitigasi Utama |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `POL-01` | **Malicious CIDR** *(Direct TI)* | `T1583.003` | `10.40.0.11` → `203.0.113.45:80` | *(Deteksi langsung TI)* | Langsung tertangkap via CIDR `203.0.113.0/24` (`bulletproof_hosting`) → `HIGH` | Blokir CIDR di firewall & audit host |
| `POL-02` | **Night Upload** | `T1041` | `10.40.0.10` / `data_zone` → `10.10.0.77` (~150 MiB jam `02:00`) | Lonjakan `orig_bytes > avg + 3σ` di jam 22:00–06:00 WIB | Cek TI: cocok `10.10.0.77` (`exfiltration_host`) → `correlated` (`HIGH`) + note eksfiltrasi | Putus koneksi keluar & audit data sensitif |
| `POL-03` | **Beaconing** | `T1071.001` | `10.40.0.10` → `10.10.0.66` (berkala, interval teratur) | ≥ 8 flow dalam 30 menit dengan `CV ≤ 0,10` | Cek TI: cocok `10.10.0.66` (`c2_server`, conf 98%) → `correlated` (`CRITICAL`) + note C2 | Blokir egress C2 di `nftables` & isolasi PC |
| `POL-04` | **DNS Smuggling** | `T1048.003` | `10.40.0.11` → `10.20.0.53:53` (`*.exfil-c2.lab`, `TXT`) | Panjang label ≥ 32 atau entropi ≥ 3,8 | Cocok **parent-domain suffix** `exfil-c2.lab` + hitung entropi Shannon → `CRITICAL` | Sinkhole domain di DNS & cek proses pengirim |
| `POL-05` | **New Device** | `T1200` | `10.40.0.99` → `10.20.0.10` / `data_zone` | IP sumber tidak ada di `known_assets` | TI = **No Match**, namun **tetap menulis Note investigasi** (`MEDIUM`) + triage manual `TP`/`FP` | Karantina IP, cek MAC/DHCP, daftarkan bila sah |

> [!TIP]
> **Poin Kunci pada `POL-05` (*New Device*):**  
> Meskipun IP `10.40.0.99` belum ada di database Threat Intelligence, modul tidak diam—tetap menulis catatan bahwa IP belum tercatat di feed (mencegah *false confidence*) dan menyarankan karantina + verifikasi DHCP/MAC. Setelah diverifikasi, analis memberi verdict `TRUE_POSITIVE` atau `FALSE_POSITIVE` lewat Console `:8001`.

---

## Bab 3 · Bedah Kode Modul Threat Intelligence (`threat-intel/`)

Urutan 5 file inti yang perlu dikuasai saat menjelaskan modul `threat-intel/`:

### 3.1 Pengumpulan Feed & Custom Lab IOC
- **File:** [threat-intel/app/feeds.py](threat-intel/app/feeds.py) dan [threat-intel/data/custom_iocs.json](threat-intel/data/custom_iocs.json)
- **Fungsi penting:**
  - `PUBLIC_FEEDS` & [`sync_all_feeds()`](threat-intel/app/feeds.py#L227-L268): menarik 4 feed OSINT gratis (*Emerging Threats* 1.000 IP, *Spamhaus DROP* 1.000 CIDR, *URLhaus mirror* 1.000 domain, *Feodo Tracker* 5 IP C2) + 7 *Custom Lab IOC* → total **3.012 IOC aktif**.
  - [`parse_ip_list()`](threat-intel/app/feeds.py#L101-L125), [`parse_spamhaus_cidr()`](threat-intel/app/feeds.py#L128-L157), [`parse_hostfile_domains()`](threat-intel/app/feeds.py#L160-L195): membuang baris komentar (`#`, `;`, `!`), menghapus duplikat, dan memvalidasi format memakai `ipaddress` serta regex domain.
  - **Tahan Gangguan (*Fault-tolerant*):** Setiap feed dibungkus `try/except`; jika satu situs feed gagal/timeout, feed lain dan *Custom Lab IOC* tetap tersinkronisasi tanpa mematikan service.
  - [`lookup_abuseipdb_optional()`](threat-intel/app/feeds.py#L271-L309): opsional bila `ABUSEIPDB_API_KEY` diisi, dan **memeriksa `ip_obj.is_global`** sehingga IP privat lab (`10.x.x.x`) tidak pernah dikirim ke API pihak ketiga.

### 3.2 Mesin Pencocokan In-Memory & Entropi DNS
- **File:** [threat-intel/app/matcher.py](threat-intel/app/matcher.py)
- **Alasan In-Memory (RAM):** Menjalankan query SQL ribuan kali ke PostgreSQL untuk tiap paket + cek subnet CIDR satu per satu lambat dan boros CPU di Azure B2s. Dengan memuat IOC aktif ke memori lewat [`load()`](threat-intel/app/matcher.py#L82-L114), pencocokan berjalan dalam milidetik:
  1. [`match_ip()`](threat-intel/app/matcher.py#L116-L133): cek exact IP di `self.ip_map` (`dict`, kompleksitas `O(1)`), lalu cek keanggotaan subnet CIDR di `self.cidr_list` (`ip_obj in net`).
  2. [`match_domain()`](threat-intel/app/matcher.py#L135-L151): memecah FQDN per titik dan berjalan dari subdomain penuh ke domain induk (`4a6f68...exfil-c2.lab` → cocok ke `exfil-c2.lab` dengan `match_type = "parent_domain_suffix"`).
  3. [`shannon_entropy()`](threat-intel/app/matcher.py#L27-L33) & [`analyze_dns_query()`](threat-intel/app/matcher.py#L36-L69): menghitung entropi Shannon label subdomain:
     $$H = -\sum p(c)\log_2 p(c)$$
     Jika panjang label $\ge 32$ atau (panjang $\ge 18$ dan $H \ge 3{,}8$) atau total panjang $\ge 80$, query ditandai mencurigakan sebagai *DNS smuggling*.
  4. [`match_flow()`](threat-intel/app/matcher.py#L153-L176): memeriksa `dst_ip`, `src_ip`, dan `dns_query`, lalu memilih kecocokan prioritas tertinggi berdasarkan `(severity, confidence)`.

### 3.3 Korelasi Alert & Pemindaian Flow
- **File:** [threat-intel/app/enricher.py](threat-intel/app/enricher.py)
- **Urutan kerja di [`run_cycle()`](threat-intel/app/enricher.py#L400-L407) (otomatis tiap 5 detik):**
  1. **Tahap 1 — [`enrich_pending_alerts()`](threat-intel/app/enricher.py#L97-L236):**
     - Mengambil `alerts WHERE enriched_by_ti = FALSE` (alert mentah dari `anomaly-engine`).
     - Mengecek TI pada `src_ip`, `dst_ip`, `dns_query`.
     - Jika cocok TI → mengubah `alert_source` dari `'anomaly_engine'` menjadi **`'correlated'`** dan menaikkan `severity` via `escalate_severity()`.
     - Mengisi `analyst_note`, `recommended_action`, `policy_rule_id`, `mitre_attack`, menandai `enriched_by_ti = TRUE`, dan menyimpan catatan awal ke `alert_notes`.
  2. **Tahap 2 — [`scan_pending_flows()`](threat-intel/app/enricher.py#L238-L398):**
     - Mengambil `flows WHERE ti_checked = FALSE` (flow baru dari `flow-collector`).
     - Jika kena TI atau heuristik *DNS smuggling*, memeriksa `SELECT id FROM alerts WHERE flow_id = ?`. Jika sudah ada alert dari Tahap 1 → **dilewati (`correlated_skipped`) sehingga tidak terjadi duplikasi alert**.
     - Jika belum ada → membuat alert baru (`alert_source = 'threat_intel'`) lengkap dengan *analyst note*.
     - Menandai `flows.ti_checked = TRUE`.
  3. **Manual Triage — [`add_manual_note()`](threat-intel/app/enricher.py#L437-L497):**
     - Menambah catatan baru ke `alert_notes` (*audit trail*) sekaligus memperbarui `alerts.analyst_note` & `alerts.triage_status` (`TRUE_POSITIVE` / `FALSE_POSITIVE` / `INVESTIGATING`) agar langsung ter-update di Grafana.

### 3.4 Generator Note per Alert
- **File:** [threat-intel/app/notes.py](threat-intel/app/notes.py)
- `POLICY_CATALOG`: memetakan 5 skenario ke `POL-01`–`POL-05` dan MITRE ATT&CK.
- [`escalate_severity()`](threat-intel/app/notes.py#L45-L55): saat anomali + TI sama-sama cocok, memastikan *severity* minimal `HIGH` (atau `CRITICAL` bila IOC bertipe `CRITICAL`).
- [`build_threat_note()`](threat-intel/app/notes.py#L69-L185): menyusun kalimat analisis terstruktur per skenario beserta langkah mitigasi teknis.

### 3.5 Database Adapter, REST API & Keamanan
- **File:** [threat-intel/app/db.py](threat-intel/app/db.py) & [threat-intel/app/api.py](threat-intel/app/api.py)
- **Dual-Backend DB:** Mendukung `postgresql://` (Azure/Docker) dan `sqlite:///` (testing lokal). [`_prepare_sql()`](threat-intel/app/db.py#L160-L163) menerjemahkan placeholder `?` ke `%s` untuk `psycopg2` — **seluruh query 100% parameterized (anti SQL Injection)**.
- [`upsert_iocs()`](threat-intel/app/db.py#L268-L307): memakai `ON CONFLICT (indicator, source) DO UPDATE` sehingga sync berkala aman tanpa duplikasi.
- **FastAPI (`:8001`):** Validasi input ketat via Pydantic (`CreateIOCRequest`, `CreateNoteRequest`), background worker otomatis di `lifespan`, Swagger UI di `/docs`, dan Web Triage Console di `/` ([threat-intel/app/static/index.html](threat-intel/app/static/index.html)).
- **Container Hardening ([threat-intel/Dockerfile](threat-intel/Dockerfile)):** Menggunakan `python:3.12-slim`, berjalan sebagai **non-root user (`appuser`)**, dilengkapi `HEALTHCHECK`, dan batas memori `256 MB`.

---

## Bab 4 · Ringkasan 4 Modul Anggota Lain (Integrasi Tim)

1. **Mahrinza — Network & Sensor ([docs/NETWORK_SENSOR.md](docs/NETWORK_SENSOR.md)):**
   - Memisahkan 5 zona (`10.10`–`10.50`) memakai Linux Network Namespace + router `nfw-rtr` dengan firewall `nftables` *default-deny* ([network/firewall.nft](network/firewall.nft)).
   - Mirror trafik lewat **TC Mirred** ke interface `nfw-cap` → **Zeek** ([sensor/sensor.zeek](sensor/sensor.zeek)) menghasilkan `/logs/zeek/conn.log` dan `dns.log` (JSON Lines).
   - Optimasi `ethtool` menonaktifkan NIC offloading → menurunkan `missed_bytes` Zeek pada upload 5 MiB dari `5.192.584 B` menjadi **`0 B`**, dan `10/10` pengujian lab PASS.
2. **Naila — Network Flow & Data ([flow-collector/README.md](flow-collector/README.md) · [docs/schema.sql](docs/schema.sql)):**
   - Mem-parsing `conn.log` & `dns.log` ([flow-collector/app/parser.py](flow-collector/app/parser.py)), memetakan zona via `known_assets`, dan memasukkan baris bersih ke tabel `flows` ([flow-collector/app/collector.py](flow-collector/app/collector.py)) dengan `ti_checked = FALSE`, dilengkapi unit test & simulator flow (`scripts/simulate_flows.py`).
3. **Yusuf — Baseline & Anomaly Detection ([anomaly-engine/README.md](anomaly-engine/README.md)):**
   - Membangun `baseline_profiles` (zona waktu `Asia/Jakarta`, lookback 14 hari, min 7 hari sampel, mengecualikan bucket alert agar baseline tidak tercemar serangan).
   - Menjalankan 4 detektor (`POL-02` `avg + 3σ`, `POL-03` `CV ≤ 0,10`, `POL-04` DNS length/entropy, `POL-05` `known_assets`) memakai *PostgreSQL advisory locks* agar idempoten, lalu menulis `alerts` dengan `enriched_by_ti = FALSE`.
4. **Rifki — Dashboard, Alert & Integration ([docker-compose.yml](docker-compose.yml) · [grafana/](grafana/)):**
   - Mengorkestrasi semua container dalam `docker-compose.yml` (~1,9 GB total untuk Azure B2s 4 GB RAM).
   - Memberikan user PostgreSQL **read-only** ke Grafana ([db/02_grafana_readonly.sh](db/02_grafana_readonly.sh)), menyusun 18 panel dashboard (termasuk tombol pintasan ke Console `:8001`), menghubungkan raw log Zeek ke **Loki**, dan menyiapkan rule **Grafana Alerting** ([grafana/provisioning/alerting/alert-rules.yml](grafana/provisioning/alerting/alert-rules.yml)) yang aktif setelah `enriched_by_ti = TRUE`.

---

## Bab 5 · Panduan Praktik Demo Live (2 Menit)

1. **Mulai dari Grafana (`http://<HOST>:3000`):**
   - Tunjukkan panel **Ringkasan**: `IOC Aktif (3 K)` dan `Alert Cocok Threat Intel (4)`.
   - Tunjukkan tabel **Live Alerts** (kelima skenario tampil lengkap dengan severity & policy).
   - Scroll ke panel **Who Talks To Whom** & **Upload vs Baseline** (lonjakan ~150 MiB pukul `02:00` melewati garis `avg + 3σ`).
   - Klik tombol pintasan **Threat Intel Triage Console** di bagian atas dashboard → pindah ke port `:8001`.
2. **Di Threat Intel Triage Console (`http://<HOST>:8001`):**
   - **Tunjukkan Statistik DB TI:** `3,012 Total Active IOCs` dari 4 feed publik + Custom Lab IOC.
   - **Demo Live Lookup (ketik & klik `Cek TI`):**
     - IP exact C2: `10.10.0.66` → `match_type: "exact_ip"`, `CRITICAL`.
     - IP dalam CIDR: `203.0.113.45` → `match_type: "cidr_subnet"` (`203.0.113.0/24`), `HIGH`.
     - Domain *DNS smuggling*: `4a6f686e5f736563726574.exfil-c2.lab` → `match_type: "parent_domain_suffix"` (`exfil-c2.lab`), `CRITICAL` + skor entropi DNS.
   - **Demo Manual Triage Note:**
     - Pada baris alert `new_device`, buka `Tambah Triage Note`, pilih `TRUE_POSITIVE` (atau `FALSE_POSITIVE`), tulis catatan singkat, lalu klik **Simpan Catatan Triage**.
     - Kembali ke Grafana (`:3000`) dan refresh → tunjukkan `triage_status` dan kolom catatan langsung ikut berubah.
3. **Menjalankan Pengujian Otomatis per Modul:**
   ```bash
   # Threat Intel (15 tests)
   cd threat-intel && pytest -v

   # Flow Collector
   cd flow-collector && python3 -m unittest discover -s tests -v

   # Anomaly Engine
   cd anomaly-engine && python3 -m unittest discover -s tests -v
   ```

---

## Bab 6 · Bank 15 Pertanyaan Q&A Dosen & Contoh Jawaban

### A. Konsep & Arsitektur
1. **Kenapa memakai Zeek, bukan NetFlow?**  
   NetFlow hanya mencatat IP, port, dan jumlah byte sehingga buta terhadap nama domain pada port 53. Zeek menghasilkan `conn.log` (flow) sekaligus `dns.log` (isi query DNS) dalam format JSON yang ringan untuk Azure B2s, sehingga kartu *DNS smuggling* dapat dideteksi akurat.
2. **Kenapa tidak memakai Wazuh?**  
   Sesuai panduan VM size, Wazuh membutuhkan B2ms (8 GB RAM) dan kurang fleksibel untuk logika custom baseline/beaconing. Stack PostgreSQL + Loki + Grafana + Python berjalan nyaman di sekitar 1,9 GB pada Azure B2s (4 GB RAM) dan sangat fleksibel untuk 4 kartu Idea 7.
3. **Kenapa `mgmt_zone` dipisah dari zona lain?**  
   Prinsip *defense-in-depth*: jika host di Office LAN atau DMZ terkompromi, penyerang tidak bisa menjangkau database log, sensor Zeek, maupun dashboard Grafana untuk menghapus jejak.

### B. Khusus Modul Threat Intelligence
4. **Kenapa ada Custom Lab IOC? Bukannya itu hardcoded?**  
   Bukan hardcoded—sistem tetap menarik lebih dari 3.000 IOC nyata dari 4 feed OSINT publik (Emerging Threats, Spamhaus DROP, URLhaus, Feodo Tracker). Custom Lab IOC hanya dipakai untuk alamat privat simulasi lab (`10.10.0.x` dan `.lab`) agar saat demo tidak perlu mengirim paket ke server malware asli di internet.
5. **Bagaimana jika salah satu situs feed publik sedang down?**  
   Di `feeds.py`, setiap feed di-fetch dalam blok `try/except` terpisah. Jika satu feed gagal/timeout, feed lain dan Custom Lab IOC tetap tersinkronisasi dan service tidak crash.
6. **Kenapa data IOC dimuat ke memori (RAM), bukan langsung query SQL setiap ada flow?**  
   Memeriksa exact IP di Python `dict` berjalan `O(1)` dan pengecekan CIDR dengan `ipaddress.ip_network` jauh lebih cepat serta tidak membebani CPU/I/O PostgreSQL di Azure B2s saat ribuan flow masuk.
7. **Bagaimana menangkap DNS Smuggling jika subdomainnya berubah-ubah terus?**  
   Ada dua lapis di `matcher.py`: pertama, `match_domain()` melakukan **parent-domain suffix matching** sehingga subdomain acak apa pun di depan `exfil-c2.lab` tetap cocok ke domain induknya; kedua, `analyze_dns_query()` menghitung panjang label dan **entropi Shannon** untuk menangkap payload terenkode meskipun domainnya baru.
8. **Jika IP penyerang baru dan belum ada di Threat Intel, apakah lolos?**  
   Tidak. Dengan pertahanan berlapis, `anomaly-engine` tetap menangkap perilaku menyimpang (*Night upload*, *Beaconing*, *New device*). Modul `threat-intel` tetap mengeceknya, mencatat bahwa IP belum ada di feed (mencegah *false confidence*), dan menulis catatan investigasi beserta rekomendasi mitigasi.
9. **Kenapa tidak terjadi alert ganda saat `anomaly-engine` dan `threat-intel` mendeteksi flow yang sama?**  
   Di `enricher.py`, `run_cycle()` sengaja menjalankan `enrich_pending_alerts()` **lebih dulu** untuk memperkaya alert anomali menjadi `correlated`. Saat `scan_pending_flows()` berjalan sesudahnya, ia mengecek apakah `flow_id` tersebut sudah ada di `alerts`—jika sudah ada, dilewati (`correlated_skipped`).
10. **Apa fungsi `alerts.analyst_note` jika sudah ada tabel `alert_notes`?**  
    `alerts.analyst_note` menyimpan catatan terbaru agar query Grafana (`v_alerts_dashboard`) cepat tanpa JOIN berat, sedangkan tabel `alert_notes` menyimpan **jejak audit lengkap** (riwayat catatan otomatis sistem dan semua catatan manual analis).
11. **Bagaimana mencegah SQL Injection di modul Threat Intelligence?**  
    Seluruh query di `db.py` menggunakan *parameterized queries* (`?` di SQLite dan `%s` di PostgreSQL), tidak pernah menyambung input user ke string SQL, dan FastAPI memvalidasi format IP/CIDR/domain memakai Pydantic + `ipaddress`.
12. **Jika memakai AbuseIPDB, apakah IP internal kantor ikut dikirim ke internet?**  
    Tidak. Di `lookup_abuseipdb_optional()`, dilakukan pemeriksaan `ip_obj.is_global` lebih dulu—IP privat (RFC 1918 seperti `10.x.x.x`) langsung diabaikan agar topologi internal tidak bocor.

### C. Operasional & Evaluasi
13. **Bagaimana Grafana menentukan kapan notifikasi alert dikirim?**  
    Rule di `alert-rules.yml` memfilter `severity IN ('HIGH', 'CRITICAL') AND enriched_by_ti = TRUE`, sehingga notifikasi baru keluar setelah alert diperkaya konteks Threat Intel dan rekomendasi mitigasi.
14. **Apa keterbatasan sistem saat ini dan rencana pengembangannya?**  
    Identitas *New device* (`POL-05`) saat ini masih berbasis IP (ke depan dapat diperkuat dengan MAC/DHCP fingerprinting), dan pemblokiran dinamis ke `nftables` masih dilakukan manual mengikuti rekomendasi di *Note per Alert* untuk menghindari salah blokir (*false positive*).
15. **Checklist Administratif Sebelum Demo:**
    - Pastikan repo GitHub berstatus **Private** dan akun **`Arrizki16`** sudah di-invite.
    - Setelah selesai latihan/demo, **Stop VM dari Azure Portal** (shutdown dari dalam Ubuntu saja tidak menghentikan billing kredit \$100).

---

## Bab 7 · Latihan Mandiri Cepat (Uji Pemahaman)

Coba jawab 5 pertanyaan berikut tanpa melihat catatan di atas:
1. Sebutkan 4 kartu skenario uji Idea 7 beserta kode Policy (`POL-02`–`POL-05`)-nya!
2. Apa bedanya cara `matcher.py` mencocokkan IP `10.10.0.66`, IP `203.0.113.45`, dan domain `4a6f68...exfil-c2.lab`?
3. Kenapa di `enricher.py`, `enrich_pending_alerts()` dipanggil **sebelum** `scan_pending_flows()`?
4. Apa yang terjadi pada alert `new_device` (`10.40.0.99`) saat dicek oleh modul Threat Intelligence?
5. Bagaimana cara analis mengubah status alert dari `OPEN` menjadi `TRUE_POSITIVE` atau `FALSE_POSITIVE`, dan tabel apa saja yang berubah?

> [!NOTE]
> **Kunci Cek Singkat:**  
> 1) `POL-02` Night Upload, `POL-03` Beaconing, `POL-04` DNS Smuggling, `POL-05` New Device.  
> 2) `10.10.0.66` = exact IP `O(1)` dict; `203.0.113.45` = CIDR `ipaddress.ip_network` (`203.0.113.0/24`); `...exfil-c2.lab` = parent-domain suffix (`exfil-c2.lab`) + Shannon entropy.  
> 3) Supaya alert anomali diperkaya menjadi `correlated` dulu, lalu `scan_pending_flows()` melewati `flow_id` yang sama agar tidak terjadi duplikasi alert.  
> 4) `ti_matched = False`, tetapi sistem tetap menghasilkan `analyst_note` & rekomendasi karantina/verifikasi DHCP + entri di `alert_notes`.  
> 5) Melalui Web Console `:8001` (`POST /api/alerts/{id}/notes`) → menambah baris baru di `alert_notes` dan meng-update `triage_status` + `analyst_note` di tabel `alerts` (langsung tampil di Grafana).
