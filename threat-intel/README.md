# Modul Threat Intelligence & Alert Triage (`threat-intel/`)

**Owner:** Fathur — *Threat Intelligence Analyst* (Idea 7: *Network Flow Watch*)

Modul ini bertugas mengelola **Database Threat Intelligence**, mencocokkan *flow records* terhadap daftar IP/CIDR/domain berbahaya, mengorelasikan hasil deteksi anomali, serta menyediakan **catatan ancaman (*a note per alert*)** secara otomatis maupun manual.

---

## Struktur Modul

| File | Fungsi |
| :--- | :--- |
| `data/custom_iocs.json` | Daftar Custom Lab IOC (IP, CIDR, domain simulasi) agar demo 4 kartu Idea 7 berjalan 100% deterministik. |
| `app/config.py` | Membaca konfigurasi environment (`DATABASE_URL`, interval sync/scan, threshold entropi DNS). |
| `app/db.py` | Adapter database parameterized (mendukung **PostgreSQL 16** di Azure/Docker dan **SQLite** untuk uji lokal cepat). |
| `app/feeds.py` | Kolektor feed Threat Intelligence publik gratis (**Feodo Tracker**, **Spamhaus DROP**, **Emerging Threats**, **URLhaus**) + Custom Lab IOC + opsional **AbuseIPDB**. |
| `app/matcher.py` | Mesin pencocokan in-memory cepat: exact IP (`O(1)`), CIDR subnet (`ipaddress`), suffix domain (menangkap subdomain acak pada *DNS smuggling*), serta kalkulator **Shannon entropy** untuk query DNS. |
| `app/notes.py` | Generator keterangan ancaman (*note per alert*) yang memetakan setiap alert ke Security Policy (`POL-01` s.d. `POL-05`), teknik **MITRE ATT&CK**, dan langkah mitigasi. |
| `app/enricher.py` | Worker inti yang memindai `flows` (`ti_checked = FALSE`), memperkaya `alerts` dari Yusuf (`enriched_by_ti = FALSE`), mencegah duplikasi lewat korelasi (`alert_source = 'correlated'`), serta menyimpan riwayat triage di `alert_notes`. |
| `app/api.py` & `app/static/index.html` | REST API FastAPI (port `8001`), Swagger UI (`/docs`), dan Web Triage Console (`/`) untuk demo live. |
| `scripts/simulate_demo.py` | Skrip simulasi end-to-end 4 kartu skenario Idea 7 (*Beaconing*, *Night upload*, *DNS smuggling*, *New device*) + trafik normal. |
| `tests/test_threat_intel.py` | Unit & integration test lengkap tanpa perlu dependensi eksternal. |

---

## Menjalankan Uji & Simulasi Lokal (Tanpa PostgreSQL / Docker)

```bash
cd threat-intel

# 1. Jalankan seluruh unit & integration test (stdlib unittest)
python3 -m unittest discover -s tests -v

# 2. Jalankan simulasi end-to-end 4 kartu skenario Idea 7 (SQLite lokal)
python3 scripts/simulate_demo.py --offline
```

Untuk mencoba sinkronisasi dengan **public OSINT feeds sungguhan** (Feodo Tracker, Spamhaus DROP, Emerging Threats, URLhaus):
```bash
python3 scripts/simulate_demo.py
```

---

## Menjalankan Service API + Web Console (Docker / Azure B2s)

```bash
docker build -t nfw-threat-intel ./threat-intel
docker run --rm -p 8001:8001 \
  -e DATABASE_URL=postgresql://nfw:nfw_secret@postgres:5432/network_flow_watch \
  nfw-threat-intel
```

Akses setelah berjalan:
- **Threat Intel & Triage Web Console:** `http://<AZURE_VM_IP>:8001/`
- **Interactive Swagger API Docs:** `http://<AZURE_VM_IP>:8001/docs`
- **Health Check:** `http://<AZURE_VM_IP>:8001/health`

---

## Panduan Penjelasan Saat Demo Week 16 (*Level of Understanding*)

1. **Mengapa ada 2 sumber IOC (Public Feeds + Custom Lab IOC)?**
   - Public feeds (Feodo Tracker, Spamhaus DROP, Emerging Threats, URLhaus) membuktikan sistem mengambil Threat Intelligence nyata dari internet secara berkala.
   - Custom Lab IOC memastikan saat simulasi serangan di lab Docker Azure (menggunakan IP privat zona `internet` `10.10.0.x` dan domain `.lab`), kita tidak perlu mengirim trafik berbahaya ke server malware sungguhan di internet, namun TI matching tetap dapat dibuktikan secara live.
2. **Bagaimana cara mencocokkan IP, CIDR, dan DNS Smuggling?**
   - Exact IP dicocokkan dengan dictionary (`O(1)`).
   - Rentang CIDR dari Spamhaus DROP dicocokkan dengan `ipaddress.ip_network`.
   - Pada *DNS smuggling* (mis. `4a6f686e...secret.exfil-c2.lab`), pencocokan dilakukan secara **parent-domain suffix** sehingga subdomain acak tetap cocok ke domain induk berbahaya `exfil-c2.lab`, sekaligus dihitung **entropi Shannon** untuk membuktikan muatan data terenkode.
3. **Bagaimana integrasi dengan tim & pemenuhan "a note per alert"?**
   - Setiap alert anomali dari Yusuf (`enriched_by_ti = FALSE`) diperkaya oleh `enricher.py`. Jika IP/domain-nya juga cocok dengan TI, `alert_source` dinaikkan menjadi `correlated` dan `severity` dinaikkan ke minimal `HIGH`/`CRITICAL`.
   - Baik cocok TI maupun tidak, **setiap alert** tetap mendapat `analyst_note`, `policy_rule_id` (`POL-01`..`POL-05`), `mitre_attack`, dan `recommended_action`, yang otomatis tampil di Grafana milik Rifki dan dapat ditambah catatan investigasi manual lewat Console `:8001`.
