# Anomaly Engine (Yusuf)

Layanan Python ini membangun profil trafik normal pada tabel `baseline_profiles`, mendeteksi empat skenario anomali (POL-02 sampai POL-05), lalu menulis alert ke tabel `alerts`. Alert ditandai `alert_source='anomaly_engine'` dan `enriched_by_ti=FALSE` agar dapat diproses oleh layanan Threat Intelligence. Engine tidak mengatur sensor, mengumpulkan flow, memperkaya TI, atau membuat dashboard.

## Persyaratan

- Python 3.12 atau lebih baru.
- PostgreSQL 16 yang dapat dijangkau dari proses worker.
- Schema proyek sudah diterapkan dari `docs/schema.sql`.
- Hak baca pada `flows`, `known_assets`, dan `baseline_profiles`, serta hak tulis pada `baseline_profiles` dan `alerts`.
- Windows PowerShell, terminal Linux, atau Docker. Contoh lokal di bawah menggunakan PowerShell.

> **Penting:** jangan gunakan database kelompok untuk uji integrasi. Integration test menjalankan DDL dan seed dari `docs/schema.sql` di schema khusus, lalu menghapus schema itu. Gunakan database disposable yang memang dibuat untuk tes.

## Instalasi dan konfigurasi lokal

Dari root repository, jalankan:

```powershell
cd anomaly-engine
python --version
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

Jika `.env` belum ada, perintah di atas menyalin template. Edit `.env` dan isi `DATABASE_URL` dengan alamat database lokal yang sudah disiapkan serta schema proyek yang sudah diterapkan. `.env.example` hanya contoh nama variabel dan nilai default. Jangan menimpa `.env` yang sudah berisi konfigurasi pribadi, dan jangan masukkan credential sungguhan ke Git. `.env` diabaikan oleh Git.

Worker Python **tidak membaca `.env` secara otomatis**. Di PowerShell, muat variabel dari file untuk sesi terminal saat ini tanpa mencetak nilainya:

```powershell
Get-Content .env | ForEach-Object {
    if ($_ -match '^\s*([^#][^=]*)=(.*)$') {
        [Environment]::SetEnvironmentVariable($Matches[1].Trim(), $Matches[2].Trim(), 'Process')
    }
}
```

> Format `.env` yang didukung contoh ini adalah `NAMA=nilai`, seperti `.env.example`; jangan membungkus nilai dengan tanda kutip. Untuk menjalankan ulang worker setelah mengubah `.env`, muat ulang variabel pada terminal.

Jalankan worker dari folder `anomaly-engine`:

```powershell
python -m app.worker
```

Worker akan terus berjalan, menulis ringkasan siklus ke log, lalu tidur sesuai `POLL_INTERVAL_SECONDS`. Hentikan dengan `Ctrl+C`.

### Menjalankan melalui Docker

Bangun image dari folder `anomaly-engine`:

```powershell
docker build -t nfw-anomaly-engine .
```

Jalankan pada Docker network yang sama dengan PostgreSQL. File `.env` dibaca oleh Docker, bukan oleh Python:

```powershell
docker run --env-file .env --network <nama-network-tim> nfw-anomaly-engine
```

Ganti `<nama-network-tim>` dengan network yang benar-benar tersedia. Jangan meneruskan port host untuk worker ini. Repository ini belum memiliki root `docker-compose.yml`, jadi service Compose dan urutan health check database masih perlu disepakati bersama pemilik integrasi.

## Konfigurasi

Semua nilai berikut berasal dari `anomaly-engine/.env.example`. `DATABASE_URL` wajib; variabel lain memakai default jika tidak disetel. Parser konfigurasi menolak nilai angka yang tidak valid, angka non-finite, timezone yang tidak dikenal, jam malam di luar 0–23, serta ukuran batch kurang dari 2.

| Variabel | Default | Fungsi |
| --- | --- | --- |
| `DATABASE_URL` | wajib | URL PostgreSQL (`postgresql://` atau `postgres://`). |
| `DETECTION_TIMEZONE` | `Asia/Jakarta` | Zona waktu untuk pengelompokan jam lokal. Timestamp database tetap `TIMESTAMPTZ`. |
| `BASELINE_LOOKBACK_DAYS` | `14` | Banyak hari kalender sebelumnya yang dibaca untuk profil. |
| `BASELINE_MIN_SAMPLE_DAYS` | `7` | Minimum hari teramati sebelum profil disimpan/dipakai. |
| `BASELINE_REFRESH_SECONDS` | `3600` | Jeda minimum antar refresh baseline. |
| `BASELINE_MAX_AGE_HOURS` | `48` | Umur maksimum profil agar boleh dipakai detektor POL-02. |
| `POLL_INTERVAL_SECONDS` | `10` | Jeda antar siklus worker, termasuk setelah error. |
| `FLOW_BATCH_SIZE` | `500` | Batas total batch per siklus; dibagi untuk polling berjalan dan backfill. |
| `FLOW_REPLAY_OVERLAP_HOURS` | `48` | Rentang ulang untuk polling berjalan. |
| `BACKFILL_LOOKBACK_HOURS` | `168` | Batas umur flow yang dipindai pada backfill. |
| `BACKFILL_INTERVAL_SECONDS` | `3600` | Jeda antar backfill penuh. |
| `NIGHT_WINDOW_START_HOUR` / `NIGHT_WINDOW_END_HOUR` | `22` / `6` | Batas jam lokal POL-02; rentang melewati tengah malam. |
| `NIGHT_UPLOAD_STDDEV_MULTIPLIER` | `3.0` | Pengali simpangan baku pada ambang POL-02. |
| `BEACON_WINDOW_MINUTES` | `30` | Panjang jendela tetap untuk POL-03. |
| `BEACON_MIN_OBSERVATIONS` | `8` | Jumlah minimum flow per endpoint dan jendela POL-03. |
| `BEACON_MAX_CV` | `0.10` | CV maksimum interval koneksi agar dianggap teratur. |
| `BEACON_MAX_FLOWS_PER_GROUP` | `128` | Batas flow tiap kelompok endpoint; kelompok yang lebih besar dilewati. |
| `DNS_LABEL_LENGTH_THRESHOLD` | `32` | Panjang minimum label DNS yang mencurigakan. |
| `DNS_ENTROPY_THRESHOLD` | `3.8` | Entropi minimum label DNS dalam bit per karakter. |

## Pengujian

### Unit test

Unit test menggunakan data simulasi dan tidak membutuhkan koneksi database:

```powershell
cd anomaly-engine
python -m unittest discover -s tests -v
```

Tes ini mencakup agregasi baseline, empat detektor, validasi konfigurasi, inventory kosong, dan retry worker. Test PostgreSQL akan tampil sebagai `skipped` jika safety gate tidak disetel; itu bukan bukti bahwa SQL PostgreSQL telah diuji.

### PostgreSQL integration test

Siapkan database PostgreSQL **khusus dan disposable** terlebih dahulu. Nama database harus memuat kata `test`, misalnya `nfw_disposable_test`. Database tersebut harus dapat dihapus setelah tes; jangan pilih database kelompok, development bersama, atau production.

Di PowerShell, dari folder `anomaly-engine`, set kedua safety gate ke database disposable itu:

```powershell
$env:TEST_DATABASE_URL = 'postgresql://<user>:<password>@localhost:5432/nfw_disposable_test'
$env:ANOMALY_TEST_DATABASE_DISPOSABLE = 'YES'
python -m unittest discover -s tests -p 'test_postgres_integration.py' -v
```

Tes memverifikasi nama database dan flag sebelum berjalan. Ia membuat schema sementara bernama acak, menerapkan isi aktual `docs/schema.sql`, menjalankan pengujian, lalu menghapus schema sementara tersebut. Pengguna database perlu memiliki hak untuk membuat/menghapus schema. Database itu sendiri tidak dibuat atau dihapus oleh test.

Tes integrasi mencakup refresh baseline dan pengecualian bucket yang ter-alert, agregasi jam tertutup, pengambilan jendela beacon dengan batas per kelompok, insert alert dan konkurensi advisory lock, reaktivasi `new_device`, serta rollback transaksi. Untuk menghapus URL dari environment PowerShell setelah selesai:

```powershell
Remove-Item Env:TEST_DATABASE_URL
Remove-Item Env:ANOMALY_TEST_DATABASE_DISPOSABLE
```

Pemeriksaan tambahan yang tersedia:

```powershell
python -m compileall -q app tests
git diff --check
```

## Troubleshooting

- **`DATABASE_URL must use postgresql:// or postgres://`:** pastikan variabel sudah dimuat ke sesi terminal dan skemanya benar. Jangan menaruh tanda kutip di dalam nilai `.env`.
- **Connection refused / timeout:** pastikan PostgreSQL hidup, host dan port dapat dijangkau, database sudah dibuat, dan firewall/container network mengizinkan koneksi. Dari container, `localhost` menunjuk ke container itu sendiri; gunakan hostname service PostgreSQL.
- **Tabel tidak ditemukan atau akses ditolak:** terapkan schema proyek pada database yang benar dan periksa izin baca/tulis yang diperlukan. Engine tidak membuat atau mengubah schema.
- **`Unknown DETECTION_TIMEZONE`:** pakai nama zona IANA, misalnya `Asia/Jakarta`. Pada instalasi Python Windows yang tidak memiliki basis data zona waktu, pasang paket `tzdata` pada virtual environment: `python -m pip install tzdata`.
- **Integration test tetap `skipped`:** set `TEST_DATABASE_URL` dan `ANOMALY_TEST_DATABASE_DISPOSABLE=YES` pada proses yang sama; nama database harus memuat `test`.
- **Safety check integration test gagal:** gunakan database uji disposable yang terpisah dan namanya mengandung `test`. Jangan menurunkan atau menghapus safety gate.
- **Banyak beacon group dilewati:** jumlah flow kelompok melebihi `BEACON_MAX_FLOWS_PER_GROUP`; tingkatkan batas hanya setelah mempertimbangkan memori dan CPU, atau atur data simulasi agar sesuai kapasitas.
- **Baseline tidak tersedia:** baseline butuh minimal `BASELINE_MIN_SAMPLE_DAYS` tanggal yang benar-benar memiliki data pada kombinasi zona/jam/protokol yang sama. Hari kosong tidak dianggap sampel nol.

## Cara kerja dan batasan

- Baseline menggunakan hari lokal yang sudah lengkap, dipisah berdasarkan zona sumber, zona tujuan, jam, dan protokol. Hari tanpa flow tidak diisi nol.
- POL-02 mengecek total `orig_bytes` dari bucket satu jam yang sudah tertutup terhadap `avg_bytes + K × std_bytes`. Tanpa baseline yang cukup dan masih baru, engine tidak mengeluarkan temuan POL-02.
- POL-03 menilai keteraturan waktu koneksi, bukan membuktikan bahwa tujuan adalah C2. Health check berkala dapat menjadi false positive.
- POL-04 memakai panjang dan entropi label DNS sebagai indikator. Ini bukan bukti bahwa data benar-benar diselundupkan.
- POL-05 memakai IP sumber sebagai identitas sementara. NAT, DHCP, dan pergantian alamat dapat memengaruhi klasifikasi. Jika inventory kosong, deteksi ini dilewati; jika query inventory gagal, siklus worker gagal dan dicoba ulang tanpa memajukan cursor.
- Schema tidak menyediakan heartbeat sensor. Hari kosong tidak dimasukkan sebagai nol, tetapi kehilangan sebagian rekaman dalam satu hari tidak dapat diketahui. `flows.orig_bytes` juga `NOT NULL DEFAULT 0`, sehingga nol tidak bisa dibedakan dari byte yang tidak diketahui pada tahap ini.
- Alert tidak memiliki unique constraint. Engine memakai advisory lock transaksi dan memeriksa alert lama agar replay tidak menggandakan temuan. Engine tidak mengubah `flows.ti_checked` dan tidak mengisi catatan/enrichment TI.
- Live replay terbatas 48 jam dan backfill terbatas 168 jam secara default. Tidak ada checkpoint persisten; flow terlambat di luar horizon dapat terlewat.
- Docker, Azure, Zeek live, layanan Fathur, Grafana, dan koneksi database kelompok harus diuji terpisah. Unit test simulasi tidak membuktikan integrasi tersebut.
