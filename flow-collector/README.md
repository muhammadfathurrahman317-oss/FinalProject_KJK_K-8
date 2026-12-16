# Flow Collector (`flow-collector`)

Layanan pengumpul dan normalisasi log Zeek (`conn.log` dan `dns.log`) ke PostgreSQL (`flows`).

## Jalankan Unit Test

Dari folder `flow-collector`:

```bash
python -m unittest discover -s tests -v
```

## Simulator demo untuk Anomaly Engine

`scripts/simulate_flows.py` memasukkan flow sintetis ke database yang dipilih melalui `DATABASE_URL`. Jalankan hanya terhadap database development atau disposable, jangan database shared atau produksi.

- POL-02 memakai waktu pukul 02:15 Asia/Jakarta pada jam yang sudah tertutup. Waktu disimpan sebagai ISO timestamp UTC yang timezone-aware.
- POL-03 menghasilkan 9 koneksi dengan sumber, tujuan, port, dan protokol yang sama. Semua timestamp berada dalam satu jendela epoch 30 menit dan berjarak 60 detik, menghasilkan 8 interval dengan CV 0.
- Uji simulator dan konversi timestamp dapat dijalankan dengan perintah unit test di atas. Salah satu tes meneruskan timestamp melalui parser collector lalu memeriksa parser timestamp Anomaly Engine; tes ini tidak menulis data ke database.

Simulator hanya menyiapkan data. Hasil deteksi POL-02 juga bergantung pada baseline yang tersedia, sedangkan unit test tidak membuktikan integrasi end-to-end.
