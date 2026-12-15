# AGENTS.md — Network Flow Watch (Idea 7)

## Project context
This repository is the group project **Network Flow Watch** for Network Security (KJK), built for deployment on an Azure for Students VM using Docker Compose.

Planned stack: Zeek (JSON `conn.log`/`dns.log`), PostgreSQL 16, Python services, Loki/Promtail, and Grafana.

## Yusuf's scope
Work only on **Baseline & Anomaly Detection** unless explicitly asked otherwise.

Responsibilities:
- Build and maintain traffic baselines from records stored in PostgreSQL.
- Detect these four scenarios: `night_upload`, `beaconing`, `dns_smuggling`, and `new_device`.
- Insert anomaly alerts into the shared `alerts` table so the Threat Intelligence module can enrich them and Grafana can display them.

Do not take over Zeek/router setup (Mahrinza), flow collection/parsing (Naila), Threat Intelligence/enrichment (Fathur), or Grafana/dashboard integration (Rifki).

## Mandatory workflow
1. Inspect the repository before changing anything. Read `docs/DATA_CONTRACT.md`, `docs/schema.sql`, README, existing Python code, and Docker Compose configuration if present.
2. Treat the current repository schema and data contract as the integration source of truth. Do not invent tables, columns, enum values, API endpoints, or file paths.
3. Check existing implementations and Git status first. Preserve teammates' work and uncommitted changes.
4. Make the smallest coherent changes needed for Yusuf's module. Do not rewrite unrelated services or restructure the project without approval.
5. If the contract is incomplete or conflicts with the schema/code, explain the discrepancy and propose the smallest compatible resolution before changing shared contracts.
6. Implement in small, testable steps. Add or update tests and provide exact commands and results.
7. Never claim a feature works on Azure, with live Zeek traffic, or against the shared database unless it was actually tested there. Clearly label simulated/test data.

## Detection and data rules
- Follow the policy mapping in `docs/DATA_CONTRACT.md`, especially `POL-02` through `POL-05`.
- `night_upload`: use the documented night window (22:00–06:00), relevant zones, and baseline/volume comparison. Avoid arbitrary thresholds when a baseline value is available.
- `beaconing`: evaluate repeated connections and their timing regularity; document the window, minimum observations, and threshold used.
- `dns_smuggling`: use DNS records and documented indicators such as unusually long subdomains or high entropy. Make thresholds configurable and explain them.
- `new_device`: compare internal source devices against the repository's `known_assets` design; do not classify a device as new if asset inventory data is unavailable without explicitly reporting that limitation.
- Handle missing, null, malformed, and out-of-order records safely. Do not silently convert missing measurements into zero.
- Avoid duplicate alerts on repeated processing. Use the schema's supported uniqueness/idempotency mechanism; if none exists, identify the gap before adding one.
- Store timestamps consistently with the schema and existing code.
- Each alert must satisfy all required columns and the shared contract, including `alert_source = 'anomaly_engine'`, the appropriate `scenario_tag`, and `enriched_by_ti = FALSE` where specified.
- Populate `policy_rule_id` and other alert fields according to the actual schema and contract. Do not perform Threat Intelligence enrichment; Fathur's module owns that step.

## Engineering standards
- Use the repository's existing language, framework, style, configuration, and dependency conventions.
- Read database credentials and thresholds from environment/configuration; never hardcode secrets.
- Do not commit `.env`, credentials, tokens, private keys, or real sensitive traffic data.
- Keep database access parameterized; never build SQL using untrusted string interpolation.
- Add useful logs, but do not log passwords, tokens, or unnecessary sensitive payloads.
- Keep the implementation suitable for the documented Azure B2s resource constraints (2 vCPU, 4 GB RAM). Avoid unnecessarily heavy dependencies or processing all historical flows on every poll.
- Do not introduce paid Azure resources or Marketplace images.

## Validation and handoff
Before finishing:
- Run relevant tests, linting, and/or type checks available in the repository.
- Verify database queries and inserts against the actual schema where a test database is available.
- Summarize files changed, behavior implemented, assumptions, configuration, and exact test results.
- List anything not tested, especially live Zeek capture, Azure deployment, and end-to-end Grafana visibility.
- Explain the detection logic in terms Yusuf can present during the individual demo and code-understanding assessment.

# Pembagian Jobdesk Idea 7: Network Flow Watch
## Fathur — Threat Intelligence Analyst
    Tugas:
    Mengumpulkan daftar IP atau alamat yang diketahui berbahaya.
    Melakukan pengecekan IP dari flow records terhadap threat intelligence.
    Mengidentifikasi komunikasi dengan alamat yang mencurigakan.
    Membuat catatan atau keterangan ancaman untuk setiap alert.
    Output: Database threat intelligence dan informasi ancaman pada setiap alert.

## Mahrinza — Network & Sensor Engineer
    Tugas:
    Menyiapkan sensor jaringan menggunakan Suricata, Zeek, atau NetFlow.
    Mengatur port mirroring/SPAN agar sensor bisa melihat lalu lintas jaringan.
    Menghubungkan sensor dengan router/firewall.
    Memastikan sensor dapat menangkap traffic dari Internet, DMZ, Data Zone, dan Office LAN.
    Output: Sensor jaringan yang berfungsi dan dapat menangkap traffic.

## Rifki — Dashboard, Alert & Integration Engineer
    Tugas:
    Membuat dashboard untuk menampilkan aktivitas jaringan.
    Mengintegrasikan data flow, baseline, dan threat intelligence.
    Membuat sistem alert ketika terjadi perubahan traffic atau ancaman.
    Mengatur tampilan informasi seperti IP sumber, IP tujuan, jenis ancaman, dan waktu kejadian.
    Menguji keseluruhan sistem dan memastikan setiap komponen terhubung.
    Output: Dashboard monitoring dan sistem alert yang terintegrasi.

## Yusuf — Baseline & Anomaly Detection Engineer
    Tugas:
    Menganalisis pola traffic jaringan normal.
    Membuat baseline berdasarkan aktivitas jaringan sehari-hari.
    Menentukan indikator aktivitas yang tidak biasa.
    Membuat mekanisme deteksi perubahan traffic dari kondisi normal.
    Output: Baseline traffic dan sistem pendeteksi anomali.

## Naila — Network Flow & Data Engineer
    Tugas:
    Mengumpulkan data traffic dari sensor.
    Mengolah flow records menjadi informasi yang mudah dibaca.
    Mengidentifikasi source IP, destination IP, jumlah data, protokol, dan waktu komunikasi.
    Menyimpan data traffic agar bisa dianalisis lebih lanjut.
    Output: Data flow yang berisi informasi siapa berkomunikasi dengan siapa dan seberapa banyak traffic-nya.