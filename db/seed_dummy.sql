-- =============================================================================
-- Data dummy untuk membangun & menguji dashboard Grafana SEBELUM modul lain jadi.
-- HANYA untuk development. Jangan dijalankan saat demo dengan data asli.
--
-- Isi (IP, port, dan izin firewall mengikuti lab Mahrinza, docs/NETWORK_SENSOR.md):
--   * 7 hari trafik normal, pola jam kerja vs malam
--   * baseline_profiles dengan definisi yang SAMA dengan anomaly-engine Yusuf:
--     SUM(orig_bytes) per (zona sumber, zona tujuan, jam WIB, proto) per hari,
--     lalu rata-rata & standar deviasi populasi antar hari
--   * 4 skenario Idea 7 sebagai flow
--   * alert dummy gaya Yusuf (enriched_by_ti = FALSE) untuk 4 skenario
--   * 1 flow ke CIDR berbahaya 203.0.113.45 TANPA alert -> dideteksi modul TI Fathur
--
-- Jalankan:
--   docker compose exec -T postgres psql -U nfw -d network_flow_watch < db/seed_dummy.sql
-- Kalau container anomaly-engine (Yusuf) sudah jalan, lewati alert dummy supaya
-- alert dibuat oleh engine Yusuf sendiri dari flow seed:
--   docker compose exec -T postgres psql -U nfw -d network_flow_watch -v skip_alerts=1 < db/seed_dummy.sql
--
-- Semua waktu relatif terhadap NOW(), jadi panel "Last 24 hours" langsung terisi.
-- Script bisa dijalankan ulang: data seed lama dihapus dulu (uid diawali 'SEED-').
-- =============================================================================

BEGIN;

-- 0. Bersihkan seed sebelumnya ----------------------------------------------
DELETE FROM alerts WHERE summary LIKE '[SEED]%'
   OR flow_id IN (SELECT id FROM flows WHERE uid LIKE 'SEED-%');
DELETE FROM flows WHERE uid LIKE 'SEED-%';

-- 1. Trafik normal 7 hari -------------------------------------------------
-- pola: jam kerja WIB (08-17) ramai, malam sepi
WITH hours AS (
    SELECT h AS hour_ts,
           EXTRACT(HOUR FROM h AT TIME ZONE 'Asia/Jakarta')::int AS jam_wib
    FROM generate_series(date_trunc('hour', NOW()) - INTERVAL '7 days',
                         date_trunc('hour', NOW()) - INTERVAL '1 hour',
                         INTERVAL '1 hour') AS h
),
pairs(name, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto, service, base_bytes, flows_per_hour) AS (
    VALUES
      ('web',     '10.40.0.10', 'office_lan', '10.20.0.10', 'dmz',       80,   'tcp', 'http',       180000, 6),
      ('web2',    '10.40.0.11', 'office_lan', '10.20.0.10', 'dmz',       80,   'tcp', 'http',       150000, 5),
      ('dns',     '10.40.0.10', 'office_lan', '10.20.0.53', 'dmz',       53,   'udp', 'dns',           220, 4),
      ('lan-db',  '10.40.0.11', 'office_lan', '10.30.0.10', 'data_zone', 5432, 'tcp', 'postgresql',  60000, 4),
      ('ext-web', '10.10.0.10', 'internet',   '10.20.0.10', 'dmz',       80,   'tcp', 'http',        90000, 3),
      ('lan-inet','10.40.0.11', 'office_lan', '10.10.0.10', 'internet',  80,   'tcp', 'http',        40000, 2)
),
expanded AS (
    SELECT p.*, hr.hour_ts, hr.jam_wib, n
    FROM pairs p
    CROSS JOIN hours hr
    CROSS JOIN LATERAL generate_series(
        1,
        CASE WHEN hr.jam_wib BETWEEN 8 AND 17 THEN p.flows_per_hour
             ELSE GREATEST(1, p.flows_per_hour / 3) END
    ) AS n
)
INSERT INTO flows (ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone,
                   proto, service, orig_bytes, resp_bytes, total_bytes, duration,
                   conn_state, dns_query, dns_qtype, ti_checked)
SELECT
    hour_ts + (random() * INTERVAL '59 minutes'),
    'SEED-N-' || name || '-' || extract(epoch FROM hour_ts)::bigint || '-' || n,
    src_ip, 40000 + (random() * 20000)::int, src_zone,
    dst_ip, dst_port, dst_zone, proto, service,
    o, r, o + r,
    round((random() * 3)::numeric, 3),
    'SF',
    CASE WHEN name = 'dns'
         THEN (ARRAY['www.its.ac.id','mail.google.com','update.microsoft.com','api.github.com'])[1 + (random()*3)::int]
    END,
    CASE WHEN name = 'dns' THEN 'A' END,
    FALSE
FROM (
    SELECT e.*,
           (base_bytes * CASE WHEN jam_wib BETWEEN 8 AND 17 THEN 1.0 ELSE 0.3 END
                       * (0.25 + random() * 0.15))::bigint AS o,
           (base_bytes * CASE WHEN jam_wib BETWEEN 8 AND 17 THEN 1.0 ELSE 0.3 END
                       * (0.6 + random() * 0.3))::bigint AS r
    FROM expanded e
) x;

-- 2. Baseline dari trafik normal — definisi sama dengan anomaly-engine/app/baseline.py --
INSERT INTO baseline_profiles (src_zone, dst_zone, hour_of_day, proto,
                               avg_bytes, std_bytes, avg_flow_count, std_flow_count,
                               sample_days, updated_at)
SELECT src_zone, dst_zone, jam_wib, proto,
       AVG(bytes), STDDEV_POP(bytes),
       AVG(cnt),   STDDEV_POP(cnt),
       COUNT(*), NOW()
FROM (
    SELECT src_zone, dst_zone, proto,
           EXTRACT(HOUR FROM ts AT TIME ZONE 'Asia/Jakarta')::int AS jam_wib,
           (ts AT TIME ZONE 'Asia/Jakarta')::date AS hari,
           SUM(orig_bytes) AS bytes, COUNT(*) AS cnt
    FROM flows
    WHERE uid LIKE 'SEED-N-%'
    GROUP BY 1, 2, 3, 4, 5
) per_hari
GROUP BY src_zone, dst_zone, jam_wib, proto
ON CONFLICT (src_zone, dst_zone, hour_of_day, proto) DO UPDATE SET
    avg_bytes = EXCLUDED.avg_bytes, std_bytes = EXCLUDED.std_bytes,
    avg_flow_count = EXCLUDED.avg_flow_count, std_flow_count = EXCLUDED.std_flow_count,
    sample_days = EXCLUDED.sample_days, updated_at = NOW();

-- 3. Skenario anomali ------------------------------------------------------
-- Jam 02:00 WIB terakhir sebelum sekarang (untuk Night upload)
CREATE TEMP TABLE seed_t ON COMMIT DROP AS
SELECT CASE
         WHEN (date_trunc('day', NOW() AT TIME ZONE 'Asia/Jakarta') + INTERVAL '2 hours')
              AT TIME ZONE 'Asia/Jakarta' < NOW()
         THEN (date_trunc('day', NOW() AT TIME ZONE 'Asia/Jakarta') + INTERVAL '2 hours')
              AT TIME ZONE 'Asia/Jakarta'
         ELSE (date_trunc('day', NOW() AT TIME ZONE 'Asia/Jakarta') - INTERVAL '22 hours')
              AT TIME ZONE 'Asia/Jakarta'
       END AS night_ts;

-- 3a. Night upload: PC01 (office_lan) -> upload server 10.10.0.77, 150 MB jam 02:00 WIB
INSERT INTO flows (ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone, proto, service,
                   orig_bytes, resp_bytes, total_bytes, duration, conn_state, ti_checked)
SELECT night_ts + (n * INTERVAL '4 minutes'), 'SEED-A-night-' || n,
       '10.40.0.10', 51000 + n, 'office_lan', '10.10.0.77', 80, 'internet', 'tcp', 'http',
       52428800, 9000, 52437800, 40.5, 'SF', TRUE
FROM seed_t, generate_series(0, 2) n;

-- 3b. Beaconing: office PC -> C2 10.10.0.66 tiap ~60 detik selama 1 jam
INSERT INTO flows (ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone, proto, service,
                   orig_bytes, resp_bytes, total_bytes, duration, conn_state, ti_checked)
SELECT NOW() - INTERVAL '2 hours' + (n * INTERVAL '60 seconds') + (random() * INTERVAL '2 seconds'),
       'SEED-A-beacon-' || n,
       '10.40.0.10', 49000 + n, 'office_lan', '10.10.0.66', 80, 'internet', 'tcp', 'http',
       310, 120, 430, 0.2, 'SF', TRUE
FROM generate_series(0, 59) n;

-- 3c. DNS smuggling: subdomain hex panjang ke exfil-c2.lab
INSERT INTO flows (ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone, proto, service,
                   orig_bytes, resp_bytes, total_bytes, duration, conn_state, dns_query, dns_qtype, ti_checked)
SELECT NOW() - INTERVAL '90 minutes' + (n * INTERVAL '20 seconds'),
       'SEED-A-dns-' || n,
       '10.40.0.11', 53000 + n, 'office_lan', '10.20.0.53', 53, 'dmz', 'udp', 'dns',
       180, 90, 270, 0.01, 'SF',
       md5(random()::text) || '.' || md5(random()::text) || '.exfil-c2.lab', 'TXT', TRUE
FROM generate_series(0, 29) n;

-- 3d. New device: 10.40.0.99 (tidak ada di known_assets) mencoba akses web & DB
INSERT INTO flows (ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone, proto, service,
                   orig_bytes, resp_bytes, total_bytes, duration, conn_state, ti_checked)
VALUES
  (NOW() - INTERVAL '40 minutes', 'SEED-A-newdev-1', '10.40.0.99', 50111, 'office_lan',
   '10.20.0.10', 80, 'dmz', 'tcp', NULL, 0, 0, 0, 5.0, 'S0', TRUE),
  (NOW() - INTERVAL '38 minutes', 'SEED-A-newdev-2', '10.40.0.99', 50112, 'office_lan',
   '10.30.0.10', 5432, 'data_zone', 'tcp', NULL, 0, 0, 0, 3.0, 'S0', TRUE);

-- 3e. Kontak ke CIDR berbahaya (Spamhaus-like 203.0.113.0/24) — sengaja TANPA alert
--     dan ti_checked = FALSE agar modul TI Fathur yang membuat alert-nya.
INSERT INTO flows (ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone, proto, service,
                   orig_bytes, resp_bytes, total_bytes, duration, conn_state, ti_checked)
VALUES (NOW() - INTERVAL '15 minutes', 'SEED-A-cidr-1', '10.40.0.11', 50555, 'office_lan',
        '203.0.113.45', 80, 'internet', 'tcp', 'http', 4200, 88000, 92200, 2.4, 'SF', FALSE);

-- 4. Alert gaya Yusuf (anomaly_engine, enriched_by_ti = FALSE) ---------------
\if :{?skip_alerts}
\echo 'skip_alerts: alert dummy dilewati, biarkan anomaly-engine Yusuf yang membuat alert'
\else
INSERT INTO alerts (ts, flow_id, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto, dns_query,
                    alert_source, scenario_tag, threat_type, severity, policy_rule_id, summary, enriched_by_ti)
SELECT f.ts, f.id, f.src_ip, f.src_zone, f.dst_ip, f.dst_zone, f.dst_port, f.proto, f.dns_query,
       'anomaly_engine', s.scenario_tag, s.threat_type, s.severity, s.policy, '[SEED] ' || s.summary, FALSE
FROM (VALUES
    ('SEED-A-night-0',  'night_upload',  'off_hours_exfiltration', 'HIGH',   'POL-02',
     'Upload 150 MB dari office_lan ke internet pada jam malam (jauh di atas baseline)'),
    ('SEED-A-beacon-59','beaconing',     'periodic_beaconing',  'MEDIUM', 'POL-03',
     '60 koneksi periodik ~60 detik (jitter rendah) dari 10.40.0.10 ke 10.10.0.66'),
    ('SEED-A-dns-29',   'dns_smuggling', 'dns_tunneling_indicator', 'MEDIUM', 'POL-04',
     '30 query TXT dengan subdomain hex panjang (entropi tinggi) dari 10.40.0.11'),
    ('SEED-A-newdev-1', 'new_device',    'unauthorized_device', 'MEDIUM', 'POL-05',
     'Perangkat baru 10.40.0.99 tidak terdaftar di known_assets aktif di office_lan')
) AS s(uid, scenario_tag, threat_type, severity, policy, summary)
JOIN flows f ON f.uid = s.uid;
\endif

COMMIT;

-- Ringkasan
SELECT 'flows' AS tabel, COUNT(*) FROM flows WHERE uid LIKE 'SEED-%'
UNION ALL SELECT 'baseline_profiles', COUNT(*) FROM baseline_profiles
UNION ALL SELECT 'alerts (seed)', COUNT(*) FROM alerts WHERE summary LIKE '[SEED]%';