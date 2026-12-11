-- =============================================================================
-- Network Flow Watch (Idea 7) — Shared PostgreSQL 16 Schema
-- Course: Network Security (ET234302) · ITS · Kelompok 8
-- Mount path in Docker Compose: /docker-entrypoint-initdb.d/01_schema.sql
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. Asset Inventory & Zone Mapping (Owner: Mahrinza / Naila / Yusuf)
--    Digunakan untuk memetakan IP ke zona jaringan dan mendeteksi "New device".
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS known_assets (
    ip_address      VARCHAR(45) PRIMARY KEY,
    hostname        VARCHAR(120) NOT NULL,
    mac_address     VARCHAR(32),
    zone            VARCHAR(32) NOT NULL CHECK (zone IN ('internet', 'dmz', 'data_zone', 'office_lan', 'mgmt_zone')),
    role            VARCHAR(120),
    is_authorized   BOOLEAN NOT NULL DEFAULT TRUE,
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- -----------------------------------------------------------------------------
-- 2. Network Flow Records (Owner: Naila — Network Flow & Data Engineer)
--    Hasil parsing Zeek conn.log & dns.log (atau Suricata eve.json flow/dns).
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS flows (
    id              BIGSERIAL PRIMARY KEY,
    ts              TIMESTAMPTZ NOT NULL,
    uid             VARCHAR(64) UNIQUE,
    src_ip          VARCHAR(45) NOT NULL,
    src_port        INTEGER,
    src_zone        VARCHAR(32) NOT NULL DEFAULT 'unknown',
    dst_ip          VARCHAR(45) NOT NULL,
    dst_port        INTEGER,
    dst_zone        VARCHAR(32) NOT NULL DEFAULT 'unknown',
    proto           VARCHAR(16) NOT NULL,
    service         VARCHAR(32),
    orig_bytes      BIGINT NOT NULL DEFAULT 0,
    resp_bytes      BIGINT NOT NULL DEFAULT 0,
    total_bytes     BIGINT NOT NULL DEFAULT 0,
    duration        DOUBLE PRECISION NOT NULL DEFAULT 0,
    conn_state      VARCHAR(16),
    dns_query       TEXT,
    dns_qtype       VARCHAR(16),
    ti_checked      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_flows_ts          ON flows (ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_src_dst     ON flows (src_ip, dst_ip);
CREATE INDEX IF NOT EXISTS idx_flows_ti_checked  ON flows (ti_checked) WHERE ti_checked = FALSE;
CREATE INDEX IF NOT EXISTS idx_flows_zones       ON flows (src_zone, dst_zone);

-- -----------------------------------------------------------------------------
-- 3. Traffic Baseline Profiles (Owner: Yusuf — Baseline & Anomaly Engineer)
--    Menyimpan profil trafik normal per pasangan zona dan jam (0-23).
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS baseline_profiles (
    id              SERIAL PRIMARY KEY,
    src_zone        VARCHAR(32) NOT NULL,
    dst_zone        VARCHAR(32) NOT NULL,
    hour_of_day     SMALLINT NOT NULL CHECK (hour_of_day BETWEEN 0 AND 23),
    proto           VARCHAR(16) NOT NULL DEFAULT 'all',
    avg_bytes       DOUBLE PRECISION NOT NULL DEFAULT 0,
    std_bytes       DOUBLE PRECISION NOT NULL DEFAULT 0,
    avg_flow_count  DOUBLE PRECISION NOT NULL DEFAULT 0,
    std_flow_count  DOUBLE PRECISION NOT NULL DEFAULT 0,
    sample_days     INTEGER NOT NULL DEFAULT 1,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (src_zone, dst_zone, hour_of_day, proto)
);

-- -----------------------------------------------------------------------------
-- 4. Threat Intelligence Database (Owner: Fathur — Threat Intelligence Analyst)
--    Menyimpan IOC berbahaya dari feed publik & custom lab IOC.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS threat_intel (
    id              SERIAL PRIMARY KEY,
    indicator       VARCHAR(255) NOT NULL,
    indicator_type  VARCHAR(16) NOT NULL CHECK (indicator_type IN ('ip', 'cidr', 'domain')),
    threat_type     VARCHAR(64) NOT NULL,
    severity        VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    confidence      SMALLINT NOT NULL DEFAULT 80 CHECK (confidence BETWEEN 0 AND 100),
    source          VARCHAR(64) NOT NULL,
    mitre_attack    VARCHAR(32),
    description     TEXT NOT NULL,
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_updated    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE (indicator, source)
);

CREATE INDEX IF NOT EXISTS idx_ti_active_type    ON threat_intel (indicator_type, is_active);
CREATE INDEX IF NOT EXISTS idx_ti_indicator      ON threat_intel (indicator);
CREATE INDEX IF NOT EXISTS idx_ti_source         ON threat_intel (source);

-- -----------------------------------------------------------------------------
-- 5. Unified Security Alerts (Yusuf -> Fathur Enrichment -> Rifki Dashboard)
--    Yusuf menulis alert anomali (enriched_by_ti = FALSE).
--    Fathur menulis alert TI langsung DAN melengkapi semua alert dengan status TI + catatan.
--    Rifki menampilkan tabel ini langsung di Grafana.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
    id                  BIGSERIAL PRIMARY KEY,
    ts                  TIMESTAMPTZ NOT NULL,
    flow_id             BIGINT REFERENCES flows(id) ON DELETE SET NULL,
    src_ip              VARCHAR(45) NOT NULL,
    src_zone            VARCHAR(32) NOT NULL DEFAULT 'unknown',
    dst_ip              VARCHAR(45) NOT NULL,
    dst_zone            VARCHAR(32) NOT NULL DEFAULT 'unknown',
    dst_port            INTEGER,
    proto               VARCHAR(16),
    dns_query           TEXT,
    alert_source        VARCHAR(32) NOT NULL CHECK (alert_source IN ('threat_intel', 'anomaly_engine', 'correlated')),
    scenario_tag        VARCHAR(64) NOT NULL,
    threat_type         VARCHAR(64) NOT NULL,
    severity            VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    policy_rule_id      VARCHAR(32),
    ti_matched          BOOLEAN NOT NULL DEFAULT FALSE,
    ti_indicator        VARCHAR(255),
    ti_source           VARCHAR(64),
    ti_confidence       SMALLINT NOT NULL DEFAULT 0,
    mitre_attack        VARCHAR(32),
    summary             TEXT NOT NULL,
    analyst_note        TEXT,
    recommended_action  TEXT,
    triage_status       VARCHAR(32) NOT NULL DEFAULT 'OPEN'
                        CHECK (triage_status IN ('OPEN', 'INVESTIGATING', 'TRUE_POSITIVE', 'FALSE_POSITIVE', 'RESOLVED')),
    enriched_by_ti      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_ts         ON alerts (ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity   ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_enriched   ON alerts (enriched_by_ti) WHERE enriched_by_ti = FALSE;
CREATE INDEX IF NOT EXISTS idx_alerts_scenario   ON alerts (scenario_tag);

-- -----------------------------------------------------------------------------
-- 6. Alert Triage Notes Audit Trail (Owner: Fathur — Threat Intelligence Analyst)
--    Riwayat catatan ancaman (otomatis & manual oleh analis) untuk setiap alert.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alert_notes (
    id                  BIGSERIAL PRIMARY KEY,
    alert_id            BIGINT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    author              VARCHAR(80) NOT NULL,
    verdict             VARCHAR(32) NOT NULL DEFAULT 'NEEDS_INVESTIGATION'
                        CHECK (verdict IN ('NEEDS_INVESTIGATION', 'TRUE_POSITIVE', 'FALSE_POSITIVE', 'BENIGN')),
    note                TEXT NOT NULL,
    recommended_action  TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_notes_alert ON alert_notes (alert_id, created_at DESC);

-- -----------------------------------------------------------------------------
-- 7. Grafana-Ready Views (Untuk memudahkan panel Rifki)
-- -----------------------------------------------------------------------------

-- View A: Who-Talks-To-Whom summary (grafik & tabel komunikasi antar host/zona)
CREATE OR REPLACE VIEW v_who_talks_to_whom AS
SELECT
    f.src_ip,
    f.src_zone,
    f.dst_ip,
    f.dst_zone,
    f.proto,
    COUNT(*) AS flow_count,
    SUM(f.orig_bytes) AS total_orig_bytes,
    SUM(f.resp_bytes) AS total_resp_bytes,
    SUM(f.total_bytes) AS total_bytes,
    MAX(f.ts) AS last_seen,
    BOOL_OR(a.ti_matched) IS TRUE AS has_ti_hit
FROM flows f
LEFT JOIN alerts a ON a.flow_id = f.id
GROUP BY f.src_ip, f.src_zone, f.dst_ip, f.dst_zone, f.proto;

-- View B: Alerts + jumlah catatan analis (panel alert utama di Grafana)
CREATE OR REPLACE VIEW v_alerts_dashboard AS
SELECT
    a.id,
    a.ts AS waktu_kejadian,
    a.src_ip AS ip_sumber,
    a.src_zone AS zona_sumber,
    a.dst_ip AS ip_tujuan,
    a.dst_zone AS zona_tujuan,
    a.dst_port,
    a.proto,
    a.dns_query,
    a.scenario_tag,
    a.threat_type AS jenis_ancaman,
    a.severity,
    a.policy_rule_id,
    a.alert_source,
    a.ti_matched,
    a.ti_indicator,
    a.ti_source,
    a.ti_confidence,
    a.mitre_attack,
    a.summary,
    a.analyst_note AS keterangan_ancaman,
    a.recommended_action,
    a.triage_status,
    (SELECT COUNT(*) FROM alert_notes n WHERE n.alert_id = a.id) AS note_count
FROM alerts a
ORDER BY a.ts DESC;

-- -----------------------------------------------------------------------------
-- 8. Default Lab Asset Inventory Seed (sesuai usulan 5 zona; bisa disesuaikan)
-- -----------------------------------------------------------------------------
INSERT INTO known_assets (ip_address, hostname, zone, role, is_authorized) VALUES
    ('10.10.0.10', 'ext-client',     'internet',   'Legitimate external user',        TRUE),
    ('10.20.0.10', 'dmz-web',        'dmz',        'Public web application server',   TRUE),
    ('10.20.0.53', 'dmz-dns',        'dmz',        'Internal DNS resolver/forwarder', TRUE),
    ('10.30.0.10', 'data-db',        'data_zone',  'Sensitive database server',       TRUE),
    ('10.40.0.10', 'office-pc-01',   'office_lan', 'Employee workstation 1',          TRUE),
    ('10.40.0.11', 'office-pc-02',   'office_lan', 'Employee workstation 2',          TRUE),
    ('10.50.0.10', 'mgmt-sensor',    'mgmt_zone',  'Zeek sensor & monitoring stack',  TRUE)
ON CONFLICT (ip_address) DO NOTHING;
