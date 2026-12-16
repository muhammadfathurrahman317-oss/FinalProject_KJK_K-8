"""Generate grafana/dashboards/network-flow-watch.json

Jalankan dari root repo:  python3 scripts/build_dashboard.py
Ubah panel di file ini, jalankan ulang, Grafana auto-reload dalam 30 detik.
"""
import json
import sys
from pathlib import Path

PG = {"type": "grafana-postgresql-datasource", "uid": "nfw-postgres"}
LOKI = {"type": "loki", "uid": "nfw-loki"}
pid = 0


def nid():
    global pid
    pid += 1
    return pid


def sql(ref, raw, fmt="table"):
    return {"refId": ref, "datasource": PG, "editorMode": "code", "format": fmt,
            "rawQuery": True, "rawSql": raw.strip()}


def row(title, y):
    return {"type": "row", "id": nid(), "title": title, "collapsed": False,
            "gridPos": {"h": 1, "w": 24, "x": 0, "y": y}, "panels": []}


def stat(title, q, x, y, unit="short", steps=None, desc=""):
    steps = steps or [{"color": "blue", "value": None}]
    return {"type": "stat", "id": nid(), "title": title, "description": desc,
            "datasource": PG, "gridPos": {"h": 4, "w": 4, "x": x, "y": y},
            "targets": [sql("A", q)],
            "fieldConfig": {"defaults": {"unit": unit, "decimals": 0 if unit == "short" else None,
                                         "thresholds": {"mode": "absolute", "steps": steps},
                                         "color": {"mode": "thresholds"}}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": "background", "graphMode": "none", "textMode": "value",
                        "justifyMode": "center", "orientation": "auto"}}


SEV_MAP = [{"type": "value", "options": {
    "CRITICAL": {"color": "dark-red", "index": 0},
    "HIGH": {"color": "red", "index": 1},
    "MEDIUM": {"color": "orange", "index": 2},
    "LOW": {"color": "blue", "index": 3}}}]


def col_override(name, props):
    return {"matcher": {"id": "byName", "options": name}, "properties": props}


def cell_bg():
    return {"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}}


def table(title, targets, x, y, w, h, overrides=None, desc="", sort=None):
    p = {"type": "table", "id": nid(), "title": title, "description": desc, "datasource": PG,
         "gridPos": {"h": h, "w": w, "x": x, "y": y}, "targets": targets,
         "fieldConfig": {"defaults": {"custom": {"align": "auto", "filterable": True,
                                                 "cellOptions": {"type": "auto"}, "inspect": True}},
                         "overrides": overrides or []},
         "options": {"showHeader": True, "cellHeight": "sm",
                     "footer": {"show": False, "reducer": ["sum"], "fields": ""}}}
    if sort:
        p["options"]["sortBy"] = [{"displayName": sort, "desc": True}]
    return p


def ts_panel(title, targets, x, y, w, h, unit="short", bars=False, overrides=None, desc="", stack=False):
    return {"type": "timeseries", "id": nid(), "title": title, "description": desc, "datasource": PG,
            "gridPos": {"h": h, "w": w, "x": x, "y": y}, "targets": targets,
            "fieldConfig": {"defaults": {"unit": unit, "custom": {
                "drawStyle": "bars" if bars else "line", "lineWidth": 2,
                "fillOpacity": 60 if bars else 10, "showPoints": "never",
                "spanNulls": False, "stacking": {"mode": "normal" if stack else "none", "group": "A"}},
                "color": {"mode": "palette-classic"}}, "overrides": overrides or []},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


P = []
y = 0
P.append(row("Ringkasan", y)); y += 1
P += [
    stat("Total Flow", "SELECT COUNT(*) AS \"Flow\" FROM flows WHERE $__timeFilter(ts)", 0, y),
    stat("Total Trafik", "SELECT COALESCE(SUM(total_bytes),0) AS \"Bytes\" FROM flows WHERE $__timeFilter(ts)", 4, y, unit="bytes"),
    stat("Alert Belum Ditangani",
         "SELECT COUNT(*) AS \"Alert\" FROM alerts WHERE $__timeFilter(ts) AND triage_status IN ('OPEN','INVESTIGATING')",
         8, y, steps=[{"color": "green", "value": None}, {"color": "orange", "value": 1}],
         desc="Status OPEN / INVESTIGATING"),
    stat("Alert HIGH / CRITICAL",
         "SELECT COUNT(*) AS \"Alert\" FROM alerts WHERE $__timeFilter(ts) AND severity IN ('HIGH','CRITICAL')",
         12, y, steps=[{"color": "green", "value": None}, {"color": "red", "value": 1}]),
    stat("Alert Cocok Threat Intel",
         "SELECT COUNT(*) AS \"Alert\" FROM alerts WHERE $__timeFilter(ts) AND ti_matched",
         16, y, steps=[{"color": "green", "value": None}, {"color": "dark-red", "value": 1}]),
    stat("IOC Aktif (Threat Intel)", "SELECT COUNT(*) AS \"IOC\" FROM threat_intel WHERE is_active",
         20, y, steps=[{"color": "purple", "value": None}], desc="Total indikator aktif dari feed publik + custom lab IOC"),
]
y += 4

P.append(row("Alert Keamanan", y)); y += 1
alerts_sql = """
SELECT
  waktu_kejadian      AS "Waktu",
  id                  AS "ID",
  severity            AS "Severity",
  jenis_ancaman       AS "Jenis Ancaman",
  scenario_tag        AS "Skenario",
  ip_sumber           AS "IP Sumber",
  zona_sumber         AS "Zona Sumber",
  ip_tujuan           AS "IP Tujuan",
  zona_tujuan         AS "Zona Tujuan",
  dst_port            AS "Port",
  policy_rule_id      AS "Policy",
  CASE WHEN ti_matched THEN 'YA' ELSE 'TIDAK' END AS "Cocok TI",
  ti_source           AS "Sumber TI",
  mitre_attack        AS "MITRE",
  alert_source        AS "Sumber Alert",
  triage_status       AS "Status",
  keterangan_ancaman  AS "Catatan Analis",
  recommended_action  AS "Rekomendasi Mitigasi",
  note_count          AS "Jml Catatan"
FROM v_alerts_dashboard
WHERE $__timeFilter(waktu_kejadian)
ORDER BY waktu_kejadian DESC
LIMIT 200
"""
P.append(table("Live Alerts (IP sumber, IP tujuan, jenis ancaman, waktu)", [sql("A", alerts_sql)], 0, y, 24, 11,
               overrides=[
                   col_override("Severity", [cell_bg(), {"id": "mappings", "value": SEV_MAP}, {"id": "custom.width", "value": 95}]),
                   col_override("Cocok TI", [cell_bg(), {"id": "mappings", "value": [{"type": "value", "options": {
                       "YA": {"color": "dark-red", "index": 0}, "TIDAK": {"color": "transparent", "index": 1}}}]},
                       {"id": "custom.width", "value": 85}]),
                   col_override("Status", [cell_bg(), {"id": "mappings", "value": [{"type": "value", "options": {
                       "OPEN": {"color": "orange", "index": 0}, "INVESTIGATING": {"color": "yellow", "index": 1},
                       "TRUE_POSITIVE": {"color": "red", "index": 2}, "FALSE_POSITIVE": {"color": "green", "index": 3},
                       "RESOLVED": {"color": "green", "index": 4}}}]}]),
                   col_override("Waktu", [{"id": "unit", "value": "dateTimeAsIso"}, {"id": "custom.width", "value": 165}]),
                   col_override("ID", [{"id": "custom.width", "value": 60}, {"id": "links", "value": [
                       {"title": "Buka di Threat Intel Triage Console", "url": "${ti_console}/", "targetBlank": True}]}]),
                   col_override("Catatan Analis", [{"id": "custom.width", "value": 380}]),
                   col_override("Rekomendasi Mitigasi", [{"id": "custom.width", "value": 380}]),
               ],
               desc="Sumber: v_alerts_dashboard. Alert anomali (Yusuf) yang sudah diperkaya Threat Intel + catatan analis (Fathur). Klik ID untuk membuka triage console."))
y += 11

P.append(ts_panel("Alert per Jam per Skenario", [sql("A", """
SELECT $__timeGroupAlias(ts, '1h'), scenario_tag AS metric, COUNT(*) AS value
FROM alerts
WHERE $__timeFilter(ts)
GROUP BY 1, 2
ORDER BY 1
""", fmt="time_series")], 0, y, 12, 8, bars=True, stack=True))

P.append({"type": "barchart", "id": nid(), "title": "Alert per Skenario & Severity", "datasource": PG,
          "gridPos": {"h": 8, "w": 12, "x": 12, "y": y},
          "targets": [sql("A", """
SELECT scenario_tag AS "Skenario",
       COUNT(*) FILTER (WHERE severity = 'CRITICAL') AS "CRITICAL",
       COUNT(*) FILTER (WHERE severity = 'HIGH')     AS "HIGH",
       COUNT(*) FILTER (WHERE severity = 'MEDIUM')   AS "MEDIUM",
       COUNT(*) FILTER (WHERE severity = 'LOW')      AS "LOW"
FROM alerts
WHERE $__timeFilter(ts)
GROUP BY scenario_tag
ORDER BY COUNT(*) DESC
""")],
          "fieldConfig": {"defaults": {"custom": {"fillOpacity": 85, "lineWidth": 0}, "color": {"mode": "palette-classic"}},
                          "overrides": [col_override(s, [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}])
                                        for s, c in [("CRITICAL", "dark-red"), ("HIGH", "red"), ("MEDIUM", "orange"), ("LOW", "blue")]]},
          "options": {"xField": "Skenario", "orientation": "horizontal", "stacking": "normal", "showValue": "auto",
                      "legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                      "tooltip": {"mode": "multi"}, "barWidth": 0.7, "groupWidth": 0.7}})
y += 8

P.append(row("Who Talks To Whom", y)); y += 1
nodes_sql = """
SELECT zone AS id,
       zone AS title,
       SUM(out_bytes) AS mainstat,
       SUM(in_bytes)  AS secondarystat
FROM (
  SELECT src_zone AS zone, total_bytes AS out_bytes, 0::bigint AS in_bytes FROM flows WHERE $__timeFilter(ts)
  UNION ALL
  SELECT dst_zone AS zone, 0::bigint, total_bytes FROM flows WHERE $__timeFilter(ts)
) z
GROUP BY zone
"""
edges_sql = """
SELECT src_zone || '->' || dst_zone AS id,
       src_zone AS source,
       dst_zone AS target,
       SUM(total_bytes) AS mainstat,
       COUNT(*)         AS secondarystat
FROM flows
WHERE $__timeFilter(ts) AND src_zone <> dst_zone
GROUP BY src_zone, dst_zone
"""
P.append({"type": "nodeGraph", "id": nid(), "title": "Peta Komunikasi Antar Zona", "datasource": PG,
          "description": "Node = zona (bytes keluar / masuk). Panah = arah komunikasi (bytes / jumlah flow).",
          "gridPos": {"h": 11, "w": 10, "x": 0, "y": y},
          "targets": [sql("nodes", nodes_sql), sql("edges", edges_sql)],
          "fieldConfig": {"defaults": {}, "overrides": [
              col_override("mainstat", [{"id": "unit", "value": "bytes"}]),
              col_override("secondarystat", [{"id": "unit", "value": "bytes"}])]},
          "options": {"nodes": {"mainStatUnit": "bytes", "secondaryStatUnit": "bytes"},
                      "edges": {"mainStatUnit": "bytes", "secondaryStatUnit": "short"}}})

wttw_sql = """
SELECT
  f.src_ip     AS "IP Sumber",
  f.src_zone   AS "Zona Sumber",
  f.dst_ip     AS "IP Tujuan",
  f.dst_zone   AS "Zona Tujuan",
  f.proto      AS "Proto",
  COUNT(*)     AS "Jml Flow",
  SUM(f.total_bytes) AS "Total Bytes",
  MAX(f.ts)    AS "Terakhir",
  CASE WHEN k.ip_address IS NULL AND f.src_zone IN ('office_lan','dmz','data_zone') THEN 'TIDAK TERDAFTAR'
       WHEN k.ip_address IS NULL THEN '-'
       ELSE 'terdaftar' END AS "Status Perangkat",
  CASE WHEN EXISTS (SELECT 1 FROM alerts a
                    WHERE a.src_ip = f.src_ip AND a.dst_ip = f.dst_ip AND a.ti_matched)
       THEN 'YA' ELSE 'TIDAK' END AS "Cocok TI"
FROM flows f
LEFT JOIN known_assets k ON k.ip_address = f.src_ip
WHERE $__timeFilter(f.ts)
GROUP BY f.src_ip, f.src_zone, f.dst_ip, f.dst_zone, f.proto, k.ip_address
ORDER BY SUM(f.total_bytes) DESC
LIMIT 50
"""
P.append(table("Who Talks To Whom (Top 50 berdasarkan volume)", [sql("A", wttw_sql)], 10, y, 14, 11,
               overrides=[
                   col_override("Total Bytes", [{"id": "unit", "value": "bytes"}, cell_bg(),
                       {"id": "color", "value": {"mode": "continuous-GrYlRd"}}]),
                   col_override("Terakhir", [{"id": "unit", "value": "dateTimeAsIso"}]),
                   col_override("Cocok TI", [cell_bg(), {"id": "mappings", "value": [{"type": "value", "options": {
                       "YA": {"color": "dark-red", "index": 0}, "TIDAK": {"color": "transparent", "index": 1}}}]}]),
                   col_override("Status Perangkat", [cell_bg(), {"id": "mappings", "value": [{"type": "value", "options": {
                       "TIDAK TERDAFTAR": {"color": "orange", "index": 0}, "terdaftar": {"color": "transparent", "index": 1},
                       "-": {"color": "transparent", "index": 2}}}]}]),
               ],
               desc="Agregasi langsung dari tabel flows (mengikuti time picker). Cocok TI = pernah ada alert TI untuk pasangan IP ini."))
y += 11

P.append(ts_panel("Trafik per Pasangan Zona", [sql("A", """
SELECT $__timeGroupAlias(ts, '1h'),
       src_zone || ' → ' || dst_zone AS metric,
       SUM(total_bytes) AS value
FROM flows
WHERE $__timeFilter(ts)
GROUP BY 1, 2
ORDER BY 1
""", fmt="time_series")], 0, y, 12, 9, unit="bytes"))

baseline_sql = """
WITH jam AS (
  SELECT generate_series(date_trunc('hour', $__timeFrom()::timestamptz),
                         $__timeTo()::timestamptz, INTERVAL '1 hour') AS h
),
aktual AS (
  SELECT date_trunc('hour', ts) AS h, SUM(orig_bytes) AS bytes
  FROM flows
  WHERE $__timeFilter(ts) AND src_zone = '$src_zone' AND dst_zone = '$dst_zone' AND proto = '$proto'
  GROUP BY 1
)
SELECT jam.h AS time,
       COALESCE(aktual.bytes, 0)          AS "Aktual",
       b.avg_bytes                        AS "Baseline (rata-rata)",
       b.avg_bytes + 3 * b.std_bytes      AS "Batas atas (avg + 3σ)"
FROM jam
LEFT JOIN aktual USING (h)
LEFT JOIN baseline_profiles b
       ON b.src_zone = '$src_zone' AND b.dst_zone = '$dst_zone' AND b.proto = '$proto'
      AND b.hour_of_day = EXTRACT(HOUR FROM jam.h AT TIME ZONE 'Asia/Jakarta')
ORDER BY 1
"""
P.append(ts_panel("Upload vs Baseline: $src_zone → $dst_zone ($proto, per jam)", [sql("A", baseline_sql)], 12, y, 12, 9,
                  unit="bytes",
                  desc="Mengikuti definisi baseline Yusuf (anomaly-engine/app/baseline.py): total orig_bytes per jam WIB per pasangan zona per protokol, dirata-rata antar hari. Garis merah putus-putus = avg + 3σ, ambang yang sama dengan deteksi night_upload. Garis hijau/merah kosong = baseline jam itu belum ada (butuh BASELINE_MIN_SAMPLE_DAYS hari data).",
                  overrides=[
                      col_override("Aktual", [{"id": "color", "value": {"mode": "fixed", "fixedColor": "blue"}},
                                              {"id": "custom.fillOpacity", "value": 25}]),
                      col_override("Baseline (rata-rata)", [{"id": "color", "value": {"mode": "fixed", "fixedColor": "green"}}]),
                      col_override("Batas atas (avg + 3σ)", [{"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}},
                                                             {"id": "custom.lineStyle", "value": {"fill": "dash", "dash": [10, 10]}},
                                                             {"id": "custom.fillOpacity", "value": 0}]),
                  ]))
y += 9

P.append(row("Deteksi Spesifik", y)); y += 1
dns_sql = """
SELECT
  f.ts         AS "Waktu",
  f.src_ip     AS "IP Sumber",
  f.dns_query  AS "Query DNS",
  f.dns_qtype  AS "Tipe",
  length(f.dns_query) AS "Panjang Query",
  (SELECT MAX(length(lbl)) FROM unnest(string_to_array(f.dns_query, '.')) AS lbl) AS "Label Terpanjang"
FROM flows f
WHERE $__timeFilter(f.ts)
  AND f.dns_query IS NOT NULL
  AND (SELECT MAX(length(lbl)) FROM unnest(string_to_array(f.dns_query, '.')) AS lbl) >= 25
ORDER BY f.ts DESC
LIMIT 100
"""
P.append(table("Query DNS Mencurigakan (POL-04 DNS smuggling)", [sql("A", dns_sql)], 0, y, 12, 9,
               overrides=[col_override("Waktu", [{"id": "unit", "value": "dateTimeAsIso"}, {"id": "custom.width", "value": 165}]),
                          col_override("Label Terpanjang", [cell_bg(), {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                              {"color": "orange", "value": None}, {"color": "red", "value": 32}]}}])],
               desc="Query yang punya label subdomain ≥ 25 karakter. Label ≥ 32 karakter diberi warna merah (sama dengan DNS_LABEL_LENGTH_THRESHOLD modul TI)."))

newdev_sql = """
SELECT
  f.src_ip              AS "IP Perangkat",
  f.src_zone            AS "Zona",
  MIN(f.ts)             AS "Pertama Terlihat",
  MAX(f.ts)             AS "Terakhir Terlihat",
  COUNT(*)              AS "Jml Flow",
  COUNT(DISTINCT f.dst_ip) AS "Jml Tujuan",
  string_agg(DISTINCT f.dst_ip || ':' || COALESCE(f.dst_port::text, '-'), ', ') AS "Tujuan"
FROM flows f
LEFT JOIN known_assets k ON k.ip_address = f.src_ip
WHERE $__timeFilter(f.ts)
  AND f.src_zone IN ('office_lan', 'dmz', 'data_zone')
  AND (k.ip_address IS NULL OR k.is_authorized = FALSE)
GROUP BY f.src_ip, f.src_zone
ORDER BY MIN(f.ts) DESC
"""
P.append(table("Perangkat Tidak Terdaftar (POL-05 New device)", [sql("A", newdev_sql)], 12, y, 12, 9,
               overrides=[col_override("Pertama Terlihat", [{"id": "unit", "value": "dateTimeAsIso"}]),
                          col_override("Terakhir Terlihat", [{"id": "unit", "value": "dateTimeAsIso"}])],
               desc="IP di zona internal yang tidak ada di known_assets (atau is_authorized = FALSE)."))
y += 9

P.append(table("Threat Intelligence: IOC Aktif per Sumber", [sql("A", """
SELECT source AS "Sumber Feed", indicator_type AS "Tipe", COUNT(*) AS "Jml IOC", MAX(last_updated) AS "Update Terakhir"
FROM threat_intel
WHERE is_active = TRUE
GROUP BY source, indicator_type
ORDER BY COUNT(*) DESC
""")], 0, y, 10, 9, overrides=[col_override("Update Terakhir", [{"id": "unit", "value": "dateTimeAsIso"}])]))

P.append(table("Riwayat Catatan Analis (alert_notes)", [sql("A", """
SELECT n.created_at AS "Waktu", n.alert_id AS "Alert ID", a.scenario_tag AS "Skenario",
       n.author AS "Penulis", n.verdict AS "Verdict", n.note AS "Catatan"
FROM alert_notes n
JOIN alerts a ON a.id = n.alert_id
WHERE $__timeFilter(n.created_at)
ORDER BY n.created_at DESC
LIMIT 100
""")], 10, y, 14, 9, overrides=[
    col_override("Waktu", [{"id": "unit", "value": "dateTimeAsIso"}, {"id": "custom.width", "value": 165}]),
    col_override("Verdict", [cell_bg(), {"id": "mappings", "value": [{"type": "value", "options": {
        "TRUE_POSITIVE": {"color": "red", "index": 0}, "NEEDS_INVESTIGATION": {"color": "orange", "index": 1},
        "FALSE_POSITIVE": {"color": "green", "index": 2}, "BENIGN": {"color": "green", "index": 3}}}]}])]))
y += 9

P.append(row("Raw Logs (Loki)", y)); y += 1
P.append({"type": "logs", "id": nid(), "title": "Raw Log Zeek (conn, dns, http)", "datasource": LOKI,
          "description": "Isi kotak 'Cari di log' di atas dengan IP / domain untuk memfilter.",
          "gridPos": {"h": 12, "w": 24, "x": 0, "y": y},
          "targets": [{"refId": "A", "datasource": LOKI, "editorMode": "code", "queryType": "range",
                       "expr": "{job=\"zeek\"} |= \"$log_search\""}],
          "options": {"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending",
                      "enableLogDetails": True, "prettifyLogMessage": False, "dedupStrategy": "none"}})

ZONES = ["internet", "dmz", "data_zone", "office_lan", "mgmt_zone"]


def custom_var(name, label, default):
    return {"type": "custom", "name": name, "label": label, "query": ",".join(ZONES),
            "current": {"text": default, "value": default},
            "options": [{"text": z, "value": z, "selected": z == default} for z in ZONES],
            "multi": False, "includeAll": False, "hide": 0}


dash = {
    "uid": "nfw-main",
    "title": "Network Flow Watch — Monitoring & Alert",
    "description": "Idea 7 · Kelompok 8 · Dashboard Rifki",
    "tags": ["network-flow-watch", "idea-7", "security"],
    "timezone": "Asia/Jakarta",
    "editable": True,
    "graphTooltip": 1,
    "refresh": "30s",
    "time": {"from": "now-24h", "to": "now"},
    "schemaVersion": 39,
    "version": 1,
    "links": [{"title": "Threat Intel Triage Console", "type": "link", "url": "${ti_console}/",
               "targetBlank": True, "icon": "external link", "tooltip": "Modul Fathur (port 8001)"}],
    "templating": {"list": [
        custom_var("src_zone", "Baseline: zona sumber", "office_lan"),
        custom_var("dst_zone", "Baseline: zona tujuan", "internet"),
        {"type": "custom", "name": "proto", "label": "Baseline: protokol", "query": "tcp,udp,icmp",
         "current": {"text": "tcp", "value": "tcp"},
         "options": [{"text": v, "value": v, "selected": v == "tcp"} for v in ["tcp", "udp", "icmp"]],
         "multi": False, "includeAll": False, "hide": 0},
        {"type": "textbox", "name": "log_search", "label": "Cari di log", "query": "",
         "current": {"text": "", "value": ""}, "hide": 0},
        {"type": "textbox", "name": "ti_console", "label": "URL Triage Console",
         "query": "http://localhost:8001", "current": {"text": "http://localhost:8001", "value": "http://localhost:8001"},
         "hide": 0},
    ]},
    "annotations": {"list": [
        {"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True, "hide": True,
         "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts", "type": "dashboard"},
        {"name": "Alert HIGH/CRITICAL", "datasource": PG, "enable": True, "iconColor": "red",
         "target": {"refId": "Anno", "editorMode": "code", "format": "table", "rawQuery": True,
                    "rawSql": "SELECT ts AS time, scenario_tag || ': ' || src_ip || ' → ' || dst_ip AS text, severity AS tags FROM alerts WHERE $__timeFilter(ts) AND severity IN ('HIGH','CRITICAL')"}}]},
    "panels": P,
}

out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "grafana" / "dashboards" / "network-flow-watch.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(dash, indent=2, ensure_ascii=False), encoding="utf-8")
print(f"OK: {len(P)} panel -> {out}")