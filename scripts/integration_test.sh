#!/usr/bin/env bash
# =============================================================================
# Integration test Network Flow Watch (Rifki)
# Jalankan dari root repo di VM Azure, setelah ./start-lab.sh dan docker compose up -d:
#   bash scripts/integration_test.sh          # cek kesehatan semua komponen
#   bash scripts/integration_test.sh --e2e    # + uji end-to-end dengan data uji (disuntik lalu dihapus)
#   bash scripts/integration_test.sh --live   # + jalankan ./generate-traffic.sh all (Mahrinza)
#                                             #   lalu tunggu alert asli dari seluruh pipeline
# Simpan hasil sebagai bukti:
#   bash scripts/integration_test.sh --e2e | tee docs/hasil_integration_test.txt
# =============================================================================
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
if [ ! -f .env ]; then echo "File .env tidak ada. Jalankan: cp .env.example .env"; exit 1; fi
set -a; . ./.env; set +a

MODE="${1:-}"
GRAFANA="http://localhost:3000"
TI_API="http://localhost:8001"
ZEEK_DIR="/logs/zeek"
AUTH="${GF_SECURITY_ADMIN_USER}:${GF_SECURITY_ADMIN_PASSWORD}"
PASS=0; FAIL=0; WARN=0
TEST_IP="10.40.0.250"

ok()   { echo "  [PASS] $*"; PASS=$((PASS+1)); }
bad()  { echo "  [FAIL] $*"; FAIL=$((FAIL+1)); }
warn() { echo "  [WARN] $*"; WARN=$((WARN+1)); }
sql()  { docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA -v ON_ERROR_STOP=1 -c "$1" 2>/dev/null | tr -d '\r'; }
gget() { curl -s -m 10 -u "$AUTH" "$GRAFANA$1"; }
loki_count() {  # jumlah baris log Zeek di Loki dalam 15 menit terakhir
  curl -s -m 10 -G -u "$AUTH" "$GRAFANA/api/datasources/proxy/uid/nfw-loki/loki/api/v1/query" \
    --data-urlencode 'query=sum(count_over_time({job="zeek"}[15m]))' \
    | grep -o '"value":\[[^]]*\]' | sed -E 's/.*,"([0-9.]+)"\]/\1/' | cut -d. -f1
}

cleanup_e2e() {
  sql "DELETE FROM alerts WHERE summary LIKE '[INTEGRATION-TEST]%' OR src_ip = '$TEST_IP'
          OR flow_id IN (SELECT id FROM flows WHERE uid LIKE 'ITEST-%');
       DELETE FROM flows WHERE uid LIKE 'ITEST-%';" >/dev/null
}

echo "=== Network Flow Watch — Integration Test ($(date '+%Y-%m-%d %H:%M:%S %Z')) ==="

echo; echo "1. Container & sensor"
running=$(docker compose ps --status running --services 2>/dev/null)
for svc in postgres threat-intel anomaly-engine loki promtail grafana; do
  if echo "$running" | grep -qx "$svc"; then ok "$svc berjalan"; else bad "$svc TIDAK berjalan"; fi
done
if echo "$running" | grep -qx "flow-collector"; then ok "flow-collector (Naila) berjalan"
else warn "flow-collector (Naila) belum ada/berjalan"; fi
[ -n "$(docker ps -q --filter name='^nfw-zeek$' --filter status=running)" ] \
  && ok "Zeek sensor (nfw-zeek, project nfw-sensor) berjalan" || bad "Zeek sensor nfw-zeek tidak berjalan (./start-lab.sh)"
for f in conn dns; do
  if [ -f "$ZEEK_DIR/$f.log" ]; then
    age=$(( $(date +%s) - $(stat -c %Y "$ZEEK_DIR/$f.log") ))
    [ "$age" -le 900 ] && ok "$ZEEK_DIR/$f.log diperbarui ${age} detik lalu" \
      || warn "$ZEEK_DIR/$f.log tidak berubah ${age} detik (belum ada trafik? ./generate-traffic.sh normal)"
  else
    warn "$ZEEK_DIR/$f.log belum ada"
  fi
done

echo; echo "2. Layanan & koneksi antar komponen"
[ "$(sql 'SELECT 1')" = "1" ] && ok "PostgreSQL menerima query" || bad "PostgreSQL tidak bisa di-query"
curl -s -m 5 "$GRAFANA/api/health" | grep -q '"database": *"ok"' && ok "Grafana sehat" || bad "Grafana tidak sehat"
gget "/api/datasources/uid/nfw-postgres/health" | grep -q '"status": *"OK"' \
  && ok "Grafana -> PostgreSQL (user grafana_ro) terhubung" || bad "Datasource PostgreSQL gagal"
gget "/api/datasources/uid/nfw-loki/health" | grep -q '"status": *"OK"' \
  && ok "Grafana -> Loki terhubung" || bad "Datasource Loki gagal"
curl -s -m 5 "$TI_API/health" | grep -q '"status": *"ok"' && ok "Threat Intel API :8001 sehat" || bad "Threat Intel API :8001 tidak merespons"
gget "/api/v1/provisioning/alert-rules" | grep -q 'nfw-security-alert' \
  && ok "Alert rule ter-provisioning" || bad "Alert rule tidak ditemukan"
gget "/api/dashboards/uid/nfw-main" | grep -q '"uid":"nfw-main"' \
  && ok "Dashboard ter-provisioning" || bad "Dashboard nfw-main tidak ditemukan"
n_loki=$(loki_count); n_loki=${n_loki:-0}
[ "$n_loki" -gt 0 ] && ok "Zeek -> Promtail -> Loki: $n_loki baris log 15 menit terakhir" \
  || warn "Belum ada log Zeek di Loki 15 menit terakhir"

echo; echo "3. Data di setiap tahap pipeline"
n_flow=$(sql "SELECT COUNT(*) FROM flows WHERE created_at > NOW() - INTERVAL '15 minutes'")
[ "${n_flow:-0}" -gt 0 ] && ok "Flow baru 15 menit terakhir: $n_flow (Zeek -> Collector OK)" \
  || warn "Tidak ada flow baru 15 menit terakhir (Collector Naila belum mengirim)"
n_base=$(sql "SELECT COUNT(*) FROM baseline_profiles")
[ "${n_base:-0}" -gt 0 ] && ok "baseline_profiles terisi: $n_base baris" \
  || warn "baseline_profiles kosong (Yusuf butuh >= ${BASELINE_MIN_SAMPLE_DAYS:-7} hari data)"
n_ioc=$(sql "SELECT COUNT(*) FROM threat_intel WHERE is_active")
[ "${n_ioc:-0}" -gt 0 ] && ok "IOC aktif: $n_ioc" || bad "threat_intel kosong (sync feed gagal?)"
n_pend=$(sql "SELECT COUNT(*) FROM alerts WHERE enriched_by_ti = FALSE AND created_at < NOW() - INTERVAL '2 minutes'")
[ "${n_pend:-0}" -eq 0 ] && ok "Tidak ada alert macet tanpa enrichment TI" || bad "$n_pend alert belum diperkaya TI > 2 menit"
n_nonote=$(sql "SELECT COUNT(*) FROM alerts WHERE enriched_by_ti AND (analyst_note IS NULL OR policy_rule_id IS NULL)")
[ "${n_nonote:-0}" -eq 0 ] && ok "Semua alert punya catatan analis & policy (a note per alert)" \
  || bad "$n_nonote alert tanpa analyst_note/policy_rule_id"
n_unk=$(sql "SELECT COUNT(*) FROM flows WHERE src_zone = 'unknown' OR dst_zone = 'unknown'")
[ "${n_unk:-0}" -eq 0 ] && ok "Semua flow punya zona" || warn "$n_unk flow dengan zona 'unknown' (cek mapping Naila)"
n_dup=$(sql "SELECT COUNT(*) FROM (SELECT 1 FROM alerts WHERE ts > NOW() - INTERVAL '24 hours'
             GROUP BY scenario_tag, src_ip, dst_ip, date_trunc('hour', ts) HAVING COUNT(*) > 1) d")
[ "${n_dup:-0}" -eq 0 ] && ok "Tidak ada alert duplikat (skenario + IP + jam sama)" \
  || warn "$n_dup kelompok alert duplikat dalam 24 jam (lihat catatan dedup TI)"

echo; echo "4. Cakupan skenario (24 jam terakhir)"
for s in malicious_ip_contact night_upload beaconing dns_smuggling new_device; do
  c=$(sql "SELECT COUNT(*) FROM alerts WHERE scenario_tag = '$s' AND ts > NOW() - INTERVAL '24 hours' AND summary NOT LIKE '[INTEGRATION-TEST]%'")
  [ "${c:-0}" -gt 0 ] && ok "$s: $c alert" || warn "$s: belum ada alert"
done

if [ "$MODE" = "--e2e" ]; then
  trap cleanup_e2e EXIT
  echo; echo "5. End-to-end dengan data uji: alert anomali -> TI enrichment -> Grafana alert"
  cleanup_e2e

  # 5a. Alert anomali palsu (gaya Yusuf) ke IP C2 lab -> harus diperkaya & severity naik
  sql "INSERT INTO flows (ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone, proto, service,
                          orig_bytes, resp_bytes, total_bytes, duration, conn_state, ti_checked)
       VALUES (NOW(), 'ITEST-beacon', '$TEST_IP', 49999, 'office_lan', '10.10.0.66', 80, 'internet',
               'tcp', 'http', 300, 120, 420, 0.2, 'SF', TRUE);
       INSERT INTO alerts (ts, flow_id, src_ip, src_zone, dst_ip, dst_zone, dst_port, proto,
                           alert_source, scenario_tag, threat_type, severity, policy_rule_id, summary, enriched_by_ti)
       SELECT NOW(), id, '$TEST_IP', 'office_lan', '10.10.0.66', 'internet', 80, 'tcp',
              'anomaly_engine', 'beaconing', 'periodic_beaconing', 'MEDIUM', 'POL-03',
              '[INTEGRATION-TEST] beaconing palsu', FALSE
       FROM flows WHERE uid = 'ITEST-beacon';" >/dev/null

  # 5b. Upload besar office_lan -> internet sekarang -> memicu rule perubahan trafik (jika baseline jam ini ada)
  sql "INSERT INTO flows (ts, uid, src_ip, src_port, src_zone, dst_ip, dst_port, dst_zone, proto, service,
                          orig_bytes, resp_bytes, total_bytes, duration, conn_state, ti_checked)
       VALUES (NOW(), 'ITEST-bigupload', '$TEST_IP', 50999, 'office_lan', '10.10.0.10', 80, 'internet',
               'tcp', 'http', 524288000, 9000, 524297000, 60, 'SF', TRUE);" >/dev/null

  echo "  ... menunggu enrichment Threat Intel (maks 60 detik)"
  enriched=""
  for _ in $(seq 1 12); do
    enriched=$(sql "SELECT severity || '|' || ti_matched || '|' || COALESCE(policy_rule_id,'') || '|' || (analyst_note IS NOT NULL)
                    FROM alerts WHERE summary = '[INTEGRATION-TEST] beaconing palsu' AND enriched_by_ti")
    [ -n "$enriched" ] && break; sleep 5
  done
  if [ -n "$enriched" ]; then
    ok "Alert diperkaya TI: severity|ti_matched|policy|ada_catatan = $enriched"
    echo "$enriched" | grep -q '^CRITICAL|true|POL-03|true$' && ok "Severity naik MEDIUM -> CRITICAL, korelasi TI benar" \
      || warn "Hasil enrichment berbeda dari harapan (CRITICAL|true|POL-03|true)"
  else
    bad "Alert uji tidak diperkaya dalam 60 detik"
  fi

  echo "  ... menunggu evaluasi alert rule Grafana (maks 150 detik)"
  has_base=$(sql "SELECT COUNT(*) FROM baseline_profiles WHERE src_zone='office_lan' AND dst_zone='internet'
                  AND proto='tcp' AND hour_of_day = EXTRACT(HOUR FROM NOW() AT TIME ZONE 'Asia/Jakarta')")
  got_sec=0; got_trf=0
  for _ in $(seq 1 15); do
    active=$(gget "/api/prometheus/grafana/api/v1/alerts")
    echo "$active" | grep -q "\"src_ip\":\"$TEST_IP\"" && got_sec=1
    echo "$active" | grep -q '"pasangan_zona":"office_lan -> internet"' && got_trf=1
    [ $got_sec -eq 1 ] && { [ $got_trf -eq 1 ] || [ "${has_base:-0}" -eq 0 ]; } && break; sleep 10
  done
  [ $got_sec -eq 1 ] && ok "Grafana alert 'Alert keamanan HIGH/CRITICAL' FIRING untuk $TEST_IP" \
    || bad "Grafana alert keamanan tidak firing"
  if [ "${has_base:-0}" -eq 0 ]; then
    warn "Rule perubahan trafik dilewati: belum ada baseline office_lan -> internet (tcp) untuk jam ini"
  else
    [ $got_trf -eq 1 ] && ok "Grafana alert 'Perubahan trafik' FIRING untuk office_lan -> internet" \
      || bad "Alert perubahan trafik tidak firing walaupun baseline ada"
  fi
  echo "  (data uji dihapus otomatis)"
fi

if [ "$MODE" = "--live" ]; then
  echo; echo "5. End-to-end LIVE: ./generate-traffic.sh all -> Zeek -> Collector -> Anomaly -> TI -> Grafana"
  if [ ! -x ./generate-traffic.sh ]; then
    bad "./generate-traffic.sh tidak ada / tidak executable"
  else
    start=$(sql "SELECT NOW()")
    loki_before=$(loki_count); loki_before=${loki_before:-0}
    ./generate-traffic.sh all >/tmp/nfw-generate.log 2>&1
    echo "  generate-traffic selesai (output: /tmp/nfw-generate.log). Menunggu pipeline maks 5 menit..."
    declare -A got=()
    for _ in $(seq 1 30); do
      for s in malicious_ip_contact beaconing dns_smuggling new_device; do
        [ -n "${got[$s]:-}" ] && continue
        c=$(sql "SELECT COUNT(*) FROM alerts WHERE scenario_tag = '$s' AND created_at >= '$start'")
        [ "${c:-0}" -gt 0 ] && got[$s]=$c
      done
      [ ${#got[@]} -eq 4 ] && break; sleep 10
    done
    n_new=$(sql "SELECT COUNT(*) FROM flows WHERE created_at >= '$start'")
    [ "${n_new:-0}" -gt 0 ] && ok "Flow dari trafik uji masuk DB: $n_new" || bad "Tidak ada flow baru dari trafik uji (Collector?)"
    loki_after=$(loki_count); loki_after=${loki_after:-0}
    [ "$loki_after" -gt "$loki_before" ] && ok "Log Zeek dari trafik uji masuk Loki" || warn "Jumlah log Zeek di Loki tidak bertambah"
    for s in malicious_ip_contact beaconing dns_smuggling new_device; do
      [ -n "${got[$s]:-}" ] && ok "$s terdeteksi: ${got[$s]} alert baru" || bad "$s tidak terdeteksi dalam 5 menit"
    done
    enr=$(sql "SELECT COUNT(*) FILTER (WHERE enriched_by_ti AND analyst_note IS NOT NULL) || '/' || COUNT(*)
               FROM alerts WHERE created_at >= '$start'")
    ok "Alert baru yang sudah diperkaya TI + catatan: $enr"
    warn "night_upload tidak diuji live: hanya terdeteksi jam 22:00-06:00 WIB, setelah jam selesai, dan jika baseline jam itu sudah ada"
  fi
fi

echo
echo "=== Hasil: $PASS PASS · $WARN WARN · $FAIL FAIL ==="
[ $FAIL -eq 0 ]