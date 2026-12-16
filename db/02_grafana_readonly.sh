#!/bin/sh
# Dijalankan otomatis oleh image postgres SETELAH 01_schema.sql, hanya saat volume DB masih kosong.
# Membuat user read-only untuk Grafana (prinsip least privilege: dashboard tidak bisa mengubah data).
set -e

psql -v ON_ERROR_STOP=1 \
     -v ro_pass="$GRAFANA_DB_PASSWORD" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
CREATE ROLE grafana_ro LOGIN PASSWORD :'ro_pass';
GRANT CONNECT ON DATABASE :"DBNAME" TO grafana_ro;
GRANT USAGE ON SCHEMA public TO grafana_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO grafana_ro;
-- Tabel/view yang dibuat nanti oleh user utama juga otomatis bisa di-SELECT
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO grafana_ro;
EOSQL