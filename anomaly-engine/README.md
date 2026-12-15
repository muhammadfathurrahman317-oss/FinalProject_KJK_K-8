# Anomaly Engine (Yusuf)

Python worker for `baseline_profiles` and the `night_upload`, `beaconing`, `dns_smuggling`, and `new_device` detections. It reads the shared PostgreSQL schema and inserts alerts with `alert_source='anomaly_engine'`, `enriched_by_ti=FALSE`, and policy IDs POL-02 through POL-05. It does not update `flows.ti_checked` or perform TI enrichment.

## Run locally

Use Python 3.12+ and PostgreSQL with `docs/schema.sql` already applied. Copy `.env.example` to `.env` as a configuration reference, then set the listed variables in your shell/process manager (Python does not automatically load `.env`). Example PowerShell setup:

```powershell
cd anomaly-engine
$env:DATABASE_URL = 'postgresql://nfw:<password>@localhost:5432/network_flow_watch'
$env:DETECTION_TIMEZONE = 'Asia/Jakarta'
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.worker
```

Set other thresholds in the same way when needed. Never commit a populated `.env`.

Docker build/run:

```powershell
docker build -t nfw-anomaly-engine .
docker run --env-file .env --network <team-network> nfw-anomaly-engine
```

No root `docker-compose.yml` exists in this checkout, so no team service configuration was modified. In the team's Compose file, add a service built from `./anomaly-engine`, pass `DATABASE_URL` and thresholds via environment, and make it depend on PostgreSQL health. Use the same internal network as PostgreSQL; do not add a host port.

## Detection behavior

- Baseline refresh uses 14 completed local dates (Asia/Jakarta by default), buckets by source/destination zone, hour, and protocol, and upserts only profiles with at least 7 observed dates. Missing dates are not zero-filled. A bucket is excluded when any flow in that daily zone/hour/protocol bucket is linked to one of this engine's scenario alerts.
- Night upload candidates are re-aggregated from the complete closed PostgreSQL hour bucket before comparison; an incomplete polling batch is not compared against the full-hour baseline. Profiles older than `BASELINE_MAX_AGE_HOURS` are ignored.
- Night upload sums `orig_bytes` within a local one-hour bucket and compares it with that hour's historical mean plus `K × standard deviation`. POL-02 applies only to Data Zone/Office LAN to Internet during 22:00–06:00.
- Beaconing uses fixed epoch-aligned windows and coefficient of variation of positive inter-arrival intervals. Defaults: 30 minutes, 8 observations, CV ≤ 0.10. Scheduled health checks and polling can be false positives.
- DNS smuggling uses Shannon entropy and label length. Defaults: 3.8 bits/character or 32 characters. Encoded service labels, CDNs, and random identifiers can be false positives; this is an indicator, not proof of tunneling.
- New device uses source IP as a temporary identity against `known_assets` in internal zones. IP reassignment/NAT and multiple IPs per device limit accuracy. An empty inventory result logs a warning and skips only new-device detection for that cycle; other detections continue. If reading the inventory fails, the worker fails the cycle and retries on the next poll without advancing its cursors, so it does not silently treat an unavailable inventory as empty.

All thresholds are environment configurable; see `.env.example`. Severity values and alert columns follow `docs/schema.sql`.

## Baseline and data limitations

The shared schema has no sensor heartbeat/coverage table. A date with no rows is therefore skipped rather than interpreted as a zero-traffic day, but partial sensor outages within a date cannot be identified. `flows.orig_bytes` is `NOT NULL DEFAULT 0`; absent byte measurements cannot be distinguished from genuine zero-byte observations at this layer. Collector support or a schema/contract change is required to separate missing from zero. This implementation does not change shared schema.

Alerts have no schema uniqueness constraint. The worker takes a transaction-scoped PostgreSQL advisory lock and checks for an existing alert: flow/scenario for flow detections, or scenario/source IP for an active new-device alert. `OPEN` and `INVESTIGATING` alerts suppress repeats. Handled alerts suppress replay of the same/older flow but allow a later event timestamp to alert again. Flow detections recognize both `anomaly_engine` and Fathur-enriched `correlated` rows. This survives worker restart without changing schema.

The live replay overlap defaults to 48 hours. A separate bounded backfill scans up to `BACKFILL_LOOKBACK_HOURS` (default 168) in pages, then repeats every `BACKFILL_INTERVAL_SECONDS` (default 3600). The per-cycle flow batch is split between live polling and backfill. Both cursors advance only after every required read/write and baseline refresh in the cycle succeeds. A failed write may leave earlier alerts committed; retry is safe because alert insertion is idempotent.

Beacon candidates are grouped by `(src_ip, dst_ip, dst_port, proto)` and fixed interval window. The engine fetches complete windows for candidate groups with a per-group cap (`BEACON_MAX_FLOWS_PER_GROUP`, default 128); only an oversized group is skipped and logged. DNS and IP input is validated before creating findings.

Baseline refresh occurs after detection in a cycle. Only completed dates participate. A detected bucket is excluded on subsequent refreshes, including all same-day/hour/zone/protocol flows. The schema has no field that marks legitimate zero traffic or sensor uptime.

## Tests

```powershell
cd anomaly-engine
python -m unittest discover -s tests -v
```

The unit suite uses simulated data. PostgreSQL integration tests require an explicitly disposable database whose database name contains `test`; they create one randomly named isolated schema, load the repository's actual `docs/schema.sql`, and drop only that schema. The tests cover baseline refresh/exclusion, full-hour aggregation, per-group beacon queries/caps, alert insert/rollback, advisory-lock concurrency, and new-device re-alert after handling. They refuse to run unless both environment gates are set:

```powershell
$env:TEST_DATABASE_URL = 'postgresql://.../disposable_test_database'
$env:ANOMALY_TEST_DATABASE_DISPOSABLE = 'YES'
python -m unittest discover -s tests -p 'test_postgres_integration.py' -v
```

Never point `TEST_DATABASE_URL` at a shared/project database. The integration test only creates/drops its generated test schema, but it still executes DDL and seed inserts in the selected database. SQLite is not used to claim PostgreSQL concurrency validation.
