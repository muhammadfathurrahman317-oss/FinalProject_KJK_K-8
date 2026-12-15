# Network Flow Watch — Progress and Handoff

**Last updated:** 2026-12-15 (Asia/Jakarta)
**Focus:** Baseline & Anomaly Detection Engineer (Yusuf)

This document records the state visible in this repository for the next development session. It distinguishes implementation and simulated tests from integrations that have not been verified.

## Project and architecture

Network Flow Watch is a group project for network security monitoring. The planned deployment uses an Azure for Students VM (Azure B2s: 2 vCPU and 4 GB RAM), Docker Compose, Zeek JSON logs, PostgreSQL 16, Python services, Loki/Promtail, and Grafana.

The intended data path is:

1. Mahrinza operates the network sensor and Zeek.
2. Naila parses Zeek conn.log/dns.log records and writes normalized rows to PostgreSQL flows.
3. Yusuf's anomaly-engine reads flows and known_assets, updates baseline_profiles, and writes un-enriched anomaly rows to alerts.
4. Fathur's threat-intel service checks/enriches alerts and owns threat intelligence and triage notes.
5. Rifki connects Grafana to PostgreSQL views and Loki for dashboards and logs.

The shared sources of truth are docs/schema.sql and docs/DATA_CONTRACT.md. The anomaly engine follows their existing tables and does not change the shared schema or contract. The repository currently has no root Docker Compose file; the Compose service remains a team integration task.

## Team ownership and Yusuf's boundary

| Member | Responsibility |
| --- | --- |
| Mahrinza | Router/firewall, network zones, sensor and Zeek capture |
| Naila | Flow collection/parsing and inserts to PostgreSQL flows |
| Yusuf | Baselines and POL-02 through POL-05 anomaly detection; insert alerts for Fathur/Rifki |
| Fathur | Threat intelligence, alert enrichment, analyst notes, triage/API |
| Rifki | Dashboard, alert presentation, and system-level integration |

Yusuf's implementation does not configure Zeek or the network, own collection, enrich threat intelligence, or implement Grafana. In particular it does not update flows.ti_checked.

## Repository map

- AGENTS.md — project-specific contribution and ownership instructions.
- docs/DATA_CONTRACT.md — data flow, policy mapping, and integration contract.
- docs/schema.sql — shared PostgreSQL tables, checks, indexes, and dashboard views.
- anomaly-engine/app/config.py — environment configuration and validation.
- anomaly-engine/app/db.py — parameterized PostgreSQL reads/writes and transaction-scoped advisory locking.
- anomaly-engine/app/baseline.py — time-zone-aware profile aggregation and upsert.
- anomaly-engine/app/detectors.py — POL-02 through POL-05 detection logic.
- anomaly-engine/app/worker.py — bounded polling, replay/backfill, retry, and run loop.
- anomaly-engine/tests/test_engine.py — simulated unit tests for baseline and detectors.
- anomaly-engine/tests/test_worker_retry.py — worker retry/cursor unit tests.
- anomaly-engine/tests/test_postgres_integration.py — opt-in PostgreSQL tests using an isolated schema.
- anomaly-engine/.env.example — documented configuration names and defaults; contains a placeholder credential only, not a usable secret.
- anomaly-engine/README.md — local run, detection behavior, data limits, and test instructions.
- anomaly-engine/Dockerfile, anomaly-engine/requirements.txt — small Python runtime image and dependencies.
- threat-intel/ — Fathur's separate service; it was not modified as part of this Yusuf handoff.

## Implemented anomaly-engine behavior

### Baseline profiles

The worker first detects from the current flow data and then refreshes profiles. Refresh considers completed local dates in the configured lookback (default 14 days), grouped by source zone, destination zone, local hour, and protocol. It derives daily byte and flow-count totals, then stores the mean and population standard deviation across observed sample days in the existing baseline_profiles columns. A profile is upserted only after the configured minimum number of observed dates (default 7). Dates with no flow rows are omitted, not filled with zero. This avoids treating a missing sensor feed as a zero-traffic observation, although the schema has no heartbeat to identify partial outages.

Rows associated with anomaly alerts are excluded from the corresponding baseline bucket on refresh. The query recognizes the anomaly scenarios and anomaly_engine/correlated alert sources so that Fathur's enrichment does not make an already flagged bucket eligible again. Baseline timestamps remain database timestamps; grouping uses the configured detection zone, default Asia/Jakarta.

### POL-02 night_upload

Only complete, closed one-hour buckets are evaluated. For each zone-pair/hour/protocol bucket, the detector sums orig_bytes across that hour and compares the same aggregate with the corresponding baseline profile:

**observed_hour_bytes > avg_bytes + NIGHT_UPLOAD_STDDEV_MULTIPLIER × std_bytes**

The default multiplier is 3.0. The policy window is 22:00 through 06:00 local time and applies to data_zone/office_lan sources sending to internet. A stale/missing baseline does not produce a finding. A deterministic flow ID anchors a bucket alert for idempotent replay.

### POL-03 beaconing

Connections are grouped by (src_ip, dst_ip, dst_port, proto) and a fixed time window (default 30 minutes). For each complete candidate group, positive inter-arrival intervals are used to calculate coefficient of variation:

**CV = population_std(intervals) / mean(intervals)**

Defaults require at least 8 observations and CV <= 0.10. A per-group flow cap (default 128) bounds resource use; an oversized/incomplete group is skipped and logged rather than suppressing unrelated endpoint groups. Periodic health checks and other scheduled services can be false positives; regularity is an indicator, not proof of C2.

### POL-04 dns_smuggling

DNS query labels are validated before analysis, including label syntax/length and IP input. Malformed names are ignored. Shannon entropy is computed per label as **H = -Σ p(c) log₂ p(c)**. A query is flagged if a label meets either configured indicator: length at least 32 characters or entropy at least 3.8 bits per character by default. Encoded CDN/service labels and random identifiers can be false positives; this heuristic does not establish that data was actually smuggled.

### POL-05 new_device

The detector validates/canonicalizes internal source IP addresses and looks them up in known_assets. An empty inventory result logs a warning and skips only new-device detection for that cycle. A failed inventory read fails the whole worker cycle and retries on the next poll without advancing cursors; it is not treated as an empty inventory. The current temporary identity is IP, so NAT, DHCP reassignment, and devices with multiple addresses limit accuracy. Unauthorized inventory entries can also be reported according to the detector's inventory result.

### Alerts, idempotency, and restarts

Anomaly alert inserts populate schema-required source, scenario, threat type, severity, summary, IP/zone fields, and policy IDs POL-02 through POL-05. They set alert_source='anomaly_engine' and enriched_by_ti=FALSE; Fathur owns enrichment and may later change the source to correlated. No uniqueness column/constraint is added to the shared schema.

The writer uses PostgreSQL transaction-scoped advisory locks and checks existing rows before inserting. Flow-based findings deduplicate on flow/scenario, including already enriched correlated rows. New-device findings use a per-IP lock: OPEN/INVESTIGATING suppress repeats, while handled alerts permit a new finding for a later event. A replay of the same/older event remains suppressed. ti_checked is untouched.

The polling worker uses bounded batches, a live replay overlap (default 48 hours), and a separate bounded backfill (default 168 hours, every 3600 seconds). In-memory cursors/timers advance only after required reads, alert writes, and baseline refresh complete. Errors propagate to the poll loop for retry. If earlier alert writes succeeded before a later operation failed, database idempotency makes replay safe. Restart begins again within the configured overlap/backfill; there is no persistent checkpoint table.

## Configuration

Defaults below are from .env.example; values can be overridden through the process environment. Supply DATABASE_URL from the deployment environment and do not place populated credentials in Git.

| Setting | Default | Purpose |
| --- | --- | --- |
| DATABASE_URL | Required | PostgreSQL connection string |
| DETECTION_TIMEZONE | Asia/Jakarta | Local grouping and policy window; DB timestamps remain TIMESTAMPTZ |
| BASELINE_LOOKBACK_DAYS | 14 | Completed-date lookback |
| BASELINE_MIN_SAMPLE_DAYS | 7 | Minimum observed dates before profile upsert |
| BASELINE_REFRESH_SECONDS | 3600 | Baseline refresh interval |
| BASELINE_MAX_AGE_HOURS | 48 | Maximum profile age for detection |
| POLL_INTERVAL_SECONDS | 10 | Worker poll/retry cadence |
| FLOW_BATCH_SIZE | 500 | Bounded work per cycle |
| FLOW_REPLAY_OVERLAP_HOURS | 48 | Live replay overlap |
| BACKFILL_LOOKBACK_HOURS | 168 | Maximum backfill horizon |
| BACKFILL_INTERVAL_SECONDS | 3600 | Backfill cadence |
| NIGHT_WINDOW_START_HOUR / NIGHT_WINDOW_END_HOUR | 22 / 6 | Local night window |
| NIGHT_UPLOAD_STDDEV_MULTIPLIER | 3.0 | Night-volume standard-deviation multiplier |
| BEACON_WINDOW_MINUTES | 30 | Beacon analysis window |
| BEACON_MIN_OBSERVATIONS | 8 | Beacon minimum observations |
| BEACON_MAX_CV | 0.10 | Maximum interval CV |
| BEACON_MAX_FLOWS_PER_GROUP | 128 | Per-endpoint-group query bound |
| DNS_LABEL_LENGTH_THRESHOLD | 32 | Long-label indicator |
| DNS_ENTROPY_THRESHOLD | 3.8 | Shannon entropy indicator |

Numeric float settings reject non-finite values (NaN, positive/negative infinity). See anomaly-engine/.env.example and its README for exact invocation examples.

## Verification and integration status

The most recent recorded anomaly-engine unit run was:

    python -m unittest discover -s tests -v
    Ran 16 tests in 0.077s
    OK (skipped=5)

This was run from anomaly-engine/: 11 simulated/unit tests passed and 5 PostgreSQL integration tests were skipped because an explicitly disposable TEST_DATABASE_URL and ANOMALY_TEST_DATABASE_DISPOSABLE=YES were not configured. python -m compileall -q app tests and git diff --check also completed cleanly at that verification point. These results do not prove PostgreSQL concurrency or SQL behavior against a live server.

| Area | Evidence/status |
| --- | --- |
| Unit tests | Simulated baseline, four detectors, and worker retry tests passed in the recorded run above. |
| PostgreSQL integration | Prepared but not run; no safe disposable test URL/confirmation was configured. |
| Shared PostgreSQL | Not connected or verified. Do not point integration tests at the group database. |
| Docker | Dockerfile exists; image build/service startup was not verified. There is no root Compose file in this checkout. |
| Azure B2s | Deployment and resource behavior have not been tested on Azure. |
| Zeek/collector | No live sensor stream or Naila collector integration was verified. |
| Threat Intelligence | Alert fields are written for the shared contract, but end-to-end Fathur enrichment was not verified in this handoff. |
| Grafana | Dashboard visibility and queries were not verified end to end. |

## Known limitations and follow-up

- flows.orig_bytes is NOT NULL DEFAULT 0; this service cannot distinguish a missing measurement from a genuine zero without collector support or a shared contract/schema change. Do not infer missing data from zero.
- No sensor heartbeat/coverage table exists. Empty dates are omitted, but partial sensor outages cannot be identified from this schema.
- Flows arriving later than the configured bounded backfill horizon (default 168 hours) can be missed. The worker has no durable cursor/checkpoint table; restart replays only configured windows.
- New-device identity is IP-based and temporary; NAT, DHCP changes, and address sharing affect classification.
- Beacon periodic software and high-entropy DNS labels can produce false positives. Tune thresholds using lab traffic before operational use.
- PostgreSQL advisory locking and actual SQL compatibility still need verification on a disposable PostgreSQL instance created from the repository schema.

Recommended next work, in order:

1. Provision a disposable PostgreSQL test database whose name contains test, set both safety environment gates, and run test_postgres_integration.py. Never use the shared group database.
2. Resolve any PostgreSQL-specific integration failures and repeat the complete anomaly-engine unit suite, compileall, and git diff --check.
3. Coordinate with the Compose owner to add the anomaly service to the team's actual Compose file, using PostgreSQL health ordering and environment-provided credentials; no Compose integration is present here yet.
4. Validate collector field mapping, zones, timestamps, DNS records, and byte semantics with representative sensor data. Agree how late-flow coverage and missing orig_bytes should be represented.
5. Verify Fathur enrichment and Rifki dashboard visibility in a controlled end-to-end environment, then verify Docker/Azure B2s deployment and resource use.

## Git and continuation instructions

The handoff commits are organized from the untracked implementation state available in this checkout: runtime feature, detector/worker tests, isolated PostgreSQL test suite, anomaly-engine documentation, then project guidance/progress. This is a logical grouping of current files, not a claim that the code review fixes previously had separate commits. Use git log --oneline for their exact subjects and hashes. No push is intended.

At the time of this documentation, the local .gitignore modification and gambaran_ide.png were intentionally not included: the ignore change was pre-existing and includes a broad config pattern, while the image's relevance/provenance as a project artifact is unclear. Ignored .env, config, and key files are also excluded and must remain untracked. Review git status --short --branch before further work; do not overwrite these local items.

For the next Codex session, first read AGENTS.md, docs/progress.md, docs/schema.sql, and docs/DATA_CONTRACT.md; then inspect git status, current files, and recent commits before editing. Keep work within Yusuf's scope unless the group explicitly assigns otherwise. No schema or data contract change is approved by this handoff.
