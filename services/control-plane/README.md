# SentinelMesh durable control plane

This service is the first migration slice toward a smaller, evidence-first
architecture. It does not replace or mutate the Redis pipeline yet.

## What this slice proves

1. A collector sends a strict, measured connection observation.
2. The API authenticates it and commits both the observation and its processing
   job in one PostgreSQL transaction.
3. A worker claims a job with `FOR UPDATE SKIP LOCKED`, records a lease owner,
   per-claim fencing token, and expiry, and can reclaim work abandoned by a
   crashed worker. An earlier attempt cannot complete or fail a newer lease.
4. A pure detector counts distinct destination ports for the same source and
   destination in a defined event-time window.
5. A triggered finding, its evidence, an incident link, and an outbox event are
   committed together. Retries use database uniqueness constraints to avoid
   duplicate effects.

The first finding deliberately has no numeric score. It records the measured
count, threshold, window, and detector version. A deterministic threshold match
must not be relabeled as malicious probability or model confidence.

## Ownership model

| Record | Purpose |
|---|---|
| `observations` | Immutable normalized evidence plus the source payload |
| `processing_jobs` | Lease, retry, and terminal processing state |
| `findings` | Versioned detector output and exact evidence |
| `incidents` | Analyst-facing investigation lifecycle |
| `incident_findings` | Many-to-many evidence linkage |
| `analyst_feedback` | Reviewable, supersedable ground truth |
| `outbox_events` | Durable cursor source for future UI delivery |

PostgreSQL is authoritative. Prometheus stores operational metrics; it does not
store incidents or ground truth.

## Local startup

Create a local environment file from the example and replace both secret values.
Use URL-safe characters for the database password (`A-Z`, `a-z`, `0-9`, `_`,
`-`) because it is embedded in the PostgreSQL connection URL. The collector token
is given only to the API container.

```powershell
Copy-Item .env.refactor.example .env.refactor
docker compose --env-file .env.refactor -f docker-compose.refactor.yml up --build
```

The stack exposes:

- API and OpenAPI: `http://localhost:8000/docs`
- Liveness: `http://localhost:8000/health/live`
- Database readiness: `http://localhost:8000/health/ready`
- Prometheus: `http://localhost:9090`

Example ingestion, using the local token from `.env.refactor`:

```powershell
$headers = @{ Authorization = 'Bearer <LOCAL-COLLECTOR-TOKEN>' }
$body = @{
  schema_version = 'sentinel.connection-observation.v1'
  source_type = 'replay'
  source_record_id = 'example-C1'
  occurred_at = '2026-10-02T12:00:00Z'
  src_ip = '198.51.100.10'
  dst_ip = '192.0.2.20'
  src_port = 49152
  dst_port = 443
  protocol = 'tcp'
  duration_seconds = 0.25
  src_bytes = 120
  dst_bytes = 400
  src_packets = 3
  dst_packets = 4
  connection_state = 'SF'
  synthetic = $true
  raw = @{ replay = 'documentation-example' }
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://localhost:8000/v1/observations/connections -Headers $headers -ContentType application/json -Body $body
```

Send at least the configured number of distinct destination ports from the same
source to the same destination inside the window to create a port-scan finding.

## Development checks

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider
```

Migration consistency should also be checked against an ephemeral PostgreSQL
database:

```powershell
alembic upgrade head
alembic downgrade base
alembic upgrade head
```

The isolated Compose stack can run database-backed idempotency and lease fencing
checks after the migration service succeeds:

```powershell
docker compose --env-file .env.refactor -f docker-compose.refactor.yml --profile test run --build --rm integration-tests
```

## Deliberate limitations

- Only connection observations and one transparent detector are implemented.
- The existing UI and authentication flow are not yet migrated.
- Incident query, analyst feedback, and outbox streaming APIs come in later
  slices; their durable records are established here to avoid another data
  migration.
- A 5-minute grouping bucket is an explicit v1 incident policy, not causality.
- Late observations are stored and processed, but this slice does not re-run
  already-completed later event-time windows. Watermarks or bounded
  re-evaluation are required before claiming out-of-order stream completeness.
- PostgreSQL integration, killed-worker recovery, and migration rollback require
  a running container engine; unit tests alone do not prove them.
