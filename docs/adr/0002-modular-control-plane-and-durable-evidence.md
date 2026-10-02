# ADR-0002: Modular control plane and durable evidence

- **Status:** Accepted for incremental migration
- **Date:** 2026-10-02
- **Decision owner:** SentinelMesh refactor program
- **Supersedes:** The target-state service decomposition in the original
  next-generation architecture document; it does not remove the legacy runtime
  in this change.

## Context

The demonstration pipeline distributes sequential decision logic across Python,
Go, Node.js, and Redis. Most incident evidence is stored in bounded Redis
histories and cumulative counters. The anomaly detector also approximates
NSL-KDD connection/window features from single synthetic events, so benchmark
evaluation and live feature semantics do not match.

The project needs a durable evidence record and one understandable processing
model before adding more services, model complexity, or adaptive learning.

## Decision

Build one Python backend package with two runtime roles:

- an API that validates and durably accepts observations; and
- a worker that performs feature construction, detection, and incident updates.

Both roles share domain models, persistence code, detector versions, and release
artifacts. They may scale independently without becoming separate codebases.

PostgreSQL is authoritative for observations, processing leases, findings,
incidents, analyst feedback, and a durable notification outbox. Prometheus is
authoritative only for operational time-series metrics. Redis remains part of
the legacy pipeline until migration evidence allows its application-state role
to be retired; it may later be used as a measured, disposable cache.

The first detector operates on measured connection facts and produces a
`possible_port_scan` finding from a defined event-time window. The rule records
evidence without inventing a numeric confidence or malicious probability.

## Processing semantics

An observation and processing job commit atomically. Workers claim jobs with
`FOR UPDATE SKIP LOCKED`, then commit a lease owner, a unique per-claim fencing
token, and expiry before doing work. Expired leases are reclaimable. Completion
and failure mutations require both the worker identity and current fencing
token, so a delayed attempt cannot mutate a reclaimed job. Findings and outbox
records have database uniqueness constraints so at-least-once execution does
not duplicate effects.

This is at-least-once processing with idempotent materialization. It is not a
claim of exactly-once execution.

The initial rule evaluates the database facts visible when a job runs. A late
observation is durable, but it does not yet cause already-completed later
event-time windows to be re-evaluated. A later migration slice must define an
allowed-lateness policy and either watermarks or bounded reprocessing.

## Alternatives considered

### Continue expanding the Redis microservice pipeline

Rejected as the target because it preserves cross-language contracts and
bounded evidence storage before those boundaries have a measured scaling need.

### Add Kafka and a separate stream processor

Deferred. The current event rate and team size do not justify the operating
cost. PostgreSQL leases provide a simpler recovery model for the first durable
slice.

### Rewrite every existing capability immediately

Rejected. The new control plane runs beside the legacy path so outputs and
failure behavior can be compared before traffic moves.

## Consequences

- Incident and feedback history becomes queryable and reproducible.
- Go and Node business logic can be migrated behind parity tests and then
  retired, reducing the number of application languages.
- PostgreSQL backup, restore, migration, and capacity operations become required.
- A database-backed queue is intentionally bounded to current scale; measurements
  must justify any later messaging extraction.
- Until the UI, identity, and existing detectors move, two architectures coexist.
  The migration must have an owner, acceptance gates, and a removal milestone.

## Acceptance gates

1. Unit and contract tests pass on Python 3.12.
2. Migrations upgrade, downgrade, and re-upgrade against PostgreSQL.
3. Duplicate ingestion creates one observation and one job.
4. A killed worker's job is reclaimed after its lease.
5. Reprocessing creates one finding, one link, and one outbox event.
6. Prometheus reports API, worker, backlog, and freshness metrics.
7. The legacy pipeline remains available for rollback until output comparison is
   accepted.
