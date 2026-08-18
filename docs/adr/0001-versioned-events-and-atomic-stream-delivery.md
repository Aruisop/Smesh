# ADR-0001: Versioned events and atomic Redis Stream delivery

- **Status:** Accepted on `next-generation-smesh`
- **Date:** 2026-08-19
- **Backlog:** NG-EVT-001 through NG-EVT-009
- **Audit findings:** AUD-008 through AUD-013, AUD-019, AUD-021

## Context

The original pipeline passed unversioned JSON through two Redis Streams. Each
consumer acknowledged failures, used a fixed consumer name, and wrote derived
state through independent Redis commands. A crash could strand pending work or
partially update alerts, counters, traffic, and attacker rankings. Locally
generated alert counters were also unsafe when more than one replica ran.

The dashboard received the same alert through Pub/Sub and polling, while the
REST feed was ordered by threat score rather than time. There was no stable
identity connecting a raw signal, anomaly decision, alert, and UI investigation.

## Decision drivers

- Preserve evidence lineage across language and service boundaries.
- Support rolling deployment over streams that already contain legacy events.
- Recover work after a consumer crash without duplicating side effects.
- Quarantine poison messages instead of silently losing them.
- Make threat-score changes explainable and versioned.
- Keep Redis as the current operational dependency for this milestone.

## Decision

1. Define three JSON Schema contracts: `sentinel.network-event.v1`,
   `sentinel.anomaly-result.v1`, and `sentinel.threat-alert.v1`.
2. Give every generated signal an immutable `event_id`, a shared
   `correlation_id`, timestamps, producer version, and simulation provenance.
3. Give derived events deterministic IDs and set `causation_id` to the direct
   input event. Consumers normalize pre-contract messages deterministically.
4. Give every process a unique Redis consumer name, unless an operator supplies
   an explicit name.
5. Reclaim idle pending messages with `XAUTOCLAIM`.
6. Retry failures while they remain pending, then atomically move exhausted
   messages to `<input-stream>:dlq` and acknowledge the source.
7. Use Redis Lua transactions to combine deduplication, derived event publish,
   materialized views, counters, and input acknowledgment.
8. Key deduplication by immutable event identity, not Redis entry identity.
9. Store alerts in both a time index and a score index. APIs use time order and
   expose a labeled legacy fallback during rolling deployment.
10. Emit a versioned score explanation containing the ML baseline, every applied
    rule contribution, the final bounded score, and the rules version.
11. Deduplicate Pub/Sub and polling notifications by event ID in the gateway.

## Options considered

### Keep independent Redis commands and add retries

Rejected. Retrying a partially completed sequence can inflate counters and
attacker scores or emit duplicate alerts.

### Replace Redis with Kafka immediately

Deferred. Kafka can improve long-term retention and replay, but replacing the
backbone before defining identity, contracts, and side-effect semantics would
move the ambiguity rather than solve it.

### Use Redis transactions from each client

Rejected for this slice. A Lua operation gives one atomic server-side boundary
and avoids client disconnects between queued commands and execution. The scripts
are intentionally specific to the current single Redis instance; Redis Cluster
would require hash-slot design or a different persistence boundary.

## Consequences

### Positive

- A raw event can be traced through ML and rules to the analyst-visible alert.
- Reclaimed or reinserted events cannot double-count within the dedupe window.
- Poison data becomes inspectable in a DLQ.
- Replica names and alert IDs are scale-safe.
- UI investigations can explain why a score changed.
- Rolling deployments can drain legacy messages.

### Negative

- Lua scripts couple the current materialized views to Redis.
- Dedupe markers expire after seven days; permanent replay protection requires a
  durable incident store in a later milestone.
- Unit tests validate script invocation and pure logic, but container-backed
  crash/recovery tests are still required before closing the reliability findings.
- Legacy alerts have no chronological index and are explicitly returned through
  a score-ordered fallback until new alerts exist.

## Security and data review

- No credential values are added to event payloads, logs, schemas, or DLQs.
- DLQ payloads may contain network identifiers and must inherit the source data's
  access controls and retention policy.
- `synthetic` and `scenario_id` distinguish simulation from real telemetry.
- Error text and DLQ payloads are bounded to reduce accidental oversized writes.

## Verification

- Python contract/delivery unit tests.
- Go scoring, lineage, legacy normalization, and schema-rejection unit tests.
- Gateway chronological-index, attacker-score, auth-cookie, and realtime-dedupe
  Jest tests.
- Contract parser/reference validation.
- Frontend lint and production build.
- A Redis-backed crash/reclaim test remains an explicit milestone gate.

## Rollout and rollback

Deploy in producer-to-consumer order: log generator, anomaly detector, threat
engine, gateway, dashboard. Consumers accept legacy inputs, so a rolling rollout
does not require empty streams. Roll back in reverse order. Preserve DLQ and
dedupe keys during rollback for investigation; do not flush Redis.

## Revisit when

- Redis Cluster, Kafka, or durable PostgreSQL incident storage is introduced.
- Intentional replay must preserve the original event ID.
- The seven-day dedupe window is shorter than evidence-retention requirements.
