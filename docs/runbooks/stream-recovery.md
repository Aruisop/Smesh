# Stream recovery and dead-letter runbook

This runbook covers `network_logs`, `anomaly_results`, and their consumer groups.
Commands are examples; authenticate through the approved secret mechanism and
never paste credentials into shell history or this document.

## Normal behavior

- Each worker uses a name such as `detector-<host>-<pid>` or
  `engine-<host>-<pid>`.
- New messages are read with `XREADGROUP ... >`.
- At the recovery interval, a worker uses `XAUTOCLAIM` for messages idle longer
  than the configured threshold.
- Successful processing atomically publishes derived state, writes a seven-day
  dedupe marker, clears retry state, and acknowledges the input.
- A failing message remains pending until `STREAM_MAX_RETRIES` is reached. It is
  then moved to `<input-stream>:dlq` and acknowledged atomically.

## Configuration

| Service | Variable | Default | Meaning |
|---|---|---:|---|
| Anomaly detector | `STREAM_RECOVERY_IDLE_MS` | `60000` | Minimum idle time before reclaim |
| Anomaly detector | `STREAM_RECOVERY_INTERVAL_SECONDS` | `30` | Recovery scan interval |
| Anomaly detector | `STREAM_MAX_RETRIES` | `3` | Attempts before DLQ |
| Threat engine | `STREAM_RECOVERY_IDLE` | `60s` | Minimum idle duration before reclaim |
| Threat engine | `STREAM_RECOVERY_INTERVAL` | `30s` | Recovery scan interval |
| Threat engine | `STREAM_MAX_RETRIES` | `3` | Attempts before DLQ |

Set recovery idle time above the normal maximum processing duration. Setting it
too low can cause unnecessary claims, although event-identity deduplication still
protects materialized side effects.

## Inspect a consumer group

```text
XINFO GROUPS network_logs
XPENDING network_logs anomaly_detector_group
XINFO CONSUMERS network_logs anomaly_detector_group

XINFO GROUPS anomaly_results
XPENDING anomaly_results threat_engine_group
XINFO CONSUMERS anomaly_results threat_engine_group
```

Check pending count, smallest/largest entry IDs, consumer idle time, lag, and
whether a deployment recently removed the owning consumer.

## Inspect a DLQ safely

```text
XREVRANGE network_logs:dlq + - COUNT 20
XREVRANGE anomaly_results:dlq + - COUNT 20
```

Each entry records the source stream, source message ID, consumer group, bounded
error text, and bounded original data. Treat the payload as security telemetry.
Do not copy it into public issues or interview material.

## Triage sequence

1. Determine whether failures share a schema version, producer version, event
   type, or deployment timestamp.
2. Confirm that the referenced contract is supported by the consumer.
3. Reproduce with a sanitized event in a non-production stream.
4. Fix and test the consumer before replaying data.
5. Assign a new replay event ID and a scenario or replay identifier. Retaining
   the old ID intentionally triggers deduplication.
6. Record who authorized replay, the source DLQ IDs, destination, count, and
   verification results in the audit log.

## Do not

- Do not `XACK`, `XDEL`, `DEL`, or flush streams merely to make lag disappear.
- Do not lower the retry threshold to zero.
- Do not delete dedupe markers before understanding the duplicate side effects.
- Do not replay production payloads into a developer environment without the
  applicable data-handling approval.

## Escalation conditions

Escalate when DLQ volume is growing, pending age exceeds the recovery threshold
for two scans, counter/alert divergence is detected, an unsupported schema is
present, or any payload contains unexpected credentials or personal data.
