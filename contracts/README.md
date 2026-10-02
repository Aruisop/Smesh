# Sentinel Mesh event contracts

These JSON Schemas are the language-neutral boundary between services. A schema
change is an API change: update the producer, every consumer, fixtures, tests,
and the architecture documentation in the same pull request.

## Versioning rules

- Add optional fields without changing the schema identifier.
- Create a new schema identifier for removed fields, renamed fields, changed
  meanings, or stricter validation.
- Consumers must tolerate unknown fields and support the previous schema during
  a rolling deployment.
- `event_id` identifies one immutable event. `correlation_id` joins an
  investigation. `causation_id` points to the event that directly caused the
  current event.
- `synthetic` and `scenario_id` prevent simulated evidence from being confused
  with production telemetry.

Current contracts:

- `sentinel.connection-observation.v1` — strict measured connection ingress for
  the durable control plane; unknown top-level fields are rejected.
- `sentinel.network-event.v1`
- `sentinel.anomaly-result.v1`
- `sentinel.threat-alert.v1`
