# SentinelMesh architecture: current state and next generation

- **Current-state label:** Implemented with documented limitations
- **Program-branch delta:** Implemented with unit/build evidence; integration gates remain
- **Target-state label:** Proposed
- **Baseline commit:** `914c836`

## The simplest correct mental model

SentinelMesh has four logical planes:

1. **Signal plane** — produces or ingests network and RAN observations.
2. **Decision plane** — turns observations into anomaly and threat decisions.
3. **Control and access plane** — authenticates users, exposes APIs, records actions, and distributes results.
4. **Experience plane** — helps an analyst understand and investigate the result.

This is more useful than memorizing programming languages. The languages are implementation choices inside those responsibilities.

## Current-state component map

```mermaid
flowchart LR
    subgraph Signal_Plane["Signal plane"]
        GEN["Python scenario and telemetry generator"]
    end

    subgraph Decision_Plane["Decision plane"]
        AD["Python anomaly detector"]
        TE["Go threat engine"]
    end

    subgraph Messaging_State["Messaging and state"]
        NL[("network_logs stream")]
        AR[("anomaly_results stream")]
        HOT[("Redis hot views")]
        PUB[("sentinel:events Pub/Sub")]
    end

    subgraph Access_Control["Control and access plane"]
        API["Node.js API gateway"]
        GH["GitHub OAuth"]
    end

    subgraph Experience_Plane["Experience plane"]
        UI["React SOC dashboard"]
    end

    GEN -->|"raw event"| NL
    NL -->|"consumer group"| AD
    AD -->|"anomaly result"| AR
    AR -->|"consumer group"| TE
    TE --> HOT
    TE --> PUB
    HOT --> API
    PUB --> API
    GH <--> API
    API -->|"REST and Socket.IO"| UI
```

## Current event journey

Use this sequence in an interview. It explains behavior, data, and purpose together.

### 1. Generate or ingest a signal

The current Python generator creates one synthetic network event approximately every 500 ms. It also refreshes RAN telemetry, network slices, and A1 policy examples.

The raw event contains identity, time, network fields, behavioral signals, and an `event_type`. Telecom scenarios add `cell_id` and `ran_context`.

Why it exists: real labeled 5G/O-RAN security data is difficult to obtain, so the simulator makes the rest of the engineering pipeline demonstrable. In production it should sit behind an ingestion interface and never be confused with a real sensor.

### 2. Buffer the event in `network_logs`

Redis Streams decouple the generator from the detector. The producer does not need to wait for inference, and the consumer group records delivery and acknowledgement state.

Why a Stream instead of Pub/Sub: an inference worker may be slow or restart; a stream preserves work until it is acknowledged. On `next-generation-smesh`, both consumers reclaim idle pending messages and move exhausted failures to a DLQ; a killed-worker integration test is still required before calling recovery production-proven.

### 3. Derive model features and score the observation

The anomaly detector converts event fields into a 21-value array expected by a model trained from NSL-KDD features. `MinMaxScaler` transforms the values, and Isolation Forest produces a decision score and anomaly label.

Why anomaly detection: known signatures are insufficient for previously unseen behavior. The limitation is equally important: unusual does not necessarily mean malicious. The baseline mapper used scenario-label knowledge; `nsl-kdd-observable-v2` removes `event_type` from ML inputs, reuses training-time category maps, and labels unknown categories explicitly. Single-event approximations and NSL-KDD domain shift remain.

### 4. Publish the enriched observation to `anomaly_results`

The service preserves the original event and adds `anomaly_score`, `is_anomalous`, and `status`. The program branch also adds deterministic derived identity, correlation/causation, producer/model metadata, and explicit score semantics.

Why preserve the original event: downstream services need network and O-RAN context, and an investigator needs lineage. The program branch now enforces that lineage through the v1 event contracts.

### 5. Apply deterministic threat context

The Go threat engine starts from the anomaly score and applies bounded boosts for failed authentication, request rate, event family, entropy, and telecom impact. It then assigns severity, domain, description, and alert type.

Why a deterministic second stage: the final prioritization is explainable and can encode operational impact. This is the central design idea of SentinelMesh.

### 6. Materialize query views and publish a live signal

The threat engine currently writes ranked alerts, attacker totals, recent traffic, and dashboard counters into Redis. It also publishes suspicious alerts to `sentinel:events`.

Why both storage and Pub/Sub: storage supports recovery and queries; Pub/Sub minimizes live-delivery latency. The program branch deduplicates Pub/Sub and chronological polling by immutable event ID. A durable per-client cursor remains the target for fully recoverable live delivery.

### 7. Authenticate, enrich, and deliver

The Node gateway verifies JWTs, enriches alerts with code-defined MITRE/FiGHT metadata, exposes REST resources, and bridges Redis events to authenticated Socket.IO clients.

Why Node here: the dominant work is network I/O and many client connections rather than numerical computation.

### 8. Investigate in the React UI

The dashboard combines live alerts with REST-backed summaries and O-RAN views. Clicking an alert now opens network and RAN context, causal identifiers, simulation provenance, model/rules versions, exact score contributions, and threat-taxonomy context.

Why this matters: detection without an investigation workflow is only a data pipeline. The first explainability slice is implemented; a routed incident workbench, durable notes/actions, and an evidence graph remain proposed.

## Current data contracts

The baseline shapes below are retained to explain pre-contract messages. The
program branch enforces the new boundaries through the three schemas in
`contracts/` and deterministically normalizes legacy stream entries during a
rolling deployment.

### Raw event

```json
{
  "timestamp": "2026-08-18T12:00:00Z",
  "src_ip": "203.0.113.42",
  "dst_ip": "192.168.1.10",
  "protocol": "TCP",
  "packet_size": 128,
  "src_port": 49152,
  "dst_port": 22,
  "failed_auth": 20,
  "request_rate": 75.2,
  "ip_entropy": 0.21,
  "event_type": "brute_force",
  "cell_id": null,
  "ran_context": null
}
```

### Anomaly result

The raw event plus:

```json
{
  "anomaly_score": 0.6234,
  "is_anomalous": true,
  "status": "anomalous"
}
```

### Threat alert

```json
{
  "id": "ALERT-000123",
  "timestamp": "2026-08-18T12:00:00Z",
  "src_ip": "203.0.113.42",
  "dst_ip": "192.168.1.10",
  "protocol": "TCP",
  "dst_port": 22,
  "event_type": "brute_force",
  "anomaly_score": 0.6234,
  "threat_score": 0.8734,
  "severity": "HIGH",
  "alert_type": "Brute Force Attempt",
  "failed_attempts": 20,
  "description": "Human-readable explanation",
  "domain": "network"
}
```

## Current threat-score calculation

```text
final_score = anomaly_score
            + failed_auth_adjustment
            + request_rate_adjustment
            + network_event_adjustment
            + entropy_adjustment
            + telecom_impact_adjustment

final_score is capped at 1.0

HIGH       >= 0.80
MEDIUM     >= 0.60
SUSPICIOUS >= 0.30
NORMAL      < 0.30
```

The score is a prioritization value, not a calibrated probability.

## Accepted refactor target (ADR-0002)

The current migration target is a modular Python control plane with two runtime
roles, rather than an additional set of independently versioned business
microservices. PostgreSQL owns evidence and workflow state. Prometheus owns
operational metrics. React remains the user interface.

```mermaid
flowchart LR
    SRC["Measured sources and replay adapters"] --> API["Python API role"]
    API --> DB[("PostgreSQL evidence and jobs")]
    DB --> WORKER["Python worker role"]
    WORKER --> DB
    API --> UI["React investigation UI"]
    UI --> API
    API --> PROM[("Prometheus")]
    WORKER --> PROM
    PROM --> WORKER
```

The worker may query a bounded, versioned operational context from Prometheus,
but every feature used in a decision must be snapshotted with that decision.
Prometheus is not an incident database or a ground-truth source.

The first side-by-side implementation lives in `services/control-plane` and is
governed by ADR-0002. The legacy Redis pipeline remains the rollback path while
its behaviors are migrated behind parity and recovery tests.

## Earlier target-state proposal (superseded by ADR-0002)

This diagram is retained as historical design context. Its additional event
streams and services are not the accepted implementation target.

The target preserves the useful service boundaries while adding contracts, provenance, durable investigation state, and recoverable delivery.

```mermaid
flowchart LR
    subgraph Sources["Signal sources"]
        SIM["Versioned scenario simulator"]
        ADAPTER["Future packet, flow, O1 and policy adapters"]
    end

    subgraph Event_Backbone["Versioned event backbone"]
        RAW[("raw-events stream")]
        SCORED[("scored-events stream")]
        DECISIONS[("threat-decisions stream")]
        DLQ[("dead-letter streams")]
    end

    subgraph Decision["Explainable decision plane"]
        FEAT["Feature pipeline"]
        MODEL["Versioned anomaly model"]
        RULES["Versioned risk and policy rules"]
        CORR["RAN correlation service"]
    end

    subgraph Durable_State["Durable state and evidence"]
        DB[("Incident and audit store")]
        CACHE[("Redis hot views")]
        ART[("Model and evaluation artifacts")]
    end

    subgraph Access["Access and operations"]
        API["Modular API and WebSocket gateway"]
        IDP["Identity provider and RBAC"]
        OTEL["Metrics, logs and traces"]
    end

    subgraph Experience["Analyst experience"]
        WORKBENCH["Incident workbench"]
        REPLAY["Replay and what-if lab"]
        GOVERN["Model, rule and policy governance"]
    end

    SIM --> RAW
    ADAPTER --> RAW
    RAW --> FEAT --> MODEL --> SCORED
    SCORED --> RULES --> DECISIONS
    SCORED --> CORR
    CORR --> RULES
    RAW -. invalid .-> DLQ
    SCORED -. invalid .-> DLQ
    DECISIONS --> DB
    DECISIONS --> CACHE
    MODEL --> ART
    RULES --> ART
    DB --> API
    CACHE --> API
    IDP --> API
    API --> WORKBENCH
    API --> REPLAY
    API --> GOVERN
    FEAT --> OTEL
    MODEL --> OTEL
    RULES --> OTEL
    API --> OTEL
```

## Longer-term normalized envelope

The program branch currently adds v1 envelope fields to the flat payload so old
consumers can be upgraded safely. A later breaking schema may move those fields
into a payload-independent structure such as:

```json
{
  "event_id": "01J5...ULID",
  "correlation_id": "01J5...ULID",
  "causation_id": "01J5...ULID or null",
  "event_type": "network.observation.created",
  "schema_version": "1.0.0",
  "occurred_at": "2026-08-18T12:00:00.000Z",
  "ingested_at": "2026-08-18T12:00:00.030Z",
  "source": {
    "kind": "simulator",
    "instance": "scenario-runner-01",
    "synthetic": true,
    "scenario_id": "signaling-storm-v2"
  },
  "processing": {
    "feature_version": "features-2.0.0",
    "model_version": "iforest-2.1.0",
    "ruleset_version": "threat-rules-2.0.0"
  },
  "payload": {}
}
```

Benefits:

- Unique identity and deduplication
- End-to-end traceability
- Explicit synthetic-data labeling
- Schema evolution
- Model and rule provenance
- Replay across versions
- Audit-ready causality

## Target reliability semantics

### Delivery

- **Implemented:** processing remains at least once while side effects are
  idempotent by `event_id` within the seven-day dedupe window.
- **Implemented:** consumers reclaim abandoned pending entries.
- **Implemented:** failed events move to a bounded DLQ after a bounded retry
  policy; richer operator disposition and a dedicated DLQ schema remain.
- **Partial:** live delivery deduplicates Pub/Sub and chronological polling.
- **Proposed:** each client resumes from a durable decision cursor.

### Ordering

- Preserve ordering only where the business key requires it, such as a cell or source session.
- Keep separate indexes for event time, ingestion time, and threat score.
- Do not use a threat-score ranking as a live chronological feed.

### Backpressure

- Measure stream lag and oldest-message age.
- Batch model inference where it improves throughput without violating latency targets.
- Scale workers using lag and CPU evidence.
- Degrade optional visual aggregation before dropping core events.

### Retention

- Define hot Redis retention separately from durable incident and audit retention.
- Retain only necessary sensitive fields and document masking.
- Keep model inputs needed for reproducibility under an explicit governance policy.

## Target security boundaries

1. The browser never receives provider access tokens or long-lived application credentials.
2. The API gateway authenticates identity and evaluates entitlements on every protected operation.
3. Services use distinct least-privilege credentials.
4. Redis and durable storage are private, authenticated, encrypted, and not exposed directly to clients.
5. Policy changes, alert acknowledgements, and administrative actions are append-only audit events.
6. Synthetic scenarios cannot be mistaken for production sensor data.

## Proposed service-level indicators

| SLI | Definition |
|---|---|
| Ingestion success | Valid events accepted / valid events submitted |
| Consumer lag | Oldest unprocessed event age and pending count |
| Detection latency | Threat-decision time − event occurrence/ingestion time |
| Delivery latency | Browser receipt time − threat-decision time |
| Duplicate effect rate | Duplicate durable side effects / decisions processed |
| DLQ rate | Dead-lettered events / events consumed |
| API availability | Successful eligible requests / total eligible requests |
| UI freshness | Current time − newest successfully rendered data time |
| Provenance completeness | Alerts with schema, feature, model, and rules versions / total alerts |

SLO values must be chosen after baseline measurements. Do not invent “zero latency” or “no data loss” claims.

## Technology decisions that require ADRs

- JSON Schema versus Protobuf/Avro for cross-language contracts
- Redis Streams continuation versus Kafka/NATS adoption
- PostgreSQL or another durable incident/audit store
- Session architecture and identity-provider integration
- Model registry and artifact storage
- Policy engine implementation
- RAG feasibility for standards evidence
- Helm versus Kustomize for deployment packaging
- Multi-tenant data and authorization model

The default should be the least complex technology that satisfies measured requirements and has a credible migration path.

## How to explain what is unique

SentinelMesh is not unique merely because it combines several languages. Its defensible differentiators are:

1. **Hybrid reasoning:** statistical anomaly detection plus explicit domain-risk rules.
2. **Cross-domain context:** conventional network security and O-RAN telemetry in one incident path.
3. **Policy as a security object:** A1 policy risk is investigated alongside traffic and cell behavior.
4. **Evidence lineage:** the next generation makes every score adjustment and version visible.
5. **Replayability:** a captured event can be compared across models and rules without pretending the original decision changed.

These differentiators are valuable only when the implementation and audit evidence support them.
