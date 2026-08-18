# Next-generation SentinelMesh roadmap

- **Branch:** `next-generation-smesh`
- **Baseline:** `origin/main` at `914c836`
- **Baseline date:** 2026-08-18
- **Program status:** In progress; incident slice `35d2dd0`, ML v2 `7451753` (local, not pushed)
- **Primary objective:** Turn a compelling prototype into a trustworthy, explainable, testable security analytics platform and a project the author can defend technically in an interview.

## North-star outcome

An analyst should be able to select any alert and answer, from evidence rather than marketing language:

1. What source event created this alert?
2. Which schema and feature-pipeline version processed it?
3. What did the ML model observe?
4. Which deterministic rules adjusted the score?
5. Which threat taxonomy mapping was applied?
6. What O-RAN cell, slice, or policy context was correlated?
7. Was the message delivered once, retried, or recovered?
8. Which code, model, configuration, and deployment versions were active?

The platform is successful when that explanation is visible in the UI, reproducible in tests, and defensible during an audit.

## Principles

1. **Correctness before feature count.** Fix security, contracts, delivery, and configuration before adding more visualizations.
2. **Evidence before adjectives.** Use “production-oriented prototype” until availability, security, and recovery targets are demonstrated.
3. **Explainability by construction.** Preserve raw signal, derived features, model output, rule adjustments, and final decision.
4. **Simulation is a first-class mode.** Clearly label synthetic data and keep the ingestion boundary replaceable by real adapters.
5. **Measure before replacing technology.** Keep Redis Streams until retention, partitioning, throughput, or replay evidence justifies Kafka or another platform.
6. **One contract, many languages.** Python, Go, Node, and React must consume generated or validated versioned schemas.
7. **Security is part of the product.** Identity, entitlements, audit trails, secret management, and data handling are architecture concerns.
8. **Every change is operable.** A feature is incomplete without tests, telemetry, failure behavior, rollback, and documentation.

## Delivery snapshot — 2026-08-19

The first thin vertical slice is implemented on `next-generation-smesh` but is
not yet release-complete:

- Phase 0 is partially complete: secret/binary artifacts are no longer tracked,
  browser-session and Docker-context controls are implemented, and documentation
  claims are corrected. Credential revocation/history purge and full configuration
  validation remain.
- Phase 1 is implemented at unit-test level for the primary signal path: versioned
  lineage, legacy compatibility, replica-safe consumers, pending recovery, DLQs,
  event-keyed dedupe, atomic threat materialization, chronological indexes, and
  realtime notification dedupe.
- Phase 2 now has Python, Go, gateway, contract, lint, and frontend build gates.
  Redis-backed crash/recovery, cross-language fixtures, React behavior, end-to-end,
  and security/supply-chain gates remain.
- Phase 4 browser-session hardening and API ordering/ranking corrections have been
  pulled forward because they complete the vertical incident path.
- Phase 5 has begun: the existing investigation flyout shows event lineage,
  simulation provenance, model/rule versions, and exact score contributions.
  The full routed incident workbench remains planned.
- Phase 3 has begun: the v2 artifact uses training-time categorical maps for live
  inference, removes `event_type` leakage, verifies dataset hashes, records model
  metadata/evaluation, and uses one decision-margin transform in evaluation and
  inference. Window features, drift, telecom evaluation, and approval remain.

See [ADR-0001](../adr/0001-versioned-events-and-atomic-stream-delivery.md),
the [stream recovery runbook](../runbooks/stream-recovery.md), and the
[audit entry](../governance/AUDIT_LOG.md#audit-entry-2026-08-19-002--secure-traceable-incident-slice).
Model evidence is in the [Isolation Forest v2 model card](../models/isolation-forest-v2.md).

## Baseline truth

### Implemented strengths

- Polyglot service boundaries around simulation, ML, classification, API delivery, and visualization.
- Redis Streams consumer groups between the primary processing stages.
- A hybrid anomaly-score plus deterministic-rule decision model.
- Conventional network and O-RAN-oriented event types.
- Authenticated REST and Socket.IO paths.
- O1-like cell telemetry, A1 policy examples, network slices, and a SOC dashboard.
- Prometheus-compatible metrics and structured API logs.
- Docker images, Compose definitions, Kubernetes intent, and an active main-branch build pipeline.

### Material limitations to resolve first

- A tracked credential-shaped `.token` file requires revocation and history remediation.
- Docker build contexts can include local `.env` and `node_modules` because `.dockerignore` files are absent.
- JWT delivery and demo authentication are not production-safe.
- Event schemas are implicit and runtime logs show schema mismatch failures.
- Pending Redis Stream messages are not reclaimed and poison messages have no dead-letter path.
- Consumer names and alert identifiers are not replica-safe.
- Pub/Sub and ZSET polling can duplicate or misidentify live alerts.
- ML categorical mappings and score calibration are inconsistent.
- Several dashboard panels display simulated or incomplete data without enough provenance.
- Polling volume can exceed the gateway rate limit for a single dashboard session.
- Tests, deployment verification, recovery tests, and model-governance evidence are incomplete.

The living details and status of these findings belong in [AUDIT_LOG.md](../governance/AUDIT_LOG.md).

## Delivery phases

The estimates assume one primary developer and should be recalibrated after Phase 0. Each phase should finish with a reviewable pull request rather than one long-running branch diff.

| Phase | Indicative effort | Outcome | Exit gate |
|---|---:|---|---|
| 0. Secure and establish truth | 2–4 days | Safe repository and accurate documentation | No known exposed credential; config and claims inventory reviewed |
| 1. Contract and delivery foundation | 1–2 weeks | Versioned events, stable IDs, retries and DLQ | Failure/recovery tests pass without silent loss |
| 2. Test and CI quality gates | 1–2 weeks | Reproducible builds and automated evidence | Required checks block regressions |
| 3. Explainable ML pipeline v2 | 2–3 weeks | Valid feature mapping, evaluation and model provenance | Reproducible evaluation report and drift baseline |
| 4. API, identity and audit controls | 2 weeks | Secure sessions, RBAC, OpenAPI and durable audit | Authorization and audit integration tests pass |
| 5. Investigation-first UI v2 | 2–3 weeks | Fast, accessible, evidence-rich analyst workflow | Demo scenario is explainable end to end |
| 6. O-RAN differentiators | 2–3 weeks | Telemetry-threat-policy correlation and replay | Correlated scenario tests and domain documentation pass |
| 7. Production-readiness demonstration | 2 weeks | Observable, recoverable deployment with measured SLOs | Load, chaos, restore and rollback evidence published |

## Phase 0 — secure and establish truth

### Work

- Revoke and rotate the credential represented by `.token`; inspect provider audit logs.
- Remove the file from the tree and purge it from Git history with an agreed repository-maintenance window.
- Add secret scanning, `.dockerignore` files, and safe example environment files.
- Make production startup fail when mandatory secrets are absent.
- Inventory current capabilities using the labels in [docs/README.md](../README.md).
- Correct port, environment-variable, route, Redis, license, and deployment documentation drift.
- Decide whether tracked binaries and diagnostic logs are retained as release artifacts elsewhere or removed.
- Record accepted architecture decisions rather than silently inheriting prototype choices.

### Exit criteria

- Secret-scanning check passes on the rewritten history and current tree.
- Docker image inspection confirms no `.env`, token, source `node_modules`, or diagnostic log is present.
- A clean checkout can follow one documented local-start path.
- Every feature claim in the root README is marked implemented, partial, simulated, or proposed.

## Phase 1 — contract and delivery foundation

### Work

- Introduce a versioned event envelope and JSON Schema or Protobuf definitions.
- Generate or validate Python, Go, and Node bindings from the same contract.
- Use a UUID/ULID or Redis Stream ID as the immutable `event_id` and `alert_id`.
- Preserve `correlation_id`, `scenario_id`, `schema_version`, `model_version`, and `ruleset_version`.
- Give every worker replica a unique consumer name.
- Implement `XPENDING`/`XAUTOCLAIM` recovery and a dead-letter stream.
- Define retry limits, poison-message behavior, and operator recovery commands.
- Make derived writes idempotent; use a Redis transaction/Lua script or durable outbox where appropriate.
- Remove duplicate live-alert emission and distinguish score ordering from time ordering.
- Add retention and replay policies for raw events, results, alerts, and audit history.

### Exit criteria

- Contract tests pass in Python, Go, and Node using the same fixtures.
- Killing a worker after partial processing does not lose or double-count an event.
- Invalid payloads land in a DLQ with a reason and correlation metadata.
- Restarting or scaling workers does not create duplicate IDs.
- The live feed shows newly created alerts in event time order.

## Phase 2 — test and CI quality gates

### Work

- Fix the ESLint version/configuration mismatch.
- Add unit tests for generator distributions, feature mapping, model scoring, Go rules, auth middleware, API aggregation, and UI transformations.
- Add containerized Redis integration tests for the full pipeline.
- Add schema compatibility, recovery, security, and accessibility tests.
- Make model training reproducible and cache verified artifacts.
- Replace `npm install` with lockfile-respecting builds and pin Python dependencies.
- Add dependency, container, license, SBOM, and secret scans.
- Keep the existing healthy main CI intact; add next-generation checks first on this branch, then promote them after stabilization.

### Exit criteria

- A fresh checkout runs one documented verification command.
- CI publishes test, coverage, security, model-evaluation, and image metadata artifacts.
- Required checks fail on schema incompatibility, secret introduction, lint errors, and broken recovery behavior.

## Phase 3 — explainable ML pipeline v2

### Work

- Apply training-time encoders consistently during inference.
- Remove `event_type` leakage from model features.
- Replace single-event heuristics with time-window aggregations where possible.
- Fit preprocessing on the intended training population and document leakage controls.
- Separate anomaly ranking from probability language; add calibration only if supported by evidence.
- Establish time-aware train/validation/test splits and per-attack evaluation.
- Track precision, recall, false-positive rate, PR-AUC, inference latency, and alert volume.
- Version dataset hash, feature definition, scaler, model, contamination setting, and thresholds.
- Add feature-drift and score-drift panels.
- Treat NSL-KDD as a baseline and add an explicitly sourced telecom/O-RAN evaluation path.

### Exit criteria

- Training is reproducible from versioned inputs.
- Live features use the same categorical semantics as training.
- A model card documents purpose, limitations, data, metrics, and approval status.
- The UI can show which features made an event unusual without calling the score a probability.

## Phase 4 — API, identity and audit controls

### Work

- Publish and validate an OpenAPI specification.
- Refactor the monolithic gateway into auth, alert, O-RAN, metrics, and data-access modules.
- Replace URL/localStorage token transfer with secure session handling.
- Disable demo login unless an explicit demo-mode flag is enabled.
- Add roles and entitlements such as viewer, analyst, policy-auditor, and administrator.
- Store OAuth state in a replica-safe mechanism.
- Narrow CORS and introduce CSRF controls for cookie-authenticated mutations.
- Add an append-only audit history for login, investigation, policy audit, acknowledgement, and configuration changes.
- Return explicit degraded/error states instead of silently replacing failures with empty successful responses.
- Add correlation IDs and OpenTelemetry traces.

### Exit criteria

- Authorization matrix tests cover every endpoint and Socket.IO connection.
- Tokens do not appear in URLs, browser-readable cookies, or logs.
- Every policy audit and analyst action is attributable to an identity and versioned input.
- API behavior matches the OpenAPI contract.

## Phase 5 — investigation-first UI v2

### Work

- Replace inactive sidebar states with real routes and shareable URLs.
- Centralize server state with a query cache so widgets do not duplicate polling.
- Build an incident workbench: filters, timeline, evidence, affected assets, MITRE chain, actions, and notes.
- Add an evidence graph from raw event through features, ML score, rule boosts, and final alert.
- Add model/rules/schema provenance badges and data-freshness indicators.
- Add a replay/what-if view that compares a captured event across model and ruleset versions.
- Add global time range, domain, severity, cell, slice, source, and technique filters.
- Distinguish simulated, replayed, and live data visually.
- Stabilize topology layouts and use real edge data.
- Provide loading, stale, empty, degraded, unauthorized, and error states.
- Meet keyboard, contrast, reduced-motion, responsive-layout, and screen-reader requirements.
- Split the bundle by route and heavy visualization.

### Exit criteria

- A user can investigate one scenario without navigating unrelated panels.
- REST fallback does not exceed the intended rate limit.
- Automated accessibility checks and a manual keyboard walkthrough pass.
- Every displayed metric exposes its source, window, and last-updated time.

## Phase 6 — O-RAN differentiators

### Work

- Correlate control-plane threats with O1 KPI degradation by cell and time window.
- Introduce an O-RAN scenario library with documented assumptions and expected signals.
- Build a cell/slice/policy relationship graph.
- Replace fixed audit output with a versioned policy-rule engine; evaluate RAG only through a separate ADR and benchmark.
- Add A1 policy diff, blast-radius preview, approval workflow, and rollback simulation.
- Show S-NSSAI, cell, handover, and affected-UE context in the investigation workbench.
- Add a telecom-specific evaluation dataset or a clearly bounded synthetic validation suite.

### Exit criteria

- A rogue-cell, signaling-storm, handover, and slice scenario each produce reproducible evidence.
- Policy decisions identify the exact rule version and input fields used.
- Simulated domain assumptions are documented beside the result.

## Phase 7 — production-readiness demonstration

### Work

- Package deployment configuration with Helm or Kustomize.
- Add non-root containers, network policies, TLS, secret injection, resource limits, probes, disruption budgets, and immutable image references.
- Add Redis persistence/HA or document the measured decision for another event platform.
- Define service-level indicators for ingestion success, consumer lag, detection latency, alert-delivery latency, API availability, and UI freshness.
- Run sustained load, burst, dependency-failure, worker-kill, Redis-restart, backup/restore, and rollback exercises.
- Publish runbooks and a concise operational readiness review.

### Exit criteria

- Agreed SLOs are measured rather than asserted.
- Backup restoration and deployment rollback are demonstrated.
- A failure exercise produces an auditable timeline and follow-up actions.

## Proposed release milestones

| Milestone | Included phases | Meaning |
|---|---|---|
| `v3.1-trustworthy-baseline` | 0–2 | Secure, reproducible, tested version of the current architecture |
| `v4.0-explainable-pipeline` | 3–5 | Governed ML, secure API and evidence-first UI |
| `v4.1-oran-investigation` | 6 | Correlated telecom scenarios and policy controls |
| `v4.2-operational-proof` | 7 | Measured resilience and deployment evidence |

## Branch and pull-request strategy

1. Keep `next-generation-smesh` as the integration branch for the program.
2. Create short-lived branches such as `ng/contracts-v1` or `ng/ui-incident-workbench` from it.
3. Require one backlog ID, audit reference, test evidence, and rollback statement per pull request.
4. Merge small vertical slices rather than long horizontal rewrites.
5. Rebase or merge current `main` deliberately and record conflict decisions.
6. Promote stable milestones back to `main` through reviewed pull requests; do not force-push main.

## Definition of done

A backlog item is complete only when:

- behavior and non-goals are documented;
- security and privacy implications are reviewed;
- schemas and backward compatibility are addressed;
- tests cover success, failure, and recovery paths;
- metrics, logs, traces, and operator alerts exist where relevant;
- migrations and rollback are documented;
- UI states are accessible and identify data freshness;
- deployment configuration is updated;
- the audit log and backlog status are updated;
- interview claims accurately distinguish implemented behavior from planned behavior.

## Program scorecard

Track these values by milestone:

- Secret-scan findings
- Contract compatibility failures
- Unit/integration/recovery test pass rate
- Duplicate and dead-letter event rate
- Consumer lag and end-to-end p50/p95/p99 latency
- Model false-positive rate and PR-AUC on named datasets
- Percentage of alerts with complete provenance
- API authorization coverage
- Accessibility violations
- Deployment rollback and restore time
- Documentation freshness and unresolved high-severity audit findings
