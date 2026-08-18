# Next-generation feature and engineering backlog

- **Status of all entries:** Proposed unless marked otherwise
- **Prioritization:** P0 blocks safe work; P1 establishes correctness; P2 creates the differentiated product; P3 optimizes and extends it
- **Source of truth for findings:** [Audit log](../governance/AUDIT_LOG.md)

## Selection rule

Do not choose a feature only because it looks impressive. Prioritize work that improves one or more of:

- analyst decision quality;
- correctness and recoverability;
- security and auditability;
- model validity and explainability;
- operability and measured performance;
- the ability to explain the project accurately.

## Active implementation snapshot — 2026-08-19

| State | Backlog items | Evidence / remaining gate |
|---|---|---|
| Implemented, verification incomplete | NG-SEC-002–005 | Unit/build evidence exists; browser/container integration and credential incident response remain |
| Implemented, verification incomplete | NG-EVT-001, 003–009 | Contracts, recovery, DLQs, idempotency, atomic writes, indexes, and realtime dedupe exist; multi-replica crash/replay tests remain |
| Partially implemented | NG-EVT-002 | Language-specific contract behavior is tested; shared valid/invalid fixture validation remains |
| Partially implemented | NG-QA-001–005 | CI runs current tests/lint/build; integration, React behavior, security, and one-command local orchestration remain |
| Implemented, verification incomplete | NG-API-001/002 | Adapter and materialization tests exist; Redis-backed endpoint fixture remains |
| Partially implemented | NG-UI-004–006/008 | Existing investigation flyout now shows lineage, provenance, and score waterfall; full incident workspace/graph/freshness coverage remains |
| Implemented | NG-UI-012 | Route/vendor chunks are below the 500 kB threshold in the recorded production build |
| Implemented, verification incomplete | NG-ML-001/002/004/005/007 | Shared category maps, label-free features, hashes/metadata, consistent score transform, and model card exist; representative telecom evaluation and approval remain |
| Mitigated, not complete | NG-SEC-001/NG-REP-001 | Credential/binary are untracked and ignored; revoke/history purge, diagnostics, and license remain |

“Implemented, verification incomplete” is deliberately not equivalent to Done.
The acceptance evidence in the main backlog table still controls closure.

## P0 — repository and security containment

| ID | Feature/change | Outcome and acceptance evidence |
|---|---|---|
| NG-SEC-001 | Credential incident response | Revoke the tracked credential, review provider logs, purge history, and publish a redacted incident record |
| NG-SEC-002 | Docker context controls | Per-context `.dockerignore`; image inspection proves no `.env`, token, logs, host modules, or model source data leaked |
| NG-SEC-003 | Required-secret validation | Production startup fails safely when JWT, Redis, or OAuth configuration is absent |
| NG-SEC-004 | Secure browser session | No JWT in URL/localStorage/JavaScript-readable cookie; expiry and logout tests pass |
| NG-SEC-005 | Explicit demo mode | Demo login is unavailable unless a named non-production flag is enabled |
| NG-REP-001 | Repository hygiene | Remove tracked binaries/debug logs or relocate them to release artifacts; add the referenced license |
| NG-CFG-001 | Configuration contract | One documented variable matrix for local, Compose, CI, Railway/Vercel, and Kubernetes environments |

## P1 — event correctness and recoverability

| ID | Feature/change | Outcome and acceptance evidence |
|---|---|---|
| NG-EVT-001 | Versioned event envelope | Schema contains immutable ID, correlation, causation, time, source, synthetic flag, and processing versions |
| NG-EVT-002 | Cross-language contract tests | Python, Go, and Node validate the same valid/invalid fixtures in CI |
| NG-EVT-003 | Replica-safe consumers | Consumer name includes service and instance identity; multi-replica integration test passes |
| NG-EVT-004 | Pending recovery | `XPENDING` monitoring and `XAUTOCLAIM` recover an event after a killed worker |
| NG-EVT-005 | Dead-letter handling | Poison events retain payload hash, error type, attempt count, correlation, and operator disposition |
| NG-EVT-006 | Idempotent derived state | Replaying the same `event_id` does not duplicate alerts or counters |
| NG-EVT-007 | Atomic decision materialization | Alert, indexes, counters, and outbox commit as one logical operation |
| NG-EVT-008 | Chronology versus ranking | Separate recent-alert and top-risk indexes; UI tests verify correct semantics |
| NG-EVT-009 | Recoverable live delivery | WebSocket gateway resumes from durable decision cursor and does not double-emit Pub/Sub/polling results |
| NG-EVT-010 | Retention and replay policy | Documented hot, durable, audit, and model-input retention with tested replay command |

## P1 — quality and development experience

| ID | Feature/change | Outcome and acceptance evidence |
|---|---|---|
| NG-QA-001 | One verification command | Clean checkout runs lint, unit, contract, integration, security, and build checks |
| NG-QA-002 | Go rules unit tests | Boundary tests cover every adjustment, cap, severity threshold, domain, and description |
| NG-QA-003 | Python pipeline tests | Distribution, feature order, missing fields, scaling, inference, and model-loading paths covered |
| NG-QA-004 | Gateway tests | Auth, RBAC, errors, pagination, Redis adapters, health, metrics, and Socket.IO behavior covered |
| NG-QA-005 | React tests | Transformation, loading/error/stale states, filters, investigation, and accessibility covered |
| NG-QA-006 | End-to-end scenario suite | Named scenarios produce expected event lineage, scores, alerts, and UI evidence |
| NG-QA-007 | CI supply-chain gates | Secret, dependency, license, SBOM, container, and artifact-signature checks publish evidence |
| NG-QA-008 | Deterministic builds | Lockfiles/checksums used; model data and artifact hashes verified |

## P1 — API and data correctness

| ID | Feature/change | Outcome and acceptance evidence |
|---|---|---|
| NG-API-001 | Fix attacker ranking | Use score-returning Redis API; endpoint and map display verified with integration fixture |
| NG-API-002 | Complete recent-traffic shape | Include destination/port fields required by protocol and topology views |
| NG-API-003 | Accurate error semantics | Dependency failures return typed degraded/5xx responses rather than empty HTTP 200 data |
| NG-API-004 | OpenAPI contract | Generated/validated API documentation with auth, examples, errors, and versioning policy |
| NG-API-005 | Modular gateway | Auth, alert, O-RAN, operations, and adapters separated without behavior regression |
| NG-API-006 | Distributed rate limiting | Limit policy reflects endpoint cost, authenticated identity, proxies, metrics scraping, and UI request rate |

## P2 — explainable ML and model governance

| ID | Feature/change | Outcome and acceptance evidence |
|---|---|---|
| NG-ML-001 | Encoder consistency | Training artifacts drive live categorical transforms; unknown categories handled explicitly |
| NG-ML-002 | Remove label leakage | `event_type` no longer directly determines model input features |
| NG-ML-003 | Windowed feature engine | Count/rate/error features derive from event windows with deterministic fixtures |
| NG-ML-004 | Reproducible evaluation | Dataset hash, split, feature version, seed, metrics, and artifacts published together |
| NG-ML-005 | Model card | Purpose, data, limitations, thresholds, metrics, approval, and monitoring documented |
| NG-ML-006 | Drift monitor | Feature and score drift compared with approved baseline and surfaced in operations/UI |
| NG-ML-007 | Calibrated decision support | Either calibrate a probability with evidence or keep UI language explicitly non-probabilistic |
| NG-ML-008 | Telecom evaluation track | Clearly sourced or bounded synthetic O-RAN evaluation separate from NSL-KDD claims |
| NG-ML-009 | Champion/challenger replay | Compare candidate model with active model on retained events without changing historical decisions |

## P2 — investigation-first UI

| ID | Feature/change | Analyst outcome | Technical acceptance |
|---|---|---|---|
| NG-UI-001 | Real routed workspaces | Overview, incidents, topology, analytics, O-RAN, models, and policies have real URLs | Route tests and deep links pass |
| NG-UI-002 | Central query cache | One request per resource/window rather than one interval per widget | Network test stays below rate budget |
| NG-UI-003 | Global investigation filters | Time, domain, severity, source, destination, technique, cell, slice, policy | Filters are URL-shareable and server-backed |
| NG-UI-004 | Incident workbench | Alert list, evidence, timeline, assets, taxonomy, actions, notes in one workflow | One scenario can be investigated end to end |
| NG-UI-005 | Evidence lineage graph | Raw fields → features → model score → rule adjustments → final decision | Every node links to version and source data |
| NG-UI-006 | Score explanation waterfall | Analyst sees exact additive adjustments and cap behavior | UI total equals backend decision fixture |
| NG-UI-007 | Replay/what-if lab | Compare event across model/rules versions without overwriting history | Results are labeled replayed and reference originals |
| NG-UI-008 | Provenance and freshness bar | Every panel shows source, time window, last success, versions, live/simulated/replayed | Stale/degraded states covered by tests |
| NG-UI-009 | Stable topology | Deterministic layout uses actual nodes/edges and supports focus by incident | Hover does not move nodes; edge semantics tested |
| NG-UI-010 | Accessible design system | Keyboard, focus, contrast, reduced motion, screen readers, responsive layout | Automated checks plus manual checklist pass |
| NG-UI-011 | Virtualized event tables | Large lists remain responsive and navigable | Measured rendering target met on named dataset |
| NG-UI-012 | Bundle splitting | Heavy visualizations load by route | Initial bundle budget enforced in CI |
| NG-UI-013 | Analyst action trail | Acknowledge, assign, comment, escalate, close with identity and time | Mutations generate durable audit events |
| NG-UI-014 | Scenario control panel | Start a named synthetic scenario and observe expected evidence | Explicit synthetic banner and deterministic seed |

## P2 — O-RAN differentiators

| ID | Feature/change | Why it is valuable | Acceptance evidence |
|---|---|---|---|
| NG-ORAN-001 | Cell-threat correlation | Connect control-plane activity to KPI degradation | Time-window correlation scenario tests |
| NG-ORAN-002 | Cell/slice/policy graph | Show which policies and slices share affected infrastructure | Relationship data contract and UI drill-down |
| NG-ORAN-003 | Versioned policy-rule engine | Replace fixed audit conditionals with reviewable rules | Rule tests, version, explanation, and audit trail |
| NG-ORAN-004 | Policy diff and blast radius | Show intended change, affected cells/slices, risk and rollback | Deterministic policy fixtures and approval flow |
| NG-ORAN-005 | RAN incident timeline | Align handovers, RRC/NAS spikes, cell KPIs, alerts, and policy changes | One clock model and reproducible scenario |
| NG-ORAN-006 | Telecom scenario library | Rogue cell, signaling storm, handover, slice and identity scenarios | Assumptions, seed, expected signals and tests per scenario |
| NG-ORAN-007 | Standards evidence links | A rule cites the precise source/version used without claiming certification | Versioned reference catalog and review owner |
| NG-ORAN-008 | RAG evaluation gate | Use retrieval only if citations and benchmark outperform deterministic catalog | ADR, corpus provenance, groundedness and latency evaluation |

## P2 — identity, governance and audit

| ID | Feature/change | Outcome and acceptance evidence |
|---|---|---|
| NG-IAM-001 | Role and entitlement model | Viewer, analyst, policy-auditor and admin operations tested |
| NG-IAM-002 | Replica-safe OAuth state | Login succeeds across API replicas and state expiry/replay tests pass |
| NG-AUD-001 | Append-only action audit | Login, investigation, acknowledgement, policy and admin actions attributable |
| NG-AUD-002 | Decision provenance record | Alert stores event, feature, model, rules, configuration and deployment versions |
| NG-AUD-003 | Data classification | Field-level classification, masking, retention, export and deletion behavior documented |
| NG-AUD-004 | Approval workflows | Model, ruleset and policy promotion require named evidence and approvers |

## P3 — observability and operations

| ID | Feature/change | Outcome and acceptance evidence |
|---|---|---|
| NG-OPS-001 | OpenTelemetry propagation | Correlation spans generator/adapter, detector, engine, gateway and client delivery |
| NG-OPS-002 | Pipeline SLIs | Lag, latency, duplicates, DLQ, throughput, errors, freshness and provenance measured |
| NG-OPS-003 | Actionable alerts | Alerts have threshold rationale, runbook, owner, severity and recovery check |
| NG-OPS-004 | Real service health | Worker heartbeats and dependency readiness replace hard-coded green states |
| NG-OPS-005 | Load and burst suite | p50/p95/p99, throughput, lag and resource curves published for named environment |
| NG-OPS-006 | Failure exercise suite | Worker kill, Redis restart, dependency loss, malformed event and slow consumer tested |
| NG-OPS-007 | Backup and restore | Durable incident/audit data restoration meets measured RPO/RTO target |
| NG-OPS-008 | Deployment rollback | Immutable image/config rollback demonstrated and documented |

## P3 — deployment hardening

| ID | Feature/change | Outcome and acceptance evidence |
|---|---|---|
| NG-DEP-001 | Non-root minimal images | Runtime containers use least privilege and pass image policy checks |
| NG-DEP-002 | Kubernetes packaging | Helm/Kustomize includes config, secrets references, probes, resources, policies and TLS |
| NG-DEP-003 | Autoscaling policy | Workers scale from lag/CPU and gateway from requests/connections with safe bounds |
| NG-DEP-004 | Availability controls | Persistence/HA, disruption budget, anti-affinity and restore behavior demonstrated |
| NG-DEP-005 | Signed immutable releases | Digest-pinned images, provenance, SBOM and signatures promoted between environments |

## Suggested first vertical slices

### Slice A — trustworthy event

Implement NG-EVT-001, 002, 003, 004, 005 and 006 for one raw-event path. This creates the reliability pattern before broad refactoring.

### Slice B — explain one alert

Implement NG-AUD-002, NG-UI-005, NG-UI-006 and the required API contract for one brute-force fixture. This demonstrates the central product idea early.

### Slice C — correlate one O-RAN incident

Implement NG-ORAN-001 and NG-ORAN-005 for a seeded signaling-storm scenario. Avoid supporting every telecom scenario before proving the correlation model.

### Slice D — secure one production login path

Implement NG-SEC-004, NG-IAM-001 and NG-IAM-002 with authorization and audit tests.

## Ideas deliberately deferred

- Replacing Redis with Kafka before scale/retention measurements
- Adding a second ML algorithm only for novelty
- Calling an LLM/RAG system without a cited standards corpus and benchmark
- Automated blocking or policy deployment without human approval and rollback
- Multi-tenancy before identity, data-partition, and authorization requirements exist
- Additional dashboard charts that do not improve an analyst decision
