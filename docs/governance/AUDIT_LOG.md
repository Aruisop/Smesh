# SentinelMesh living audit log

This file records what was inspected, what was changed, what evidence was produced, and which claims are safe to make. It must not contain secret values, tokens, personal data, or copied production payloads.

## Audit policy

Every behavior-changing pull request must:

1. Reference a backlog item and any relevant finding below.
2. State the pre-change and post-change behavior.
3. Include commands and evidence used to verify the result.
4. Review security, data, reliability, model, UI, and operational impact as applicable.
5. Document failure behavior and rollback.
6. Update architecture, runbook, API/schema, and interview documentation in the same change.
7. Mark findings closed only when acceptance evidence is linked.

Severity meanings:

- **Critical:** credible secret compromise, uncontrolled privileged access, or severe data/security exposure requiring immediate containment.
- **High:** material correctness, security, reliability, or audit failure that blocks production readiness.
- **Medium:** important weakness with bounded impact or a viable operational workaround.
- **Low:** maintainability, consistency, or polish issue.

Status meanings:

- **Open:** no implemented mitigation.
- **In progress:** implementation exists on an active branch but is not accepted.
- **Mitigated:** risk reduced; permanent remediation remains.
- **Closed:** acceptance evidence reviewed and linked.
- **Accepted:** explicitly accepted for a bounded scope and review date.

## Baseline record

| Field | Value |
|---|---|
| Audit date | 2026-08-18 |
| Repository | `https://github.com/Aruisop/Smesh` |
| Baseline branch | `origin/main` |
| Baseline commit | `914c836` |
| Program branch | `next-generation-smesh` |
| Previous local main | `450b263` |
| Baseline working tree | Clean before branch creation |
| Scope | Source, event flow, ML, API/auth, React UI, Docker/Compose, Kubernetes, CI, docs, repository hygiene |

### Baseline verification performed

| Check | Observed result |
|---|---|
| GitHub remote refresh | `origin/main` advanced from `450b263` to `914c836`; two README-only commits found |
| Gateway syntax | Passed Node syntax check |
| Python syntax | Eight Python files parsed successfully with `ast` |
| Go verification | `go test ./...` passed compilation; repository reported no Go test files |
| Frontend production build | Passed; 2,548 modules transformed |
| Frontend bundle | Main JS 710.75 kB minified / 212.64 kB gzip; Vite emitted >500 kB warning |
| Frontend lint | Failed because ESLint 8 is installed while config imports ESLint 9 `eslint/config` API |
| Compose validation | Root, production, and infra configurations parsed; obsolete `version` warnings observed |
| Automated test inventory | No substantive unit/integration test suites found |
| Repository status after build | Clean because generated `dist` is ignored |

The absence of a test failure is not evidence that runtime behavior is correct when no relevant test exists.

## Findings register

| ID | Severity | Area | Finding | Evidence location | Planned remediation | Status |
|---|---|---|---|---|---|---|
| AUD-001 | Critical | Secrets | Tracked `.token` matches a GitHub credential format; value was not displayed or used | Git history; introduced by `e9b1f60` | NG-SEC-001 | Mitigated — removed from the branch index and ignored; revocation and history purge remain |
| AUD-002 | High | Build security | Baseline service ignores did not cover every context or environment-file variant; threat-engine had no `.dockerignore` | Dockerfiles and workspace contexts | NG-SEC-002 | Mitigated — all service contexts now exclude environment/token artifacts |
| AUD-003 | High | Authentication | JWT appears in callback query, localStorage, and a non-HttpOnly cookie | Gateway callback and AuthContext | NG-SEC-004 | Mitigated — browser flow uses an HttpOnly cookie; integration security test remains |
| AUD-004 | High | Authentication | Known development JWT secret is used when configuration is absent | Gateway configuration | NG-SEC-003 | Mitigated — production startup now requires `JWT_SECRET` |
| AUD-005 | High | Authorization | Demo endpoint issues analyst JWT without authentication and no environment gate | `/api/auth/demo` | NG-SEC-005 | Mitigated — disabled by default in production; explicit production enablement remains possible |
| AUD-006 | High | Authorization | No role/entitlement enforcement after authentication | Gateway routes | NG-IAM-001 | Open |
| AUD-007 | High | OAuth reliability | OAuth state is process-local while Kubernetes proposes multiple gateway replicas | Gateway state map; Kubernetes replicas | NG-IAM-002 | Open |
| AUD-008 | High | Event contracts | Message schema is implicit; tracked runtime logs show Go JSON type mismatch | Python producers, Go struct, `threat-out.txt` | NG-EVT-001/002 | In progress — v1 schemas, lineage, legacy normalization, and unit tests implemented |
| AUD-009 | High | Event recovery | Consumers do not reclaim abandoned pending messages | Python/Go Stream loops | NG-EVT-004 | In progress — unique consumers and `XAUTOCLAIM` implemented; crash test remains |
| AUD-010 | High | Event loss | Poison/processing errors are acknowledged without a DLQ | Anomaly detector and threat engine | NG-EVT-005 | In progress — bounded retry and atomic DLQ transfer implemented; Redis integration test remains |
| AUD-011 | High | Idempotency | Derived writes and counters are separate and not idempotent | Threat-engine Redis operations | NG-EVT-006/007 | In progress — event-keyed dedupe and atomic Lua materialization implemented |
| AUD-012 | High | Scaling | Static consumer names and process-local alert counter are not replica-safe | Detector/engine constants and K8s replicas | NG-EVT-003/006 | In progress — process-unique consumers and deterministic alert IDs implemented |
| AUD-013 | High | Live delivery | Pub/Sub plus cardinality/ZSET polling can duplicate, replay wrong, skip, or stop emitting alerts | Gateway subscription and 2-second poll | NG-EVT-009 | In progress — event-ID dedupe and chronological polling fallback implemented |
| AUD-014 | High | ML validity | Live categorical codes are not guaranteed to match fitted encoders; test encoders are fitted independently | Dataset preprocessing and feature mapping | NG-ML-001 | Mitigated — one deterministic training map drives test/live values; unknown is `-1` |
| AUD-015 | High | ML validity | `event_type` influences model feature values, leaking simulation label knowledge | Feature mapping | NG-ML-002 | Mitigated — regression test proves relabeling an otherwise identical event does not change features |
| AUD-016 | Medium | ML governance | Live anomaly score and evaluation score use inconsistent normalization; score is not calibrated probability | Model evaluation and inference | NG-ML-004/007 | Mitigated — one stored decision-margin transform is used and UI metadata states it is not probability |
| AUD-017 | Medium | ML domain | NSL-KDD does not natively validate modern O-RAN/SCTP/NAS/RRC behavior | Dataset/model scope | NG-ML-008 | Open |
| AUD-018 | High | API correctness | `zRange` is called with ignored `WITHSCORES`; attacker list expects score objects | `/api/attackers`, installed node-redis API | NG-API-001 | Mitigated — `zRangeWithScores` adapter and regression test added |
| AUD-019 | Medium | API/UI contract | Recent traffic omits destination port required by protocol analysis | Go traffic materialization and ProtocolBreakdown | NG-API-002 | In progress — next-generation traffic materialization now includes source/destination ports |
| AUD-020 | High | API/UI load | Overview polling is approximately 1.5 requests/s per analyst and can exceed the 500/15-minute limit | Component intervals and gateway limiter | NG-UI-002/NG-API-006 | Open |
| AUD-021 | Medium | Query semantics | Live feed REST path is ordered by threat score rather than event time | `alerts_by_score` endpoint | NG-EVT-008 | In progress — new alerts use `alerts_by_time`; labeled legacy fallback remains |
| AUD-022 | Medium | UI correctness | Threat, geo and analytics sidebar states render the overview; O-RAN feed is not domain-filtered | Dashboard render switch | NG-UI-001/003 | Open |
| AUD-023 | Medium | UI truthfulness | Geo positions, worker health, policy “RAG,” and parts of topology/ML confidence are synthetic or hard-coded without sufficient provenance | React components and audit route | NG-UI-008/NG-OPS-004 | Open |
| AUD-024 | Medium | Posture model | Cumulative counters make posture and some policy risks degrade permanently | O-RAN posture/policy routes | Backlog refinement required | Open |
| AUD-025 | Medium | Local configuration | Gateway requires password-bearing Redis URL while Compose Redis/examples do not define a password contract | Gateway, Compose and env examples | NG-CFG-001 | Mitigated — structured Redis options support passwordless local and authenticated remote instances |
| AUD-026 | Medium | Frontend configuration | Code uses `VITE_API_URL`; deployment guide names an unused variable and default URL bypasses local proxy | AuthContext, guide, Vite config | NG-CFG-001 | Open |
| AUD-027 | Medium | CI quality | CI builds images but does not run substantive Python, Node, React, contract, recovery, or security tests | GitHub Actions workflow | NG-QA-001–008 | In progress — contract, Python, Go, gateway, lint, and frontend build gates added |
| AUD-028 | Medium | Kubernetes | Referenced ConfigMap/Secret are undefined; persistence, probes, resources, policies and TLS absent | Kubernetes manifest | NG-DEP-002/004 | Open |
| AUD-029 | Medium | Image reproducibility | Node images use `npm install`; Python uses minimum ranges; model data is downloaded without checksum | Dockerfiles and requirements | NG-QA-008 | Mitigated — npm uses lockfile install, direct Python dependencies are pinned, and NSL-KDD hashes are verified; full hash lock/SBOM remains |
| AUD-030 | Medium | Model artifact | Production volume can mask build-time model and trigger runtime retraining | Production Compose and model loader | NG-QA-008/NG-ML-004 | Open |
| AUD-031 | Medium | Observability | Metrics endpoint exists, but no deployed Prometheus/Grafana, traces, SLOs, or worker health checks | Gateway metrics and infra | NG-OPS-001–004 | Open |
| AUD-032 | Medium | Testing | Go compiles with no tests; frontend lint is broken; no substantive test suites found | Verification record | NG-QA-001–006 | Mitigated — 18 Python, 5 Go, and 13 gateway tests pass; frontend lint executes |
| AUD-033 | Low | Repository hygiene | Tracked executable, diagnostic text outputs, failed API response JSON, unused assets and no referenced license file | Git tree | NG-REP-001 | Mitigated — executable untracked/ignored; remaining diagnostics and licensing work stays open |
| AUD-034 | Low | Documentation | README ports/routes, service descriptions, feature counts, cluster wording and maturity claims drift from code | README and deployment guide | Phase 0 documentation pass | Mitigated — baseline claims corrected and capability labels introduced |
| AUD-035 | Low | Performance | Frontend main bundle exceeds Vite’s warning threshold | Production build output | NG-UI-012 | Mitigated — route/vendor chunks now keep every emitted JS chunk below 500 kB |
| AUD-036 | High | Data architecture | Authoritative observations, findings, incidents, and analyst feedback have no durable relational record; bounded Redis views cannot reproduce long-lived decisions | Redis delivery/materialization and gateway query paths | ADR-0002 durable control plane | In progress — PostgreSQL schema, ingestion, processing leases, incident links, feedback history, and outbox implemented side-by-side; live recovery/restore tests remain |
| AUD-037 | High | Model validity | Live NSL-KDD feature values approximate connection/window semantics from single simulator events | Detector `FEATURE_MAPPING` and NSL-KDD definitions | Replace with measured, versioned window features before model migration | Open — durable slice starts with a measured port-window rule; legacy anomaly model remains unchanged |
| AUD-038 | Medium | Architecture | Sequential business rules span three backend languages and two Redis stream boundaries without a demonstrated scaling requirement | Detector, threat engine, gateway, deployment definitions | ADR-0002 incremental consolidation | In progress — shared Python API/worker package established; legacy Go/Node paths remain for rollback and parity work |

## Capability-claim audit

| Capability | Baseline classification | Safe statement |
|---|---|---|
| Redis event processing | Partially implemented | Two Redis Stream consumer-group stages exist; recovery and DLQ controls are planned |
| Real-time alerts | Partially implemented | Socket.IO receives Redis alert signals; duplicate/recovery behavior needs correction |
| ML anomaly detection | Partially implemented | Isolation Forest inference is implemented on mapped features; mapping and governance are being strengthened |
| O1 integration | Experimental simulation | The generator emits O1-like PM counter snapshots for eight simulated cells |
| A1 policy audit | Experimental simulation | A deterministic proof-of-concept returns fixed rule outcomes from policy risk fields |
| MITRE/FiGHT | Partially implemented | Code-defined mappings enrich known event types; external conformance is not certified |
| OAuth/JWT security | Partially implemented | GitHub OAuth state and JWT verification exist; session/RBAC controls are not production-ready |
| Prometheus observability | Partially implemented | A compatible text metrics endpoint exists; monitoring deployment and SLOs do not |
| Kubernetes readiness | Proposed intent | A starter manifest exists but lacks required production controls |
| CI/CD | Partially implemented | Main-branch container builds are active; comprehensive tests/security gates and deployment are not |

## Change audit entries

### AUDIT-ENTRY-2026-08-18-001 — program initialization

- Refreshed `origin` from the user-specified GitHub repository.
- Observed current `origin/main` at `914c836`, two README commits beyond local main.
- Left local `main` unchanged.
- Created `next-generation-smesh` directly from `origin/main`.
- Added roadmap, architecture, interview, backlog, ADR, PR, and audit documentation in the working tree.
- No feature implementation, secret use, remote push, or remote branch creation was performed.
- Baseline security and correctness findings remain open until separate reviewed changes provide evidence.

### AUDIT-ENTRY-2026-08-19-002 — secure, traceable incident slice

- **Backlog IDs:** NG-SEC-001–005, NG-EVT-001–009, NG-API-001/002,
  NG-QA-001–006, NG-UI-007/012, NG-REP-001.
- **Finding IDs:** AUD-001–005, AUD-008–013, AUD-018/019/021/025/027,
  AUD-032–035.
- **ADR:** ADR-0001.
- **Baseline commit:** `914c836`.
- **Change commit/PR:** `35d2dd0` (`feat: establish traceable incident pipeline`); not pushed.
- **Pre-change behavior:** Events had no stable lineage or schemas; failures were
  acknowledged or stranded; materialized writes were non-atomic; alerts used
  replica-local IDs; browser JWTs appeared in URLs and localStorage; alert order,
  attacker scores, realtime delivery, lint, and bundle size had known defects.
- **Post-change behavior:** Three versioned contracts and deterministic causal
  lineage span signal, anomaly, alert, API, and investigation UI. Redis consumers
  use unique identities, stale-message recovery, bounded retries, DLQs, event-keyed
  dedupe, and atomic derived writes. Browser sessions use HttpOnly cookies. The UI
  displays evidence IDs, simulation provenance, model/rule versions, and a score
  waterfall. Alert retrieval is chronological with an explicit legacy fallback.
- **Security/data review:** `.token` and the compiled `.exe` were removed from the
  Git index but preserved locally and ignored. No secret value was read, printed,
  copied, or used. Repository history still contains the credential and requires
  revocation plus an explicitly authorized history purge. Docker contexts now
  exclude environment variants, tokens, and binaries; runtime containers use
  non-root users where supported by this change.
- **Failure and recovery review:** Redis Lua scripts make publish/materialization/
  dedupe/ack one server-side boundary. Failed messages remain pending before the
  retry limit and transfer atomically to a DLQ after exhaustion. The scripts target
  the current single Redis instance and are not Redis Cluster hash-slot designs.
- **Commands/tests executed:** `python -m unittest discover -s tests -v` for both
  Python services; `go test ./...`; gateway Jest with `--runInBand`; frontend
  ESLint; Vite production build; `python scripts/validate_contracts.py`.
- **Observed results:** 9 Python tests, 5 Go tests, and 13 gateway tests passed.
  Frontend lint reported zero errors and one Fast Refresh warning. Production build
  transformed 2,549 modules; largest JS chunk was charting at 372.79 kB, replacing
  the baseline 710.75 kB monolith and removing the size warning.
- **Artifacts:** Event schemas, ADR-0001, stream recovery runbook, CI gates, API
  adapters/tests, secure browser session flow, explainable investigation UI.
- **Rollback:** Code rollback is consumer-compatible because new consumers accept
  legacy messages. Roll back in reverse deployment order and preserve streams,
  DLQs, and dedupe keys. Destructive rollback was not executed.
- **Documentation updated:** Architecture/contracts, ADR, runbook, audit register,
  README/deployment corrections, PR template, roadmap/backlog status.
- **Residual risk:** Redis-backed crash/reclaim integration tests, durable incident
  storage, RBAC, distributed OAuth state, ML leakage/encoder correction, credential
  revocation/history purge, and production deployment controls remain open.
- **Local-only artifact:** `docs/next-generation/INTERVIEW_PLAYBOOK.md` is ignored
  by Git and excluded from all commits at the user's instruction.

### AUDIT-ENTRY-2026-08-19-003 — observable-only ML artifact v2

- **Backlog IDs:** NG-ML-001/002/004/005/007, NG-QA-003/008.
- **Finding IDs:** AUD-014–017, AUD-029/030/032.
- **Baseline commit:** `4563469`.
- **Change commit/PR:** `7451753` (`feat(ml): version leakage-free model artifacts`); not pushed.
- **Pre-change behavior:** Training and test categorical encoders were independently
  fitted, live categories used unrelated hard-coded integers, multiple features
  directly inspected the simulator's `event_type`, and evaluation/live scores
  used different normalization formulas. Model/scaler/feature files had no
  required version manifest or input hashes.
- **Post-change behavior:** Training creates deterministic category maps and reuses
  them for test/live inference; unseen categories are `-1`. ML features depend on
  observable fields only. A saved calibration maps the Isolation Forest decision
  boundary to `0.5` consistently in evaluation/live inference and is explicitly
  non-probabilistic. Loading requires a complete versioned artifact set. Metadata
  records seed, parameters, features, calibration, dataset hashes, and metrics.
- **Data review:** Downloaded KDDTrain+/KDDTest+ files are ignored and verified
  against recorded SHA-256 values. The source is a third-party mirror; integrity
  does not establish provenance or licensing approval. No production data was
  downloaded or used.
- **Leakage review:** `event_type` remains available to the deterministic rules
  stage but is absent from `FEATURE_MAPPING` and categorical inference. A regression
  test relabels an otherwise identical event and asserts identical vectors.
- **Commands/tests executed:** Pinned dependencies installed in ignored `.venv`;
  16 anomaly-detector unit tests; clean `python model.py` training; artifact load
  and live score smoke test.
- **Observed training evidence:** 125,973 train rows, 22,544 test rows, 67,343
  normal fitting rows, 21 features, accuracy `0.8357`, ROC AUC `0.9471`, attack
  precision `0.9145`, attack recall `0.7849`. A sample observable event loaded the
  saved artifact and scored `0.1728`, non-anomalous.
- **Claim boundary:** Metrics apply only to the named NSL-KDD split. They are not
  evidence of accuracy on modern enterprise, SCTP, 5G, or O-RAN traffic. The score
  is not an attack probability.
- **Artifacts:** `iforest-nsl-kdd-v2`, `nsl-kdd-observable-v2`, dataset checksum
  enforcement, v2 model card, pinned direct dependencies, tests, and CI install.
- **Rollback:** Restore the prior service image and leave streams intact. The Go
  consumer accepts both legacy and v1 anomaly messages. Do not combine v1 model
  files with the v2 scaler/maps/calibration.
- **Residual risk:** Windowed feature semantics, telecom evaluation, drift,
  threshold calibration, artifact registry/approval, complete dependency hash
  locking, and runtime model-volume behavior remain open.

### AUDIT-ENTRY-2026-10-02-004 — durable control-plane foundation

- **Backlog/finding IDs:** AUD-031, AUD-036–038.
- **ADR:** ADR-0002.
- **Baseline:** `468e215` on `next-generation-smesh`.
- **Change branch:** `refactor/durable-core-phase-1`; this work was not performed
  on `main`.
- **Pre-change behavior:** Redis Streams coordinated detection and scoring while
  bounded Redis structures held most queryable evidence. No durable incident,
  feedback, or notification history existed. The repository exposed a metrics
  endpoint but did not deploy a Prometheus scraper.
- **Post-change behavior:** A side-by-side Python control plane strictly accepts
  measured connection observations into PostgreSQL, creates a processing job in
  the same transaction, leases jobs to workers, and persists versioned findings,
  incident links, feedback history, and outbox events. A first transparent
  detector counts distinct destination ports inside a 60-second event-time
  window. An isolated Compose stack deploys PostgreSQL, migrations, API, worker,
  and Prometheus.
- **Security/data review:** Collector ingestion requires a constant-time checked
  bearer secret with no code default. Secrets are supplied through ignored local
  configuration. Unknown ingress fields, invalid addresses/ports, negative
  counters, and timezone-free timestamps are rejected. Containers run under an
  unprivileged numeric user. No existing secret file or value was read.
- **Failure/recovery review:** Claims use `FOR UPDATE SKIP LOCKED`, bounded attempts,
  expiring leases, ownership checks, exponential retry delay, and terminal failed
  state. Finding, incident link, and outbox writes are idempotent under database
  uniqueness constraints. Live killed-worker and database-interruption tests are
  pending because the local Docker daemon was unavailable.
- **Verification performed:** 15 pytest tests passed on local Python 3.10;
  production/CI is configured for Python 3.12. Four JSON contracts passed the
  repository validator. Alembic generated complete transactional PostgreSQL DDL
  for revision `0001_durable_core`. The refactor Compose configuration parsed
  successfully. `git diff --check` reported no content error (only Windows line
  ending notices during inspection).
- **Verification boundary:** Static migration generation is not a live migration,
  and unit tests are not PostgreSQL recovery evidence. Container build, migration
  upgrade/downgrade, duplicate-ingestion concurrency, worker-kill recovery,
  Prometheus target health, backup, and restore remain unverified.
- **Rollback:** Stop `docker-compose.refactor.yml`. The existing Compose pipeline
  and Redis data are unchanged. No production traffic is routed to the new API.
- **Documentation:** Service runbook, ADR-0002, architecture target, contract
  catalog, and this audit record were updated in the same branch.
- **Residual risk:** The legacy anomaly-feature mismatch, identity/UI migration,
  outbox delivery API, analyst feedback API, full dependency hash locking, and
  live PostgreSQL operations remain future branches. Late observations do not
  yet trigger re-evaluation of already-completed later event-time windows.

### AUDIT-ENTRY-2026-10-02-005 — worker lease fencing

- **Finding:** The first implementation compared only the worker ID when
  completing a job. Compose assigns the same ID to replicas, so a delayed worker
  could appear to own a job after another replica reclaimed its expired lease.
- **Change branch:** `refactor/worker-lease-fencing`, based on the phase-one
  durable control plane branch.
- **Correction:** Each claim now receives a UUID fencing token. Completion and
  failure verify both worker ID and token; stale work rolls back instead of
  updating the current attempt. The correction uses a forward Alembic migration
  so databases already initialized at revision 0001 can upgrade safely.
- **Contract correction:** The first audit pass found that the `conn.log` source
  contract's 16-character protocol limit rejected Zeek's documented
  `unknown_transport` value. The API and JSON Schema now allow up to 32
  characters, with a forward widening migration. A parity test compares the
  JSON Schema fields and protocol constraint to the runtime Pydantic model.
- **Secret scope:** The collector token is now configured only in the API
  container. Migration and worker settings allow it to be absent and those
  processes never receive the API credential.
- **Metrics correction:** Worker backlog now counts reclaimable expired leases
  as eligible, while excluding jobs that exhausted their attempt limit.
- **Worker error-path correction:** A source review caught one stale variable
  reference after changing processing to accept a claim object. Logging now uses
  the claim's job ID, and a regression test exercises the exception path.
- **Verification:** A regression test confirms that a stale token cannot fail
  the current attempt. PostgreSQL claim/reclaim race verification remains part
  of the Docker integration pass. CI now runs these integration checks against
  the isolated Compose PostgreSQL service and stops that service afterward.
  Local static verification passed 19 tests, skipped the two PostgreSQL tests
  without a configured database, validated four event contracts, parsed the
  Compose and CI YAML, and generated the complete three-revision Alembic SQL.
- **Local Docker result:** Docker Engine 28.4.0 responded to `docker info`, but
  image export reported an existing image tag and subsequent image inventory
  and `docker run` calls failed with a containerd content-store I/O error. No
  integration container reached startup, so the two PostgreSQL tests remain
  unverified locally; no Docker prune or image removal was attempted.

## Template for future audit entries

```markdown
### AUDIT-ENTRY-YYYY-MM-DD-NNN — short title

- **Backlog IDs:**
- **Finding IDs:**
- **ADR:**
- **Baseline commit:**
- **Change commit/PR:**
- **Pre-change behavior:**
- **Post-change behavior:**
- **Security/data review:**
- **Failure and recovery review:**
- **Commands/tests executed:**
- **Observed results:**
- **Artifacts:**
- **Rollback procedure tested:**
- **Documentation updated:**
- **Residual risk and owner:**
```

## Finding closure template

A finding may be marked Closed only after adding:

```markdown
- **Closure date:**
- **Fix commit/PR:**
- **Acceptance criteria:**
- **Evidence:**
- **Regression test:**
- **Operational verification:**
- **Reviewer:**
- **Residual risk:**
```

## Audit review cadence

- Review Critical and High findings before every milestone release.
- Review Medium findings at least once per milestone.
- Re-run repository, dependency, container, contract, and documentation checks in CI.
- Revisit accepted risks on their recorded date or after relevant architecture changes.
- Publish a release evidence index linking commits, images, schemas, model artifacts, test reports, runbooks, and rollback results.
