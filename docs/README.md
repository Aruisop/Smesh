# SentinelMesh documentation map

This directory explains SentinelMesh at four levels: what exists, why it exists, what should change, and how to communicate it accurately.

## Start here

| Goal | Document |
|---|---|
| Understand the system end to end | [Current and target architecture](next-generation/ARCHITECTURE.md) |
| Plan the modernization work | [Next-generation roadmap](next-generation/ROADMAP.md) |
| Select features and UI improvements | [Feature backlog](next-generation/FEATURE_BACKLOG.md) |
| Review findings and verification evidence | [Audit log](governance/AUDIT_LOG.md) |
| Record an architectural decision | [ADR template](adr/0000-template.md) |
| Understand stream failure and recovery | [Stream recovery runbook](runbooks/stream-recovery.md) |
| Review the first accepted decision | [Versioned events and atomic delivery](adr/0001-versioned-events-and-atomic-stream-delivery.md) |
| Review model purpose, evidence, and limits | [Isolation Forest v2 model card](models/isolation-forest-v2.md) |

## Evidence hierarchy

When two descriptions disagree, use this order of authority:

1. Executed tests and observed runtime behavior.
2. Source code and deployment configuration.
3. Accepted Architecture Decision Records (ADRs).
4. Architecture and operating documentation.
5. Presentation notes and product language.

Presentation language must never overrule the implementation.

## Capability labels

Every roadmap and design document should use one of these labels:

- **Implemented** — present in code and verified.
- **Partially implemented** — present, but with a documented limitation.
- **Proposed** — approved direction with no completed implementation.
- **Experimental** — deliberately exploratory and not a committed interface.
- **Retired** — no longer supported.

## Documentation rules

- Explain the problem before naming a technology.
- State the trade-off, not only the benefit.
- Separate simulated data from real integrations.
- Do not describe a score as a probability unless it is calibrated as one.
- Do not call a control compliant without test evidence and an identified standard version.
- Link claims to source files, tests, ADRs, dashboards, or audit entries.
- Update the audit log and relevant diagrams in the same pull request as behavior changes.
- Include failure behavior, rollback, and observability in each design.

## Suggested reading order for a new engineer

1. Read the four-plane mental model in the architecture guide.
2. Trace one event through the current-state architecture.
3. Read ADR-0001 and calculate one threat score by hand.
4. Review the Redis delivery and recovery runbook.
5. Read the baseline audit findings and current delivery snapshot.
6. Study the target-state changes phase by phase.
7. Explain the system without reading the repository, then verify every claim against evidence.
