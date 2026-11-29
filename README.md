# SentinelMesh — AI-Powered Network & O-RAN Security Platform

<div align="center">

**Real-time network threat detection, MITRE ATT&CK and FiGHT classification, and Zero-Trust O-RAN policy auditing in one SOC platform.**

[![Node.js](https://img.shields.io/badge/Node.js-18%2B-green?style=flat-square&logo=node.js)](https://nodejs.org/)
[![Go](https://img.shields.io/badge/Go-1.21%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python)](https://python.org/)
[![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react)](https://react.dev/)
[![Redis](https://img.shields.io/badge/Redis-Streams-DC382D?style=flat-square&logo=redis)](https://redis.io/)
[![Socket.IO](https://img.shields.io/badge/Socket.IO-4.x-010101?style=flat-square&logo=socket.io)](https://socket.io/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker)](https://docs.docker.com/compose/)
[![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

[Overview](#overview) ·
[Capabilities](#core-capabilities) ·
[Architecture](#architecture) ·
[Engineering Decisions](#engineering-decisions) ·
[Quick Start](#quick-start) ·
[API](#api-reference)

</div>

---

## Overview

SentinelMesh is a polyglot, event-driven security-monitoring platform for conventional enterprise networks and modeled Open RAN environments.

It processes live telemetry through independently deployable microservices, detects anomalous behavior using an Isolation Forest model, applies domain-aware threat rules, maps detections to MITRE ATT&CK and FiGHT, and streams the resulting alerts to a React-based SOC dashboard.

The project addresses a practical security-engineering question:

> How can a SOC team investigate conventional network attacks and telecom-specific O-RAN threats through one explainable, real-time workflow?

SentinelMesh combines:

- machine-learning-based anomaly detection;
- deterministic threat classification and scoring;
- Redis Streams-based asynchronous processing;
- real-time Socket.IO alert delivery;
- MITRE ATT&CK and FiGHT threat mapping;
- O1 performance monitoring and A1 policy auditing;
- GitHub OAuth 2.0 and JWT-based authentication;
- structured logging, health checks, and operational metrics.

> [!IMPORTANT]
> SentinelMesh is a research and demonstration platform. Its O-RAN infrastructure, telemetry, attack scenarios, and policy checks are simulated. It is not a production IDS and does not certify compliance with any telecom or security standard.

---

## Core capabilities

| Capability | Implementation |
| --- | --- |
| Network anomaly detection | Isolation Forest inference over engineered traffic features |
| Threat classification | Go-based domain rules mapped to MITRE ATT&CK and FiGHT |
| Real-time processing | Redis Streams consumer groups and Redis Pub/Sub |
| Live SOC alerts | Socket.IO events pushed to connected dashboards |
| O-RAN monitoring | Simulated O1 PM counters, cell health, and network-slice state |
| A1 policy auditing | Zero-Trust-inspired validation of modeled O-RAN policies |
| Security posture | Aggregated 0–100 risk score across six modeled compliance areas |
| Authentication | GitHub OAuth 2.0, JWT sessions, and API rate limiting |
| Observability | Pino structured logs, health endpoints, and Prometheus-compatible metrics |
| Deployment | Docker Compose locally and Railway-hosted microservices |

---

## Platform interface

### Interactive SOC dashboard

<img width="100%" alt="SentinelMesh SOC dashboard showing live security statistics and threat alerts" src="https://github.com/user-attachments/assets/86ef13f3-6654-4077-af2e-8cfe5d5b3b6e" />

The dashboard provides a unified investigation workspace for network and O-RAN events, including:

- live threat and severity statistics;
- attack-origin topology;
- network-traffic analytics;
- MITRE ATT&CK and FiGHT context;
- O-RAN cell and slice monitoring;
- A1 policy-audit findings;
- service-health indicators;
- detailed alert-investigation panels.

<details>
<summary><strong>View additional platform screenshots</strong></summary>

### Threat topology

<img width="100%" alt="Network threat topology showing attack origins" src="https://github.com/user-attachments/assets/68987c50-2f1b-4fa1-bb48-ff24abbc90bb" />

### Security analytics

<img width="100%" alt="SentinelMesh security analytics dashboard" src="https://github.com/user-attachments/assets/5c627838-92c0-459f-a9dc-d2af740ac035" />

### MITRE ATT&CK and FiGHT mapping

<img width="100%" alt="MITRE ATT&CK and FiGHT threat-mapping interface" src="https://github.com/user-attachments/assets/8ae1f80c-909f-40d1-8fb1-0c5cc71f91be" />

### Zero-Trust O-RAN policy audit

<img width="100%" alt="O-RAN A1 Zero-Trust policy-audit rules" src="https://github.com/user-attachments/assets/e5a63efc-6856-427c-8b21-5ddc43271836" />

### GitHub OAuth authentication

<img width="100%" alt="SentinelMesh GitHub OAuth authentication portal" src="https://github.com/user-attachments/assets/2db4d4cd-a6d5-4854-8fbd-a542e7e96e0e" />

</details>

---

## Architecture

SentinelMesh uses an event-driven microservices architecture that separates data generation, machine-learning inference, threat classification, API delivery, authentication, and presentation.

### Deployed microservices architecture

<img width="1917" height="792" alt="SentinelMesh deployed microservices architecture" src="https://github.com/user-attachments/assets/c93cbf4e-6d67-4159-babc-bad9273f5655" />

Each service has a focused responsibility and communicates through Redis. This reduces direct service-to-service coupling and allows components to be developed, deployed, tested, and scaled independently.

### Logical service architecture

```mermaid
graph TD
    classDef frontend fill:#3b82f6,stroke:#1e40af,stroke-width:2px,color:#fff
    classDef backend fill:#10b981,stroke:#047857,stroke-width:2px,color:#fff
    classDef data fill:#ef4444,stroke:#b91c1c,stroke-width:2px,color:#fff
    classDef external fill:#8b5cf6,stroke:#5b21b6,stroke-width:2px,color:#fff

    Analyst((SOC Analyst)):::external
    GitHub[GitHub OAuth]:::external

    subgraph Frontend["Frontend Layer"]
        Dashboard[React 18 + Vite<br/>SOC Dashboard]:::frontend
    end

    subgraph Services["Backend Microservices"]
        Gateway[API Gateway<br/>Node.js + Express + Socket.IO]:::backend
        Engine[Threat Engine<br/>Go]:::backend
        Detector[Anomaly Detector<br/>Python + scikit-learn]:::backend
        Generator[Telemetry Generator<br/>Python]:::backend
    end

    subgraph Messaging["Messaging and State Layer"]
        Redis[(Redis<br/>Streams + Pub/Sub + Sorted Sets)]:::data
    end

    Analyst <-->|HTTPS and WebSocket| Dashboard
    Dashboard <-->|REST API and Socket.IO| Gateway
    Dashboard -.->|OAuth login| GitHub
    Gateway -.->|Token verification| GitHub

    Generator -->|Raw events<br/>network_logs| Redis
    Redis -->|Consumer group| Detector
    Detector -->|Scored events<br/>anomaly_results| Redis
    Redis -->|Consumer group| Engine
    Engine -->|Alerts and threat scores| Redis
    Redis <-->|Queries and live events| Gateway
```

### Service responsibilities

| Service | Technology | Responsibility |
| --- | --- | --- |
| SOC dashboard | React 18 and Vite | Displays alerts, analytics, topology, O-RAN telemetry, and audit findings |
| API gateway | Node.js, Express, and Socket.IO | Exposes REST APIs, verifies sessions, aggregates data, and broadcasts live events |
| Telemetry generator | Python | Generates modeled enterprise-network and O-RAN events |
| Anomaly detector | Python and scikit-learn | Performs feature mapping and Isolation Forest inference |
| Threat engine | Go | Applies domain rules, classifies events, maps techniques, and calculates final scores |
| Redis | Streams, Pub/Sub, hashes, and sorted sets | Connects services and stores operational security state |
| GitHub OAuth | OAuth 2.0 | Provides authenticated access to the dashboard and protected APIs |

### Event-driven processing pipeline

```mermaid
sequenceDiagram
    participant Generator as Telemetry Generator
    participant Redis as Redis
    participant Detector as Anomaly Detector
    participant Engine as Threat Engine
    participant API as API Gateway
    participant UI as SOC Dashboard

    Generator->>Redis: Write raw event to network_logs
    Redis-->>Detector: Read event through consumer group
    Detector->>Detector: Engineer features
    Detector->>Detector: Run Isolation Forest inference
    Detector->>Redis: Write result to anomaly_results
    Redis-->>Engine: Read scored event
    Engine->>Engine: Apply domain rules
    Engine->>Engine: Map MITRE technique and calculate score
    Engine->>Redis: Store alert in alerts_by_score
    Engine->>Redis: Publish sentinel:events notification
    Redis-->>API: Deliver live event
    API-->>UI: Emit threat:new through Socket.IO
    UI->>UI: Update dashboard and investigation view
```

### End-to-end event flow

1. The telemetry generator produces a modeled network or O-RAN security event.
2. The event is appended to the Redis `network_logs` stream.
3. The anomaly detector consumes the event through a Redis consumer group.
4. The event is converted into the feature representation expected by the Isolation Forest model.
5. The detector calculates an anomaly result and writes it to `anomaly_results`.
6. The Go threat engine consumes the scored event.
7. Domain rules determine the threat category, severity, MITRE mapping, and final score.
8. Redis stores the alert in the `alerts_by_score` sorted set.
9. A `sentinel:events` Pub/Sub notification informs the API gateway.
10. The API gateway emits a `threat:new` Socket.IO event to connected dashboards.
11. The React dashboard updates without requiring a page refresh.

### O-RAN security integration model

```mermaid
flowchart LR
    subgraph RAN["Modeled 5G and O-RAN Infrastructure"]
        gNB[gNodeB and Cell Telemetry]
        AMF[Core AMF Signaling]
        RIC[Non-RT RIC and rApp Policies]
    end

    subgraph Security["SentinelMesh Security Domain"]
        O1[O1 PM Health Monitor]
        ML[Volumetric Threat Detection]
        A1[A1 Zero-Trust Policy Auditor]
    end

    Dashboard[SOC Dashboard]

    gNB -.->|Performance counters| O1
    AMF -.->|NAS and RRC events| ML
    RIC -.->|Intent-based policies| A1
    A1 -.->|Audit result| RIC

    O1 --> Dashboard
    ML --> Dashboard
    A1 --> Dashboard
```

---

## Engineering decisions

The architecture intentionally combines machine learning, deterministic rules, and event-driven processing instead of relying on a single detection mechanism.

| Decision | Rationale | Tradeoff |
| --- | --- | --- |
| Isolation Forest for anomaly detection | Identifies unusual behavior without requiring every attack type to be labeled beforehand | Requires representative feature distributions and threshold calibration |
| Go for threat scoring | Provides a lightweight, strongly typed service for rule evaluation and scoring | Introduces another language into the deployment stack |
| Python for ML processing | Provides direct access to scikit-learn and feature-engineering libraries | Python inference may need optimization at very high throughput |
| Node.js for the API gateway | Fits I/O-heavy REST, OAuth, Redis, and WebSocket workloads | CPU-heavy processing must remain outside the gateway |
| Redis Streams for event processing | Supports asynchronous consumers, consumer groups, and service decoupling | Redis is an operational dependency and must be monitored carefully |
| Redis Pub/Sub for notifications | Provides low-latency delivery of newly generated alerts | Pub/Sub alone does not provide durable delivery |
| Streams and Pub/Sub together | Streams provide durable processing while Pub/Sub provides immediate UI notification | Requires clearly separating durable events from transient notifications |
| Hybrid ML and rule engine | ML detects unusual behavior while rules provide explainable classifications | Rules must be maintained as the threat model evolves |
| Separate O-RAN workspace | Keeps telecom-specific context visible without mixing it into generic network views | Adds frontend and domain-model complexity |
| Simulated telemetry | Makes security scenarios reproducible without requiring physical RAN infrastructure | Results cannot be treated as validation against a production telecom network |

### Why the hybrid detection pipeline matters

The Isolation Forest answers:

> Does this event look statistically unusual?

The Go threat engine answers:

> What known threat behavior does it resemble, how severe is it, and how should an analyst understand it?

This separation improves explainability. The final alert is not based only on an opaque anomaly score; it also contains domain rules, severity context, and MITRE mappings that an analyst can investigate.

### Why Redis Streams and Pub/Sub are both used

Redis Streams and Pub/Sub solve different problems:

- **Redis Streams** carry events that must be processed reliably by consumer groups.
- **Redis Pub/Sub** broadcasts newly created alerts with minimal latency.
- **Sorted sets** support efficient retrieval of alerts ordered by threat score.
- **Hashes and lists** maintain operational statistics and recent-event state.
- **Socket.IO** carries the final real-time notification from the API gateway to the browser.

---

## Security coverage

### Enterprise network security

- Isolation Forest anomaly detection over engineered network features
- live alert delivery through Socket.IO
- attack-origin topology and traffic visualization
- TCP, UDP, ICMP, and DNS distribution analysis
- protocol and destination-port context
- severity-based threat prioritization
- investigation views containing network and MITRE context

### O-RAN security assurance

- five modeled telecom attack categories;
- O1-style performance and health counters;
- A1 policy validation;
- gNodeB cell-health monitoring;
- network-slice status tracking;
- telecom-specific FiGHT mappings;
- an aggregated security-posture score.

### Modeled telecom attack categories

1. Rogue base station
2. Handover hijacking
3. Signaling storm
4. Unauthorized network-slice access
5. IMSI catcher behavior

### O1-style performance counters

The modeled O-RAN telemetry includes:

- physical resource block utilization;
- RRC connection-setup rate;
- handover-success rate;
- RSRP;
- SINR;
- CQI;
- throughput;
- latency.

---

## Threat classification

### MITRE ATT&CK examples

| Technique | Description | Example platform use |
| --- | --- | --- |
| `T1110` | Brute Force | Repeated authentication attempts |
| `T1046` | Network Service Discovery | Port scanning and service enumeration |
| `T1071` | Application Layer Protocol | Suspicious application-protocol traffic |
| `T1498` | Network Denial of Service | Volumetric flooding behavior |

### MITRE FiGHT examples

| Mapping | Modeled threat |
| --- | --- |
| `FGT1583.501` | Rogue base station |
| `FGT1599.001` | Handover hijacking |
| `FGT1498.502` | Signaling denial of service |
| `FGT1562.501` | Network-slice policy bypass |
| `FGT1040.501` | IMSI interception behavior |

Mappings are included for research and demonstration and should be verified against the latest upstream frameworks before operational use.

---

## Technology stack

| Layer | Technology | Role |
| --- | --- | --- |
| Dashboard | React 18, Vite, Recharts, Lucide | Interface and security visualizations |
| API gateway | Node.js, Express, Socket.IO | REST APIs, OAuth integration, and real-time delivery |
| Anomaly detection | Python, scikit-learn, NumPy | Feature transformation and Isolation Forest inference |
| Threat scoring | Go | Rule evaluation, classification, and final scoring |
| Messaging | Redis Streams and consumer groups | Durable asynchronous event processing |
| Live notifications | Redis Pub/Sub and Socket.IO | Low-latency dashboard updates |
| Operational state | Redis hashes, lists, and sorted sets | Statistics, recent traffic, and ranked alerts |
| Authentication | GitHub OAuth 2.0 and JWT | User identity and session management |
| Logging | Pino | Structured JSON logging |
| Metrics | Prometheus-compatible endpoint | Operational monitoring |
| Local infrastructure | Docker Compose | Multi-service orchestration |
| Deployment | Railway | Hosted microservice deployment |

---

## Quick start

The simplest way to run SentinelMesh locally is with Docker Compose.

### Prerequisites

- Docker with the Compose plugin
- a GitHub OAuth application if GitHub login is required
- Node.js 18+, Go 1.21+, and Python 3.11+ only when running services individually

### 1. Clone the repository

```bash
git clone https://github.com/<your-github-username>/sentinelmesh.git
cd sentinelmesh
```

Replace `<your-github-username>` with the repository owner's username.

### 2. Configure the environment

```bash
cp .env.example .env
```

Review the following values:

```env
REDIS_HOST=localhost
REDIS_PORT=6379

JWT_SECRET=replace-with-a-long-random-secret

GITHUB_CLIENT_ID=your-github-client-id
GITHUB_CLIENT_SECRET=your-github-client-secret
GITHUB_CALLBACK_URL=http://localhost:3001/auth/github/callback

FRONTEND_URL=http://localhost:5173
```

When all services run inside Docker Compose, `REDIS_HOST` may need to match the Redis service name defined in `docker-compose.yml`.

Do not commit `.env` or use development secrets in a deployed environment.

### 3. Start the platform

```bash
docker compose -f infra/docker-compose.yml up --build
```

### 4. Access the services

| Service | Local URL |
| --- | --- |
| SOC dashboard | <http://localhost:5173> |
| API gateway | <http://localhost:3001> |
| Health endpoint | <http://localhost:3001/api/health> |
| Metrics endpoint | <http://localhost:3001/api/metrics> |

---

## Run services individually

For service-level development, start Redis first and run each component in a separate terminal from the repository root.

### Redis

```bash
docker run \
  --name sentinelmesh-redis \
  -p 6379:6379 \
  redis:7-alpine
```

### Telemetry generator

```bash
cd services/log-generator
pip install redis
python main.py
```

### Anomaly detector

```bash
cd services/anomaly-detector
pip install redis scikit-learn numpy
python main.py
```

### Threat engine

```bash
cd services/threat-engine
go run main.go
```

### API gateway

```bash
cd services/api-gateway
npm install
node server.js
```

### Dashboard

```bash
cd frontend/dashboard
npm install
npm run dev
```

---

## Repository structure

```text
sentinelmesh/
├── services/
│   ├── log-generator/
│   │   └── main.py            # Network and O-RAN telemetry simulation
│   ├── anomaly-detector/
│   │   └── main.py            # Feature mapping and Isolation Forest inference
│   ├── threat-engine/
│   │   └── main.go            # Threat classification and scoring
│   └── api-gateway/
│       └── server.js          # REST, OAuth, Redis, and Socket.IO delivery
├── frontend/
│   └── dashboard/
│       └── src/
│           ├── components/    # SOC visualization components
│           ├── pages/         # Dashboard, login, and OAuth callback pages
│           └── context/       # Authentication and Socket.IO context
├── infra/
│   └── docker-compose.yml     # Local multi-service orchestration
├── .env.example               # Environment-variable template
└── README.md
```

---

## API reference

### Authentication

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/auth/github` | Start the GitHub OAuth flow |
| `GET` | `/auth/github/callback` | Handle the OAuth callback |
| `POST` | `/auth/demo` | Start a demonstration session without OAuth |
| `GET` | `/auth/verify` | Verify a JWT session |

### Security data

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/stats` | Return aggregated dashboard statistics |
| `GET` | `/api/alerts` | Return alerts ordered by threat score |
| `GET` | `/api/attackers` | Return the highest-volume attacker IP addresses |
| `GET` | `/api/traffic` | Return recent network events |
| `GET` | `/api/anomalies` | Return anomaly-timeline data |
| `GET` | `/api/topology` | Return topology nodes and edges |
| `GET` | `/api/mitre` | Return ATT&CK and FiGHT mappings |

### O-RAN

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/oran/telemetry` | Return O1 PM counters for modeled cells |
| `GET` | `/api/oran/policies` | Return A1 policies and risk scores |
| `POST` | `/api/oran/policies/audit` | Execute policy-validation rules |
| `GET` | `/api/oran/slices` | Return network-slice status |
| `GET` | `/api/oran/posture` | Return the combined security-posture score |

### Operations

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Return service-health information |
| `GET` | `/api/metrics` | Return Prometheus-compatible metrics |

---

## Modeled O-RAN environment

The telemetry generator models eight cells across macro, small-cell, and rural deployments.

### Simulated RAN infrastructure

| Cell | Type | Band | Modeled location |
| --- | --- | --- | --- |
| `gNB-CU-001` | Macro | n78 | Downtown Core, Sector 1 |
| `gNB-CU-002` | Macro | n78 | Downtown Core, Sector 2 |
| `gNB-CU-003` | Macro | n78 | Downtown Core, Sector 3 |
| `gNB-DU-101` | Small cell | n258 | Westfield Mall |
| `gNB-DU-102` | Small cell | n258 | City Stadium |
| `gNB-DU-103` | Small cell | n77 | Central Hospital |
| `gNB-CU-004` | Rural | n41 | Highway A1, Sector 1 |
| `gNB-CU-005` | Rural | n41 | Highway A1, Sector 2 |

### Network slices

| Slice | SST | Purpose |
| --- | --- | --- |
| `SLICE-eMBB-01` | 1 | Enhanced Mobile Broadband |
| `SLICE-URLLC-01` | 2 | Ultra-Reliable Low-Latency Communications |
| `SLICE-mMTC-01` | 3 | Massive Machine-Type Communications |
| `SLICE-EMRG-01` | 5 | Emergency services |

### Telecom threat classifications

| Event | FiGHT mapping | Scenario |
| --- | --- | --- |
| `rogue_basestation` | `FGT1583.501` | A fake gNodeB attempts to impersonate trusted infrastructure |
| `handover_hijack` | `FGT1599.001` | A3-event offsets are manipulated during handover |
| `signaling_storm` | `FGT1498.502` | NAS or RRC traffic floods the AMF |
| `unauthorized_slice_access` | `FGT1562.501` | Traffic crosses an S-NSSAI policy boundary |
| `imsi_catcher` | `FGT1040.501` | A downgrade attempt seeks to expose subscriber identity data |

---

## Policy-audit references

The modeled A1 policy-audit rules are informed by:

- **O-RAN security requirements and O-RAN WG11 guidance** for Zero-Trust requirements and threat modeling;
- **3GPP TS 33.501** for 5G System security architecture and procedures;
- **3GPP TS 33.813** for network-slice security considerations;
- **NIST SP 800-187** as supporting telecom-security guidance.

These references guide the modeled checks. SentinelMesh does not claim or certify formal compliance with any standard.

---

## Authentication and API security

SentinelMesh includes:

- GitHub OAuth 2.0 login;
- JWT-based sessions;
- protected API routes;
- token-verification endpoints;
- request-rate limiting;
- environment-based secret configuration;
- separate unauthenticated health and metrics endpoints.

For a production deployment, additional controls should include:

- HTTPS across every service boundary;
- secret-manager integration;
- short-lived access tokens;
- token rotation and revocation;
- role-based access control;
- Redis authentication and TLS;
- service-to-service authentication;
- restrictive CORS and Content Security Policy configuration.

---

## Observability

The platform exposes operational information through:

- structured Pino JSON logs;
- request and correlation context;
- service-health endpoints;
- Prometheus-compatible metrics;
- dashboard service-health indicators;
- Redis consumer and processing state.

Useful production metrics would include:

- events processed per second;
- stream-consumer lag;
- anomaly-inference latency;
- threat-scoring latency;
- WebSocket connection count;
- alert counts by severity and classification;
- failed authentication attempts;
- Redis memory and connection utilization.

---

## Limitations

SentinelMesh intentionally focuses on architecture and security-workflow demonstration.

Current limitations include:

- O-RAN infrastructure and attacks are simulated;
- detections are not validated against production telecom traffic;
- Isolation Forest thresholds require environment-specific calibration;
- Redis is used for both messaging and operational state;
- threat mappings must be reviewed as ATT&CK and FiGHT evolve;
- policy auditing demonstrates rule evaluation but does not provide formal compliance certification;
- horizontal scaling, failover, and multi-region behavior require additional production validation.

These constraints are documented so that experimental results are not confused with production-security guarantees.

---

## Development

### Python tests

```bash
cd services/anomaly-detector
pytest tests/
```

### Frontend linting

```bash
cd frontend/dashboard
npm run lint
```

### Recommended validation workflow

```bash
# Start infrastructure
docker compose -f infra/docker-compose.yml up --build

# Verify API health
curl http://localhost:3001/api/health

# Verify metrics
curl http://localhost:3001/api/metrics
```

---

## Key interview talking points

This project demonstrates experience with:

- designing an event-driven microservices architecture;
- selecting languages based on service responsibilities;
- combining unsupervised ML with explainable domain rules;
- implementing Redis Streams consumer groups;
- separating durable processing from real-time notifications;
- building REST and WebSocket communication paths;
- designing an end-to-end security-event pipeline;
- modeling telecom and O-RAN security scenarios;
- applying MITRE ATT&CK and FiGHT mappings;
- implementing OAuth and JWT authentication;
- designing operational health and metrics endpoints;
- documenting architectural limitations and production tradeoffs.

A concise explanation of the project is:

> SentinelMesh is an event-driven security platform that combines Python-based Isolation Forest anomaly detection with a Go rule engine. Raw network and O-RAN events move through Redis Streams, are enriched with severity and MITRE context, and are pushed through a Node.js API gateway to a real-time React SOC dashboard. The project also models O1 telemetry, A1 policy auditing, gNodeB health, and network-slice security.

---

## License

SentinelMesh is available under the [MIT License](LICENSE).
