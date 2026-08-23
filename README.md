# SentinelMesh

<div align="center">

**Real-time network threat detection and O-RAN security monitoring in one SOC dashboard.**

[![Node.js](https://img.shields.io/badge/Node.js-18%2B-green?style=flat-square\&logo=node.js)](https://nodejs.org/)
[![Go](https://img.shields.io/badge/Go-1.21%2B-00ADD8?style=flat-square\&logo=go)](https://go.dev/)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square\&logo=python)](https://python.org/)
[![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square\&logo=react)](https://react.dev/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square\&logo=docker)](https://docs.docker.com/compose/)
[![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

[Overview](#overview) · [Architecture](#architecture) · [Quick start](#quick-start) · [API](#api-reference)

</div>

## Overview

SentinelMesh is a security monitoring platform for conventional network traffic and modeled Open RAN environments. It processes live telemetry through a small set of purpose-built services, scores suspicious activity, maps detections to MITRE ATT&CK and FiGHT, and streams the results to a React dashboard.

The project explores a practical question: what would a shared security workflow look like if a SOC team needed to investigate both enterprise network events and telecom-specific threats?

SentinelMesh brings that workflow into one place:

* an Isolation Forest service finds unusual traffic patterns;
* a Go service applies domain rules and calculates the final threat score;
* Redis Streams carries events between services;
* Socket.IO sends new detections to the dashboard as they arrive;
* the O-RAN view tracks cell health, network slices, A1 policies, and simulated O1 performance counters.

> [!NOTE]
> SentinelMesh is a research and demonstration platform. Its O-RAN infrastructure, telemetry, and attack scenarios are simulated. It is not a production IDS or a substitute for validated telecom security controls.

## Interface

### SOC dashboard

<img width="100%" alt="SentinelMesh SOC dashboard showing security statistics and live alerts" src="https://github.com/user-attachments/assets/86ef13f3-6654-4077-af2e-8cfe5d5b3b6e" />

<details>
<summary><strong>More screenshots</strong></summary>

### Threat topology

<img width="100%" alt="Network threat topology view" src="https://github.com/user-attachments/assets/68987c50-2f1b-4fa1-bb48-ff24abbc90bb" />

### Security analytics

<img width="100%" alt="Security analytics view" src="https://github.com/user-attachments/assets/5c627838-92c0-459f-a9dc-d2af740ac035" />

### MITRE mapping

<img width="100%" alt="MITRE ATT&CK and FiGHT mapping view" src="https://github.com/user-attachments/assets/8ae1f80c-909f-40d1-8fb1-0c5cc71f91be" />

### O-RAN policy audit

<img width="100%" alt="O-RAN A1 policy audit rules" src="https://github.com/user-attachments/assets/e5a63efc-6856-427c-8b21-5ddc43271836" />

### GitHub OAuth login

<img width="100%" alt="SentinelMesh GitHub OAuth login page" src="https://github.com/user-attachments/assets/2db4d4cd-a6d5-4854-8fbd-a542e7e96e0e" />

### Railway deployment

<img width="100%" alt="SentinelMesh microservices deployed on Railway" src="https://github.com/user-attachments/assets/c93cbf4e-6d67-4159-babc-bad9273f5655" />

</details>

## What it covers

| Area             | Implementation                                                              |
| ---------------- | --------------------------------------------------------------------------- |
| Detection        | Isolation Forest inference over engineered network features                 |
| Classification   | Network and telecom threat rules mapped to MITRE ATT&CK and FiGHT           |
| O-RAN monitoring | A1 policy audits, O1 PM telemetry, cell health, and network slice status    |
| Event delivery   | Redis Streams for service communication and Socket.IO for dashboard updates |
| Authentication   | GitHub OAuth 2.0, JWT sessions, and API rate limiting                       |
| Operations       | Structured Pino logs, health checks, and Prometheus-compatible metrics      |

## Architecture

SentinelMesh separates event generation, anomaly detection, threat scoring, API delivery, and presentation. Each service can be changed or tested without folding the full pipeline into one runtime.

```mermaid
flowchart TD
    Analyst([SOC analyst]) -->|HTTPS and WebSocket| UI[React dashboard]
    UI <-->|REST and Socket.IO| API[Node.js API gateway]
    UI -.->|OAuth| GitHub[GitHub]
    API -.->|Token verification| GitHub

    Generator[Python telemetry generator] -->|network_logs| Redis[(Redis Streams)]
    Redis --> Detector[Python anomaly detector]
    Detector -->|anomaly_results| Redis
    Redis --> Engine[Go threat engine]
    Engine -->|scored alerts| Redis
    Redis <--> API
```

### Event flow

1. The telemetry generator writes a raw event to the `network_logs` stream.
2. The anomaly detector converts the event into model features and runs Isolation Forest inference.
3. It writes the result to `anomaly_results`.
4. The threat engine applies network and O-RAN rules, maps the event to a known technique, and calculates a score.
5. Redis stores the alert and publishes a new event.
6. The API gateway forwards the event to connected dashboards through Socket.IO.

## Technical scope

### Network security

* Isolation Forest anomaly detection over network traffic features
* live alerts delivered through Socket.IO
* attack-origin topology and traffic visualizations
* TCP, UDP, ICMP, and DNS distribution analysis
* protocol and destination-port context for investigations

### O-RAN security

* five simulated telecom attack classes: rogue gNB, handover hijack, signaling storm, unauthorized slice access, and IMSI catcher
* O1-style counters for PRB utilization, RRC setup rate, handover success, RSRP, SINR, CQI, throughput, and latency
* A1 policy checks informed by O-RAN, 3GPP, and NIST guidance
* cell health across eight simulated gNodeB cells
* status tracking for eMBB, URLLC, mMTC, and emergency network slices

### Dashboard

* live statistics and severity breakdowns
* threat heatmap and attacker topology
* service health monitoring
* alert investigation with network, O-RAN, and MITRE context
* separate overview and O-RAN workspaces

## Technology

| Layer                | Technology                          | Role                                           |
| -------------------- | ----------------------------------- | ---------------------------------------------- |
| Dashboard            | React 18, Vite, Recharts, Lucide    | User interface and visualizations              |
| API gateway          | Node.js, Express, Socket.IO         | REST endpoints and live events                 |
| Detection            | Python, scikit-learn                | Feature mapping and Isolation Forest inference |
| Threat scoring       | Go                                  | Domain rules, classification, and scoring      |
| Messaging and state  | Redis Streams, Pub/Sub, sorted sets | Event transport and operational state          |
| Authentication       | GitHub OAuth 2.0, JWT               | User identity and sessions                     |
| Observability        | Pino, Prometheus-compatible metrics | Structured logs, health checks, and metrics    |
| Local infrastructure | Docker Compose                      | Multi-service orchestration                    |

## Quick start

The simplest way to run SentinelMesh is with Docker Compose.

### Prerequisites

* Docker with the Compose plugin
* a GitHub OAuth app if you want to use GitHub login

### 1. Clone the repository

```bash
git clone https://github.com/yourusername/sentinelmesh.git
cd sentinelmesh
```

Replace `yourusername` with the repository owner's GitHub username.

### 2. Configure the environment

```bash
cp .env.example .env
```

At minimum, review these values:

```env
REDIS_HOST=localhost
REDIS_PORT=6379
JWT_SECRET=replace-with-a-long-random-secret
GITHUB_CLIENT_ID=your-github-client-id
GITHUB_CLIENT_SECRET=your-github-client-secret
GITHUB_CALLBACK_URL=http://localhost:3001/auth/github/callback
FRONTEND_URL=http://localhost:5173
```

Do not commit `.env` or use the sample JWT value outside local development.

### 3. Start the services

```bash
docker compose up --build
```

### 4. Open the dashboard

| Service      | Local URL                         |
| ------------ | --------------------------------- |
| Dashboard    | http://localhost:5173             |
| API gateway  | http://localhost:3001             |
| Health check | http://localhost:3001/api/health  |
| Metrics      | http://localhost:3001/api/metrics |

## Run services individually

For service-level development, start Redis first and run each component in its own terminal.

```bash
# Redis
docker run --name sentinelmesh-redis -p 6379:6379 redis:7-alpine

# Telemetry generator
cd services/log-generator
pip install redis
python main.py

# Anomaly detector
cd services/anomaly-detector
pip install redis scikit-learn numpy
python main.py

# Threat engine
cd services/threat-engine
go run main.go

# API gateway
cd services/api-gateway
npm install
node server.js

# Dashboard
cd frontend/dashboard
npm install
npm run dev
```

When you switch services, run each block from the repository root or open a fresh terminal.

## Repository layout

```text
sentinelmesh/
├── services/
│   ├── log-generator/        # Network and O-RAN event simulation
│   ├── anomaly-detector/     # Feature mapping and Isolation Forest inference
│   ├── threat-engine/        # Threat scoring and classification
│   └── api-gateway/          # REST API, OAuth, and WebSocket delivery
├── frontend/
│   └── dashboard/            # React SOC dashboard
├── infra/
│   └── docker-compose.yml    # Local service orchestration
├── .env.example              # Environment variable template
└── README.md
```

## API reference

### Authentication

| Method | Endpoint                | Purpose                            |
| ------ | ----------------------- | ---------------------------------- |
| `GET`  | `/auth/github`          | Start the GitHub OAuth flow        |
| `GET`  | `/auth/github/callback` | Handle the OAuth callback          |
| `POST` | `/auth/demo`            | Start a demo session without OAuth |
| `GET`  | `/auth/verify`          | Verify a JWT                       |

### Security data

| Method | Endpoint         | Purpose                                 |
| ------ | ---------------- | --------------------------------------- |
| `GET`  | `/api/stats`     | Return dashboard statistics             |
| `GET`  | `/api/alerts`    | Return alerts ordered by score          |
| `GET`  | `/api/attackers` | Return the highest-volume attacker IPs  |
| `GET`  | `/api/traffic`   | Return recent traffic events            |
| `GET`  | `/api/anomalies` | Return anomaly timeline data            |
| `GET`  | `/api/topology`  | Return network topology nodes and edges |
| `GET`  | `/api/mitre`     | Return ATT&CK and FiGHT mappings        |

### O-RAN

| Method | Endpoint                   | Purpose                                    |
| ------ | -------------------------- | ------------------------------------------ |
| `GET`  | `/api/oran/telemetry`      | Return O1 PM counters for all cells        |
| `GET`  | `/api/oran/policies`       | Return A1 policies and risk scores         |
| `POST` | `/api/oran/policies/audit` | Run policy validation rules                |
| `GET`  | `/api/oran/slices`         | Return network slice status                |
| `GET`  | `/api/oran/posture`        | Return the combined security posture score |

### Operations

| Method | Endpoint       | Purpose                                                     |
| ------ | -------------- | ----------------------------------------------------------- |
| `GET`  | `/api/health`  | Return service health without authentication                |
| `GET`  | `/api/metrics` | Return Prometheus-compatible metrics without authentication |

## Modeled O-RAN environment

The generator models eight cells across macro, small-cell, and rural deployments.

| Cell         | Type       | Band | Modeled location        |
| ------------ | ---------- | ---- | ----------------------- |
| `gNB-CU-001` | Macro      | n78  | Downtown Core, Sector 1 |
| `gNB-CU-002` | Macro      | n78  | Downtown Core, Sector 2 |
| `gNB-CU-003` | Macro      | n78  | Downtown Core, Sector 3 |
| `gNB-DU-101` | Small cell | n258 | Westfield Mall          |
| `gNB-DU-102` | Small cell | n258 | City Stadium            |
| `gNB-DU-103` | Small cell | n77  | Central Hospital        |
| `gNB-CU-004` | Rural      | n41  | Highway A1, Sector 1    |
| `gNB-CU-005` | Rural      | n41  | Highway A1, Sector 2    |

### Threat classifications

| Event                       | FiGHT mapping | Scenario                                                     |
| --------------------------- | ------------- | ------------------------------------------------------------ |
| `rogue_basestation`         | `FGT1583.501` | A fake gNodeB attempts to impersonate trusted infrastructure |
| `handover_hijack`           | `FGT1599.001` | A3 event offsets are manipulated during handover             |
| `signaling_storm`           | `FGT1498.502` | NAS or RRC traffic floods the AMF                            |
| `unauthorized_slice_access` | `FGT1562.501` | Traffic crosses an S-NSSAI policy boundary                   |
| `imsi_catcher`              | `FGT1040.501` | A downgrade attempt seeks to expose subscriber identity data |

Mappings in this project are for demonstration and should be checked against the current upstream framework before operational use.

### Referenced guidance

* O-RAN security requirements and threat-modeling guidance
* 3GPP TS 33.501 for 5G system security architecture
* 3GPP TS 33.813 for network slice security
* NIST guidance relevant to 5G cybersecurity

These references inform the modeled checks. SentinelMesh does not certify compliance with any standard.

## Development

```bash
# Python tests, if present
cd services/anomaly-detector
pytest tests/

# Frontend lint
cd frontend/dashboard
npm run lint
```

## License

SentinelMesh is available under the [MIT License](LICENSE).
