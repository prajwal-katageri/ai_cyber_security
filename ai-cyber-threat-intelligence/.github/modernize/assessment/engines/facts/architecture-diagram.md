# Architecture Diagram

This platform combines a React dashboard, FastAPI application services, rule-based detection, and an Isolation Forest anomaly-detection pipeline. SQLite and filesystem storage support local development, while the application can be configured for PostgreSQL and container deployment.

## Application Architecture

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
~~~mermaid
flowchart TD
    subgraph Client["Client Layer"]
        Browser["Web Browser"]
        Dashboard["React TypeScript Dashboard"]
    end
    subgraph App["Application Layer"]
        API["FastAPI REST API"]
        Auth["JWT RBAC Security"]
        Detection["Detection and Scoring"]
        Correlation["Incident Correlation"]
        ML["Isolation Forest ML"]
        Reports["PDF and CSV Reporting"]
    end
    subgraph Data["Data Layer"]
        ORM["SQLAlchemy Data Access"]
        Database[("SQLite or PostgreSQL")]
        Files[("Uploads Models Reports")]
    end
    subgraph Ops["Operations Layer"]
        Docker["Docker Compose"]
        Jenkins["Jenkins CI"]
    end

    Browser -->|"loads"| Dashboard
    Dashboard -->|"HTTP JSON requests"| API
    API -->|"authenticates and authorizes"| Auth
    API -->|"processes events"| Detection
    API -->|"correlates activity"| Correlation
    Detection -->|"rule matches and score"| Correlation
    Detection -->|"anomaly inference"| ML
    ML -->|"model evidence"| Correlation
    API -->|"generates exports"| Reports
    API -->|"queries and persists"| ORM
    ORM -->|"CRUD operations"| Database
    API -->|"stores datasets and artifacts"| Files
    Docker -.->|"packages"| API
    Docker -.->|"packages"| Dashboard
    Jenkins -.->|"tests and builds"| Docker
~~~

### Technology Stack Summary

| Layer | Technology | Version | Purpose |
|---|---|---:|---|
| Client | React, TypeScript, Vite | React 18, TS 5.7, Vite 6 | Dashboard and user workflows |
| API | FastAPI, Uvicorn | FastAPI 0.115, Uvicorn 0.34 | REST API and application startup |
| Security | JWT, Argon2, CORS | PyJWT 2.10, Argon2 23.1 | Authentication, password hashing, and browser access control |
| Data access | SQLAlchemy, Alembic | SQLAlchemy 2.0, Alembic 1.14 | ORM persistence and schema migrations |
| Detection | Python rule engine | Python 3.11+ | Rule matches, threat scores, and explanations |
| Machine learning | pandas, scikit-learn, joblib | pandas 2.2, sklearn 1.6 | Dataset preparation, Isolation Forest, and model artifacts |
| Reporting | ReportLab and CSV | ReportLab 4.3 | PDF reports and event exports |
| Testing | pytest, Vitest | pytest 8.3, Vitest 2.1 | Backend and frontend verification |
| Delivery | Docker Compose, Jenkins | Project configuration | Local packaging and CI automation |

### Data Storage & External Services

SQLite is the default local database and stores users, events, detections, incidents, datasets, model runs, notifications, audit logs, reports, and settings. PostgreSQL can be selected through `DATABASE_URL` for a multi-user deployment. Uploaded datasets, trained joblib pipelines, and generated reports use configured filesystem directories. No external threat-intelligence feed or paid LLM is required; summaries and indicators currently use local platform records.

### Key Architectural Decisions

- Uses a layered FastAPI design with authentication, detection, correlation, reporting, and persistence responsibilities separated by package.
- Uses a hybrid detection approach: deterministic rules provide explainable evidence while Isolation Forest supplies unsupervised anomaly signals.
- Uses training-only preprocessing and a persisted scikit-learn pipeline so future events are scored with the same transformations.

## Component Relationships

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
~~~mermaid
flowchart LR
    subgraph PresentationLayer["Presentation"]
        cApp["React App"]
        cPages["Dashboard Pages"]
        cClient["API Client"]
    end
    subgraph BusinessLayer["Business Logic"]
        cMain["FastAPI Application"]
        cAuth["Auth and RBAC"]
        cEvents["Event Processing"]
        cRules["Rule Detection"]
        cScore["Threat Scoring"]
        cIncident["Incident Service"]
        cML["ML Training and Scoring"]
        cReport["Report Service"]
    end
    subgraph DataAccessLayer["Data Access"]
        cModels["SQLAlchemy Models"]
        cDb["Database Session"]
        cAdapters["Dataset Adapters"]
    end
    subgraph InfraLayer["Infrastructure"]
        cConfig["Settings"]
        cStorage["Filesystem Storage"]
        cAudit["Audit Logging"]
    end

    cApp -->|"renders"| cPages
    cPages -->|"calls"| cClient
    cClient -->|"REST requests"| cMain
    cMain -->|"protects routes"| cAuth
    cMain -->|"dispatches events"| cEvents
    cEvents -->|"evaluates"| cRules
    cEvents -->|"calculates"| cScore
    cEvents -->|"updates"| cIncident
    cEvents -->|"requests anomaly score"| cML
    cMain -->|"generates"| cReport
    cEvents -->|"persists through"| cModels
    cIncident -->|"persists through"| cModels
    cModels -->|"uses"| cDb
    cML -->|"normalizes datasets"| cAdapters
    cML -->|"reads and writes"| cStorage
    cReport -->|"writes files"| cStorage
    cAuth -.->|"reads settings"| cConfig
    cMain -.->|"records actions"| cAudit
    cEvents -.->|"records actions"| cAudit
    cAudit -->|"persists through"| cModels
~~~

### Component Inventory

| Component | Layer | Type | Responsibility |
|---|---|---|---|
| React App | Presentation | Frontend root | Mounts the browser application and routes user workflows |
| Dashboard Pages | Presentation | React UI | Displays overview, events, incidents, datasets, models, reports, and administration views |
| API Client | Presentation | HTTP client | Sends authenticated requests to the FastAPI backend |
| FastAPI Application | Business Logic | Application entry point | Registers routes, middleware, startup, and API dependencies |
| Auth and RBAC | Business Logic | Security service | Validates JWT access tokens and enforces roles |
| Event Processing | Business Logic | Domain service | Normalizes events and coordinates detection and persistence |
| Rule Detection | Business Logic | Detection engine | Finds brute force, suspicious access, network, volume, and malware-like patterns |
| Threat Scoring | Business Logic | Scoring service | Combines detection evidence into explainable severity and score values |
| Incident Service | Business Logic | Correlation service | Groups related activity and maintains incident summaries and notes |
| ML Training and Scoring | Business Logic | ML service | Trains Isolation Forest pipelines, compares detectors, and scores compatible events |
| Report Service | Business Logic | Reporting service | Produces PDF reports and CSV exports |
| SQLAlchemy Models | Data Access | ORM entities | Represents users, events, incidents, models, rules, reports, and audit records |
| Database Session | Data Access | Persistence gateway | Manages SQLAlchemy transactions against SQLite or PostgreSQL |
| Dataset Adapters | Data Access | Data preparation | Detects and normalizes generic, UNSW-NB15, and NSL-KDD schemas |
| Settings | Infrastructure | Configuration | Loads environment-driven application, database, storage, and CORS settings |
| Filesystem Storage | Infrastructure | Artifact storage | Stores uploads, model joblib artifacts, and generated reports |
| Audit Logging | Infrastructure | Cross-cutting concern | Records security-sensitive actions for review |
