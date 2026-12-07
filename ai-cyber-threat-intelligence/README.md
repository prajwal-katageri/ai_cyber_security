# AI-Powered Cyber Security Threat Intelligence Platform

A lightweight centralized, AI-assisted cybersecurity monitoring prototype aligned with the submitted mini-project synopsis and presentation: collect and normalize selected security events, combine rule-based detection with machine-learning anomaly detection, calculate explainable threat scores, correlate incidents, and present results in a dashboard. It is not a general-purpose SIEM replacement. An anomaly or score is not proof of compromise.

## Architecture

See the detailed [architecture diagram](.github/modernize/assessment/engines/facts/architecture-diagram.md) for the application layers and component relationships.

```mermaid
flowchart TD
  A[CSV / JSON / API / Safe Simulator] --> B[Validation and Normalization]
  B --> C[(SQLite / SQLAlchemy)]
  B --> D[Rule-Based Detection]
  B --> E[Active Isolation Forest Pipeline]
  D --> F[Hybrid Threat Score and Explanation]
  E --> F
  F --> G[Incident Correlation]
  C --> H[FastAPI REST API / JWT / RBAC]
  G --> H
  H --> I[React + TypeScript Dashboard]
  H --> J[PDF / CSV Reports]
  H --> K[Audit Logs and Notifications]
```

## Implemented capabilities

- React/Vite/TypeScript interface with responsive sidebar, dashboard, event explorer, incident drawer, analytics, dataset manager, ML center/model registry, rule management, simulator, reports, internal indicators, audit logs, users, and settings.
- FastAPI REST API with JWT access tokens, Argon2 password hashes, backend role enforcement, CORS configuration, validation and audit events.
- Persistent SQLAlchemy tables for users, events, detections, incidents and event relationships, incident notes, rules, datasets, model runs, notifications, audit logs, reports and settings. SQLite is the default; SQLAlchemy URL can be switched to PostgreSQL with an appropriate driver.
- CSV/JSON event ingestion, server-side pagination/filtering, duplicate event-key checks, dataset profiling and safe file storage.
- Rule detections for repeated failed authentication/brute-force-like behavior, request volume, sensitive ports, unauthorized access indicators and malware-like keywords. Rules skip login-specific checks if authentication evidence is absent.
- Actual scikit-learn Isolation Forest training with train/test split, training-only preprocessing, label exclusion, persisted joblib pipeline and model registry/activation. Binary metrics are shown only when the simple documented label mapping has both classes; dataset-specific mapping should be reviewed.
- Detector comparison endpoint for repeatable rule-only, ML-only and hybrid evaluation over 2–10 held-out splits, including mean metrics, per-metric standard deviation, per-run results, false-positive/negative rates and confusion matrices. Recognized target columns are removed from rule-evaluation inputs to avoid label leakage.
- Transparent heuristic scoring, incident correlation on the same source IP within a 30-minute window, deterministic local incident summaries, simulated scenarios, PDF and CSV reports, notifications and audit logs.
- Separate adapter classes for UNSW-NB15, NSL-KDD and generic datasets. Adapter detection is a lightweight schema heuristic; users should verify the dataset profile before training.

## Project structure

```text
cyber-threat-intelligence/
├── backend/app/{api,core,models,schemas,services,ml,detection,datasets,reporting}/
├── backend/tests/
├── backend/alembic/
├── frontend/src/{api,components,layouts,pages,hooks,types,utils}/
├── datasets/
├── scripts/
├── storage/{uploads,models,reports}/
├── docker-compose.yml
├── Jenkinsfile
├── .env.example
└── README.md
```

## Requirements

- Python 3.11+ (tested with Python 3.13 in the build workspace)
- Node.js 20+ and npm
- 8 GB RAM recommended for a college laptop; very large network datasets may need downsampling
- Optional Docker Engine + Docker Compose

## Local setup — Windows PowerShell

From the project root:

```powershell
Copy-Item .env.example .env
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r backend\requirements.txt
cd backend
$env:PYTHONPATH = "."
python -m app.cli init-db
python -m app.cli create-admin --username admin --email admin@example.local --password "ChangeThis-Strong-Password-123!"
uvicorn app.main:app --reload --port 8000
```

In a second terminal from the project root:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. API documentation is at `http://localhost:8000/docs` and health check at `http://localhost:8000/api/health`.

### Local Ollama incident summaries

The incident drawer can generate an optional AI summary using the local Ollama service. Ollama must be running on the same machine as the backend, and the configured model must be installed:

```powershell
ollama list
ollama pull llama3.2:3b
```

`llama3.2:3b` is the default model. To choose another installed model, set `OLLAMA_MODEL` in `.env`, for example `OLLAMA_MODEL=gemma3:4b`, then restart the backend. The API sends only selected incident fields and up to 25 related events to Ollama; raw event payloads are excluded. The summary is advisory and should be checked against the stored evidence. The existing deterministic evidence summary remains available if Ollama is unavailable.

The signed-in interface also has a **Local AI** chat panel at the lower right. It answers defensive security questions using the same Ollama model. Chat messages are held only in the browser session, sent to the local Ollama service, and are not saved by the backend. The chat has no access to the incident database; include only sanitized details you want it to analyze.

## Local setup — Linux/macOS

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r backend/requirements.txt
cd backend
export PYTHONPATH=.
python -m app.cli init-db
python -m app.cli create-admin --username admin --email admin@example.local --password 'ChangeThis-Strong-Password-123!'
uvicorn app.main:app --reload --port 8000
```

In another terminal:

```bash
cd frontend
npm install
npm run dev
```

**Administrator setup:** create your own password using the CLI above. The app does not ship with a hardcoded default login. Use a unique long secret in `.env` for any shared deployment. Never commit `.env`.

**Production secret:** when `ENVIRONMENT=production`, the backend refuses to start if `SECRET_KEY` is missing, is a documented placeholder, or is shorter than 32 characters. Generate a unique value (for example, run `python -c "import secrets; print(secrets.token_urlsafe(32))"`), set it in your deployment environment or private `.env`, and never commit or share it. The development default is only for local use.

Uploads are limited to **100 MB per file by default** for both event imports and datasets. Set `MAX_UPLOAD_MB` in the environment or private `.env` to adjust the cap. Upload processing reads files into memory, so raise the limit only when the server has enough available RAM.

## Database and migrations

SQLite database defaults to `backend/storage/cyberintel.db` when the backend is started from the `backend` directory. Tables and default rules are created on app startup for convenient local setup. Alembic environment is included for generating and applying migrations as the schema evolves:

```bash
cd backend
alembic revision --autogenerate -m "describe schema change"
alembic upgrade head
```

For PostgreSQL, set `DATABASE_URL` to a PostgreSQL SQLAlchemy URL and install a compatible PostgreSQL driver (for example `psycopg[binary]`) before deployment. SQLite remains the tested default.

## Demo workflow

1. Log in with the administrator you created.
2. Select **Overview → Load demo data** to generate synthetic normal and suspicious events through the normal detection path.
3. Inspect event evidence and incidents in **Event Explorer** and **Incidents**.
4. Open **Dataset Manager** and upload `datasets/demo_security_events.csv` or your own supported CSV/JSON dataset.
5. Review label/missing-value/duplicate statistics and adapter selection.
6. In **ML Training Center**, choose the dataset and train Isolation Forest. A useful training run needs at least 20 records and usable features.
7. Inspect metrics and activate the run. Future events are scored if their columns match the fitted pipeline; incompatible events gracefully continue with rule-based detection.
8. Run **Attack Simulator**. All created records are labeled `SIMULATED` and use the same detection pipeline.
9. Generate a PDF report or CSV event export from **Reports & Exports**.
10. Review **Audit Logs** and notifications.
11. For a labeled dataset, use **ML Training Center → Compare detectors** to compare rule-only, ML-only and hybrid results over multiple deterministic seeds. Review mean metrics and standard deviation; results are dataset-specific evidence, not proof of real-world detection quality.

To generate the optional 500-row synthetic CSV from the repository root:

```bash
python scripts/generate_demo_csv.py
```

The data is synthetic and is not a substitute for UNSW-NB15 or NSL-KDD benchmark records.

## Dataset format and adapters

- CSV and JSON uploads only; JSON can be an array of event objects or a dataset object that pandas can parse.
- Event ingestion recognizes common aliases such as `source_ip`/`srcip`, `destination_ip`/`dstip`, `protocol`/`proto`, `duration`/`dur`, `bytes_sent`/`sbytes`.
- UNSW-NB15 adapter uses common columns such as `dur`, `proto`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `label` and `attack_cat`. Do not upload `UNSW-NB15_features.csv` as training records; it is a feature-description file.
- NSL-KDD adapter supports tabular KDDTrain+/KDDTest+ records with categorical features such as `protocol_type`, service and flag and a label column. Some NSL-KDD distributions have no header row; add the official column names before upload or map them into a headered CSV. Adapter identification is heuristic and should be checked against the profile.
- Generic datasets are accepted for profiling. Training still requires enough rows and usable feature columns. High-cardinality object columns are dropped to limit memory use. Uploaded content is data only and never executed.
- Isolation Forest does not train on labels. For optional binary evaluation, the current simple mapping treats `1`, `attack`, `anomaly`, `malicious`, `abnormal`, `true`, and `yes` as positive; other labels are treated as normal. This mapping can be unsuitable for some `attack_cat` values and should be adjusted/reviewed before interpreting metrics. Metrics are not reported when both classes cannot be established.

## Threat scoring and incident correlation

The threat score is a deterministic heuristic, not a probability. Rule severity contributes points with a cap, and repeated same-source activity may add points. Severity bands are Low 0–29, Medium 30–59, High 60–79 and Critical 80–100. The current first implementation correlates on the same source IP with an open/investigating incident in a 30-minute window. The correlation reason is persisted. This is intentionally conservative and can be extended to account/system matching after testing.

## API endpoints

- `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `GET /api/dashboard/summary`, `/trends`, `/severity-distribution`, `/top-sources`
- `POST /api/events/ingest`, `POST /api/events/upload`, `GET /api/events`, `GET /api/events/{id}`
- `GET /api/incidents`, `GET /api/incidents/{id}`, `PATCH /api/incidents/{id}`, `POST /api/incidents/{id}/notes`, `GET /api/incidents/{id}/summary`
- `POST /api/incidents/{id}/ai-summary` (analyst/admin; local Ollama)
- `POST /api/ai/chat` (authenticated users; local Ollama; not persisted)
- `GET /api/datasets`, `POST /api/datasets/upload`, `GET /api/datasets/{id}`, `DELETE /api/datasets/{id}`
- `POST /api/ml/train`, `POST /api/ml/compare`, `GET /api/ml/runs`, `POST /api/ml/models/{id}/activate`, `GET /api/ml/models/active`
- `GET /api/rules`, `PATCH /api/rules/{id}`
- `POST /api/simulator/run`, `GET /api/simulator/scenarios`
- `POST /api/reports/generate`, `GET /api/reports`, `GET /api/reports/{id}/download`
- `GET /api/notifications`, `GET /api/audit-logs`, `GET /api/search`, `GET /api/analytics/overview`, `GET /api/intelligence/indicators`, `GET/PATCH /api/settings`

OpenAPI docs are generated by FastAPI at `/docs`.

Objective coverage, workflow diagrams, score explanations, and the rule-only/ML-only/hybrid comparison workflow are documented in [docs/OBJECTIVES_AND_WORKFLOWS.md](docs/OBJECTIVES_AND_WORKFLOWS.md).

## Tests

```bash
cd backend
PYTHONPATH=. pytest -q
```

Frontend:

```bash
cd frontend
npm install
npm test
npm run build
```

### Verified locally

The current implementation has been verified with:

- Backend: `24 passed` using `PYTHONPATH=. pytest -q` from `backend`.
- Frontend: `3 passed` using `npm test -- --run`.
- Frontend production build: `npm run build` succeeds. Vite reports a bundle-size advisory, not a build failure.
- API startup: FastAPI starts under Uvicorn and `/api/health` returns HTTP 200.

## Docker

```bash
cp .env.example .env
# Edit SECRET_KEY in .env before sharing the app.
docker compose up --build
```

Frontend: `http://localhost:8080`; API: `http://localhost:8000/docs`. Persistent database/uploads/models/reports use the `cti-storage` Docker volume. Create the first administrator inside the running backend container:

```bash
docker compose exec backend python -m app.cli create-admin --username admin --email admin@example.local --password 'ChangeThis-Strong-Password-123!'
```

The Docker frontend's `VITE_API_URL` is a build-time setting. If hosting behind a different hostname, rebuild with the correct API URL and update backend CORS origins.

## Jenkins

The included `Jenkinsfile` runs backend pytest, frontend tests/build, Docker Compose config validation, and image builds. The Jenkins agent must have Python, Node/npm, Docker, and permission to run Docker builds.

## Known limitations

- External threat-intelligence feeds and hosted LLM providers are not configured. Optional AI incident summaries use a locally running Ollama model; the deterministic evidence summary remains available.
- Rule logic and the initial threat score are a practical prototype and require tuning against a validated labeled dataset before operational use.
- Detector comparison reports means and standard deviations across 2–10 deterministic held-out splits. It is not cross-validation; document the dataset version and label mapping for research reporting.
- The current UI is a mini-project implementation; arbitrary rule-condition editing, retention enforcement, and complete model rollback comparison remain extension points rather than claimed finished features.
- Model scoring can be unavailable for events whose feature schema is incompatible with the active model; the rule engine remains operational.
- SQLite is intended for local/demo use. For multi-user production deployment, configure PostgreSQL, TLS, rate limiting, secret rotation, backup/retention policies, and external security review.
- The sample simulator uses documentation-reserved IP ranges and never contacts them.

## Security notes

Use a strong `SECRET_KEY`, keep `.env` private, use HTTPS when deployed, restrict CORS, back up persistent storage, and do not upload secrets or sensitive personal information in datasets. Model artifacts are created only by this application; arbitrary uploaded pickle/joblib artifacts are not accepted. All scores and recommendations require human review.
