# Objectives and Workflows

This document maps the mini-project objectives to the implemented workflow and the reproducible evaluation endpoint.

## Objective Coverage

| Objective | Implementation |
| --- | --- |
| Centralized collection, preprocessing, and storage | API ingestion, CSV/JSON upload, demo seed, simulator, normalized event schema, SQLite persistence |
| Rule-based detection | Enabled detection rules in `backend/app/detection/rules.py` |
| ML anomaly detection | Isolation Forest training and active model scoring in `backend/app/ml/trainer.py` |
| Contextual threat scoring | Rule points, repeated activity, and ML anomaly points combined into a 0-100 score |
| Explainable alerts and response actions | Detection evidence, score breakdowns, incident correlation reasons, and incident-specific guidance |
| Interactive dashboard | React workspace for overview, events, incidents, analytics, datasets, ML, rules, simulator, reports, and audit logs |
| Rule-only vs ML-only vs hybrid comparison | `POST /api/ml/compare`, implemented in `backend/app/ml/evaluation.py` |

## End-to-End Workflow

```mermaid
flowchart LR
    A[API events] --> N[Normalize fields]
    B[CSV or JSON upload] --> N
    C[Demo seed or simulator] --> N
    N --> D[Duplicate check]
    D --> E[(SQLite events)]
    E --> R[Rule engine]
    E --> M[Active Isolation Forest]
    R --> S[Threat score]
    M --> S
    S --> I[Incident correlation]
    I --> X[Evidence and response guidance]
    X --> U[React dashboard]
    X --> P[PDF or CSV reports]
```

## Detection and Scoring

```mermaid
flowchart TD
    E[Normalized event] --> R{Enabled rules}
    R -->|Match| RP[Rule points]
    R -->|No match| RN[No rule points]
    E --> H[Recent same-source activity]
    H --> HP[Repeat points]
    E --> M{Active compatible model?}
    M -->|Yes| MA[Anomaly prediction]
    M -->|No| MN[ML unavailable]
    MA --> MP[ML points when anomalous]
    RP --> T[Final score 0-100]
    RN --> T
    HP --> T
    MP --> T
    T --> V[Severity band]
    V --> C[Correlate open incident by source IP and 30-minute window]
```

Every event detail response includes an `explanation` object containing `rule_points`, `repeat_points`, `ml_points`, `final_score`, and `severity`. Detection records retain the matched rule, threshold, observed values, model version, and selected features.

## Dataset and ML Workflow

```mermaid
flowchart TD
    U[Upload labelled dataset] --> P[Profile rows, columns, missing values, duplicates]
    P --> A[Choose generic, UNSW-NB15, or NSL-KDD adapter]
    A --> F[Exclude target labels and identifier columns]
    F --> Q[Split train and test rows]
    Q --> W[Impute, scale, and encode training features]
    W --> T[Fit Isolation Forest]
    T --> E[Evaluate held-out rows]
    E --> S[Save joblib artifact and metrics]
    S --> L[Review model registry]
    L --> X[Activate one model]
    X --> M[Score compatible future events]
```

## Experimental Comparison

Use `POST /api/ml/compare` with an uploaded dataset ID:

```json
{
  "dataset_id": 1,
  "test_size": 0.2,
  "contamination": 0.05,
  "random_state": 42
}
```

The response compares:

- `rule_only`: configured normalized-field detection patterns
- `ml_only`: Isolation Forest predictions on the held-out split
- `hybrid`: positive when either rule or ML predicts an anomaly

Each method returns accuracy, precision, recall, F1-score, false-positive rate, false-negative rate, positive predictions, and a `2x2` confusion matrix. The response also states the label mapping and limitations so results are suitable for the project report.

## Roles and Review Loop

```mermaid
sequenceDiagram
    participant Analyst
    participant UI as React UI
    participant API as FastAPI API
    participant DB as SQLite
    participant Engine as Detection and ML engines

    Analyst->>UI: Sign in
    UI->>API: JWT login
    API->>DB: Verify user and write audit record
    Analyst->>UI: Upload or ingest event
    UI->>API: Authenticated event request
    API->>Engine: Normalize and detect
    Engine->>DB: Store event, evidence, incident, notification
    API-->>UI: Score, severity, explanation
    Analyst->>UI: Review incident and add notes
    UI->>API: Update status or assignment
    API->>DB: Persist investigation decision and audit record
```

The simulator is safe by design: it generates labelled synthetic records using documentation-reserved IP ranges and does not contact external systems.
