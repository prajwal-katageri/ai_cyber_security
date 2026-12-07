import os
import time
import uuid
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from app.core.config import settings
from app.ml.adapters import choose_adapter

POSITIVE_LABELS = {"1", "attack", "anomaly", "malicious", "abnormal", "true", "yes"}


def _validate_parameters(contamination: float, test_size: float) -> None:
    if not 0 < contamination <= 0.5:
        raise ValueError("contamination must be greater than 0 and no greater than 0.5")
    if not 0 < test_size < 1:
        raise ValueError("test_size must be greater than 0 and less than 1")


def _load_dataset(path: str) -> pd.DataFrame:
    if path.lower().endswith(".json"):
        return pd.read_json(path, lines=False)
    return pd.read_csv(path, low_memory=False)


def _prepare_features(df: pd.DataFrame) -> tuple[pd.DataFrame, str | None, Any]:
    adapter = choose_adapter(df)
    features, label_column = adapter.prepare(df)
    if len(features) < 20:
        raise ValueError("At least 20 rows are required for a meaningful train/test split")

    features = features.loc[:, features.notna().any(axis=0)]
    high_cardinality = [
        column
        for column in features.columns
        if features[column].nunique(dropna=True) > max(5000, len(features) * 0.9)
        and features[column].dtype == object
    ]
    features = features.drop(columns=high_cardinality, errors="ignore")
    if features.shape[1] == 0:
        raise ValueError("No usable feature columns remain after validation")
    return features, label_column, adapter


def _build_pipeline(features: pd.DataFrame, contamination: float, random_state: int) -> Pipeline:
    numeric = list(features.select_dtypes(include=["number", "bool"]).columns)
    categorical = [column for column in features.columns if column not in numeric]
    transformers: list[tuple[str, Pipeline, list[str]]] = []
    if numeric:
        transformers.append((
            "numeric",
            Pipeline([("imputer", SimpleImputer(strategy="median")), ("scale", StandardScaler())]),
            numeric,
        ))
    if categorical:
        transformers.append((
            "categorical",
            Pipeline([
                ("imputer", SimpleImputer(strategy="most_frequent")),
                ("encode", OneHotEncoder(handle_unknown="ignore", max_categories=100)),
            ]),
            categorical,
        ))
    preprocessor = ColumnTransformer(transformers, remainder="drop")
    model = IsolationForest(
        n_estimators=150,
        contamination=float(contamination),
        random_state=int(random_state),
        n_jobs=-1,
    )
    return Pipeline([("preprocessor", preprocessor), ("model", model)])


def train_isolation_forest(
    path: str,
    dataset_id: int | None = None,
    contamination: float = 0.05,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict[str, Any]:
    _validate_parameters(contamination, test_size)
    started = time.perf_counter()
    df = _load_dataset(path)
    features, label_column, adapter = _prepare_features(df)

    # Split before fitting preprocessing so evaluation rows never influence transforms.
    X_train, X_test = train_test_split(
        features, test_size=test_size, random_state=random_state, shuffle=True
    )
    pipeline = _build_pipeline(X_train, contamination, random_state)
    pipeline.fit(X_train)
    predictions = pipeline.predict(X_test)
    metrics: dict[str, Any] = {
        "test_rows": len(X_test),
        "train_rows": len(X_train),
        "anomaly_rate": float(np.mean(predictions == -1)),
        "label_column": label_column,
        "label_metrics_available": False,
        "note": "Isolation Forest is unsupervised. Anomaly rate is not attack probability.",
    }
    if label_column:
        labels = (
            df.loc[X_test.index, label_column]
            .astype(str)
            .str.strip()
            .str.lower()
            .isin(POSITIVE_LABELS)
            .astype(int)
        )
        if labels.nunique() > 1:
            observed = (predictions == -1).astype(int)
            metrics.update({
                "label_metrics_available": True,
                "label_mapping": "Positive labels: 1, attack, anomaly, malicious, abnormal, true, yes; other labels are treated as normal. Review this mapping for dataset-specific labels.",
                "precision": float(precision_score(labels, observed, zero_division=0)),
                "recall": float(recall_score(labels, observed, zero_division=0)),
                "f1": float(f1_score(labels, observed, zero_division=0)),
                "accuracy": float(accuracy_score(labels, observed)),
                "confusion_matrix": confusion_matrix(labels, observed, labels=[0, 1]).tolist(),
            })
        else:
            metrics["label_metrics_note"] = (
                "Labels did not provide both positive and negative classes under the default binary mapping."
            )

    os.makedirs(settings.model_dir, exist_ok=True)
    version = f"iforest-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    artifact = os.path.abspath(os.path.join(settings.model_dir, f"{version}.joblib"))
    joblib.dump(pipeline, artifact)
    return {
        "version": version,
        "artifact_path": artifact,
        "dataset_id": dataset_id,
        "features": list(features.columns),
        "metrics": metrics,
        "training_rows": len(X_train),
        "duration_seconds": time.perf_counter() - started,
        "adapter": adapter.name,
        "parameters": {
            "contamination": contamination,
            "test_size": test_size,
            "random_state": random_state,
            "n_estimators": 150,
        },
    }


def score_with_pipeline(artifact_path: str, raw: dict[str, Any]) -> dict[str, Any]:
    pipeline = joblib.load(artifact_path)
    frame = pd.DataFrame([raw])
    anomaly_score = float(-pipeline.decision_function(frame)[0])
    prediction = int(pipeline.predict(frame)[0])
    return {
        "anomaly_score": anomaly_score,
        "is_anomaly": prediction == -1,
        "threshold": float(-pipeline.named_steps["model"].offset_),
    }
