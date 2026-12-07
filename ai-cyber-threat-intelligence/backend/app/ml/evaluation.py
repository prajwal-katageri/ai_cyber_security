import time
from typing import Any

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from app.ml.adapters import choose_adapter

POSITIVE_LABELS = {"1", "attack", "anomaly", "malicious", "abnormal", "true", "yes"}
SENSITIVE_PORTS = {23, 4444, 5555, 1337}
MALWARE_KEYWORDS = ("malware", "ransom", "payload", "command-and-control", "c2 beacon")


def _binary_labels(df: pd.DataFrame, label_column: str) -> pd.Series:
    return df[label_column].astype(str).str.strip().str.lower().isin(POSITIVE_LABELS).astype(int)


def _rule_predictions(df: pd.DataFrame) -> np.ndarray:
    event_type = df.get("event_type", pd.Series("", index=df.index)).fillna("").astype(str).str.lower()
    auth_result = df.get("auth_result", pd.Series("", index=df.index)).fillna("").astype(str).str.lower()
    raw_text = df.fillna("").astype(str).agg(" ".join, axis=1).str.lower()
    failed = auth_result.isin({"failed", "failure", "denied", "false"}) | event_type.str.contains("fail|auth", regex=True)
    source = df.get("source_ip", pd.Series("unknown", index=df.index)).fillna("unknown").astype(str)
    repeated = failed.groupby(source, sort=False).cumcount().ge(4)
    request_count = pd.to_numeric(df.get("request_count", pd.Series(0, index=df.index)), errors="coerce").fillna(0)
    port = pd.to_numeric(df.get("destination_port", pd.Series(0, index=df.index)), errors="coerce").fillna(0)
    unauthorized = raw_text.str.contains("unauthorized|access denied|forbidden|privilege escalation|permission denied", regex=True)
    network = port.isin(SENSITIVE_PORTS) | raw_text.str.contains("port scan|suspicious network", regex=True)
    malware = raw_text.apply(lambda value: any(keyword in value for keyword in MALWARE_KEYWORDS))
    return (failed & repeated | request_count.ge(500) | unauthorized | network | malware).astype(int).to_numpy()


def _build_pipeline(features: pd.DataFrame, contamination: float, random_state: int) -> Pipeline:
    numeric = list(features.select_dtypes(include=["number", "bool"]).columns)
    categorical = [column for column in features.columns if column not in numeric]
    transformers = []
    if numeric:
        transformers.append(("numeric", Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("scale", StandardScaler()),
        ]), numeric))
    if categorical:
        transformers.append(("categorical", Pipeline([
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("encode", OneHotEncoder(handle_unknown="ignore", max_categories=100)),
        ]), categorical))
    return Pipeline([
        ("preprocessor", ColumnTransformer(transformers, remainder="drop")),
        ("model", IsolationForest(n_estimators=150, contamination=float(contamination), random_state=random_state, n_jobs=-1)),
    ])


def _ml_predictions(df: pd.DataFrame, test_size: float, contamination: float, random_state: int) -> tuple[pd.Index, np.ndarray, list[str], float]:
    adapter = choose_adapter(df)
    features, _ = adapter.prepare(df)
    features = features.loc[:, features.notna().any(axis=0)]
    features = features.drop(columns=[column for column in features.columns if features[column].nunique(dropna=True) > max(5000, len(features) * 0.9) and features[column].dtype == object], errors="ignore")
    if features.shape[1] == 0:
        raise ValueError("No usable feature columns remain after validation")
    train, test = train_test_split(features, test_size=test_size, random_state=random_state, shuffle=True)
    pipeline = _build_pipeline(train, contamination, random_state)
    started = time.perf_counter()
    pipeline.fit(train)
    predictions = (pipeline.predict(test) == -1).astype(int)
    return test.index, predictions, list(features.columns), time.perf_counter() - started


def _metrics(y_true: np.ndarray, predictions: np.ndarray) -> dict[str, Any]:
    matrix = confusion_matrix(y_true, predictions, labels=[0, 1]).tolist()
    return {
        "accuracy": round(float(accuracy_score(y_true, predictions)), 4),
        "precision": round(float(precision_score(y_true, predictions, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, predictions, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, predictions, zero_division=0)), 4),
        "false_positive_rate": round(float(matrix[0][1] / max(matrix[0][0] + matrix[0][1], 1)), 4),
        "false_negative_rate": round(float(matrix[1][0] / max(matrix[1][0] + matrix[1][1], 1)), 4),
        "confusion_matrix": matrix,
        "positive_predictions": int(predictions.sum()),
    }


def _aggregate_metrics(runs: list[dict[str, Any]]) -> dict[str, Any]:
    rate_metrics = (
        "accuracy",
        "precision",
        "recall",
        "f1",
        "false_positive_rate",
        "false_negative_rate",
    )
    means = {
        metric: round(float(np.mean([run[metric] for run in runs])), 4)
        for metric in rate_metrics
    }
    standard_deviations = {
        metric: round(float(np.std([run[metric] for run in runs])), 4)
        for metric in rate_metrics
    }
    means["standard_deviation"] = standard_deviations
    means["positive_predictions"] = sum(run["positive_predictions"] for run in runs)
    means["confusion_matrix"] = np.sum(
        [run["confusion_matrix"] for run in runs], axis=0
    ).tolist()
    if "processing_seconds" in runs[0]:
        means["processing_seconds"] = round(
            float(np.mean([run["processing_seconds"] for run in runs])), 4
        )
        means["standard_deviation"]["processing_seconds"] = round(
            float(np.std([run["processing_seconds"] for run in runs])), 4
        )
    return means


def compare_detectors(
    path: str,
    test_size: float = 0.2,
    contamination: float = 0.05,
    random_state: int = 42,
    repeats: int = 5,
) -> dict[str, Any]:
    if not 2 <= repeats <= 10:
        raise ValueError("repeats must be between 2 and 10")

    df = pd.read_json(path) if path.lower().endswith(".json") else pd.read_csv(path, low_memory=False)
    adapter = choose_adapter(df)
    label_column = adapter.label_column(df)
    if not label_column:
        raise ValueError("A recognized label column is required for comparison")
    labels = _binary_labels(df, label_column)
    if labels.nunique() < 2:
        raise ValueError("The selected label column must contain both normal and positive examples")

    rule_features, _ = adapter.prepare(df)
    comparison_runs = []
    method_runs = {"rule_only": [], "ml_only": [], "hybrid": []}
    features = []
    test_rows = 0
    for run_index in range(repeats):
        seed = (random_state + run_index) % (2**32)
        test_index, ml_predictions, features, ml_seconds = _ml_predictions(
            df, test_size, contamination, seed
        )
        y_true = labels.loc[test_index].to_numpy()
        rule_predictions = _rule_predictions(rule_features).take(
            rule_features.index.get_indexer(test_index)
        )
        hybrid_predictions = np.maximum(rule_predictions, ml_predictions)
        run_methods = {
            "rule_only": _metrics(y_true, rule_predictions),
            "ml_only": {
                **_metrics(y_true, ml_predictions),
                "processing_seconds": round(ml_seconds, 4),
            },
            "hybrid": _metrics(y_true, hybrid_predictions),
        }
        for method, metrics in run_methods.items():
            method_runs[method].append(metrics)
        comparison_runs.append({"random_state": seed, "methods": run_methods})
        test_rows = len(test_index)

    return {
        "dataset": {"rows": len(df), "columns": len(df.columns), "adapter": adapter.name, "label_column": label_column},
        "evaluation": {
            "test_rows": test_rows,
            "total_test_predictions": test_rows * repeats,
            "train_rows": len(df) - test_rows,
            "repeats": repeats,
            "positive_rows": int(labels.sum()),
            "features": features,
            "random_state": random_state,
            "test_size": test_size,
            "contamination": contamination,
            "seeds": [run["random_state"] for run in comparison_runs],
            "methods": {
                method: _aggregate_metrics(runs)
                for method, runs in method_runs.items()
            },
            "runs": comparison_runs,
        },
        "limitations": [
            "Labels are converted to positive when they match: 1, attack, anomaly, malicious, abnormal, true, or yes.",
            "Rule-only evaluation uses the platform's normalized event fields and configured detection patterns.",
            "Isolation Forest is unsupervised; these metrics compare anomaly predictions with labels and do not prove causation.",
            "Metrics are the mean across reproducible held-out splits; standard deviation summarizes variation between seeds.",
        ],
    }
