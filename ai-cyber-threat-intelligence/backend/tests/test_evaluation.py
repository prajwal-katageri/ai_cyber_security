import pandas as pd

from app.ml.evaluation import compare_detectors


def test_detector_comparison_excludes_target_columns_from_rule_predictions(tmp_path):
    rows = [
        {
            "event_type": "web_request",
            "auth_result": "success",
            "source_ip": "203.0.113.10",
            "request_count": 2,
            "destination_port": 443,
            "label": "attack" if index % 2 else "normal",
            "attack_cat": "malware" if index % 2 else "Normal",
        }
        for index in range(40)
    ]
    dataset_path = tmp_path / "target-labels.csv"
    pd.DataFrame(rows).to_csv(dataset_path, index=False)

    result = compare_detectors(str(dataset_path), repeats=2)

    assert result["evaluation"]["positive_rows"] == 20
    assert result["evaluation"]["methods"]["rule_only"]["positive_predictions"] == 0
