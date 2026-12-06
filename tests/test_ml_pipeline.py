"""Tests for SentinelAI ML feature extraction, preprocessing, and trained artifacts."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib

ROOT = Path(__file__).resolve().parents[1]
ML_DIR = ROOT / "ml"
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from feature_extraction import FEATURE_NAMES, extract_feature_vector, extract_features, parse_url_info
from preprocessing import create_domain_grouped_splits, load_and_clean_dataset


def test_feature_extraction_determinism_and_signals():
    legit_url = "https://docs.python.org/3/library/urllib.parse.html"
    phish_url = "http://192.168.10.25/paypal/verify-account/login.php?otp=1"

    f_legit = extract_features(legit_url)
    f_phish = extract_features(phish_url)
    vec_phish = extract_feature_vector(phish_url)

    assert len(vec_phish) == len(FEATURE_NAMES)
    assert f_legit["is_https"] == 1.0
    assert f_legit["is_ip_literal"] == 0.0
    assert f_phish["is_ip_literal"] == 1.0
    assert f_phish["has_brand_impersonation"] == 1.0
    assert f_phish["suspicious_keyword_count"] >= 2.0


def test_domain_grouped_splits_have_zero_leakage():
    df = load_and_clean_dataset()
    train_df, val_df, test_df = create_domain_grouped_splits(df)

    train_d = set(train_df["registered_domain"])
    val_d = set(val_df["registered_domain"])
    test_d = set(test_df["registered_domain"])

    assert train_d.isdisjoint(test_d)
    assert train_d.isdisjoint(val_d)
    assert val_d.isdisjoint(test_d)


def test_saved_model_and_evaluation_report_exist():
    model_path = ML_DIR / "saved_model" / "sentinel_model.joblib"
    report_path = ML_DIR / "saved_model" / "evaluation_report.json"

    assert model_path.exists()
    assert report_path.exists()

    artifact = joblib.load(model_path)
    assert "model" in artifact
    assert artifact["feature_names"] == FEATURE_NAMES

    report = json.loads(report_path.read_text(encoding="utf-8"))
    for candidate in ("logistic_regression", "decision_tree", "random_forest", "xgboost"):
        assert candidate in report["models"]
        metrics = report["models"][candidate]["holdout_test"]
        assert all(k in metrics for k in ("precision", "recall", "f1_score", "roc_auc", "confusion_matrix"))
