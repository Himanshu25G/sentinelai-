"""
SentinelAI ML Training & Evaluation Pipeline.

Implements Section 7.3 of the SentinelAI specification:
- Trains Logistic Regression (baseline), Decision Tree (interpretable),
  Random Forest (primary candidate), and XGBoost (advanced comparison).
- Evaluates Precision, Recall, F1-score, ROC-AUC, Confusion Matrix, FPR, and FNR
  on a domain-grouped holdout test set.
- Saves the selected model, feature schema, and evaluation/limitations report.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from feature_extraction import FEATURE_DESCRIPTIONS, FEATURE_NAMES
from preprocessing import PROCESSED_PATH, run_preprocessing

SAVED_MODEL_DIR = ML_DIR / "saved_model"
MODEL_PATH = SAVED_MODEL_DIR / "sentinel_model.joblib"
EVAL_REPORT_PATH = SAVED_MODEL_DIR / "evaluation_report.json"
FEATURE_SCHEMA_PATH = SAVED_MODEL_DIR / "feature_schema.json"


def compute_classification_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> Dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def train_and_evaluate() -> Dict[str, Any]:
    if not PROCESSED_PATH.exists():
        run_preprocessing()

    data = joblib.load(PROCESSED_PATH)
    X_train, y_train = data["X_train"], data["y_train"]
    X_val, y_val = data["X_val"], data["y_val"]
    X_test, y_test = data["X_test"], data["y_test"]

    candidates: Dict[str, Any] = {
        "logistic_regression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=1000, random_state=42)),
        ]),
        "decision_tree": DecisionTreeClassifier(
            max_depth=8, min_samples_leaf=5, random_state=42
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=200, max_depth=12, min_samples_leaf=2, random_state=42, n_jobs=-1
        ),
        "xgboost": XGBClassifier(
            n_estimators=200,
            max_depth=5,
            learning_rate=0.08,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="logloss",
            random_state=42,
        ),
    }

    roles = {
        "logistic_regression": "Baseline",
        "decision_tree": "Interpretable comparison",
        "random_forest": "Primary candidate",
        "xgboost": "Advanced comparison",
    }

    results: Dict[str, Any] = {}
    trained_models: Dict[str, Any] = {}

    for name, model in candidates.items():
        model.fit(X_train, y_train)
        trained_models[name] = model

        val_prob = model.predict_proba(X_val)[:, 1]
        val_pred = (val_prob >= 0.5).astype(int)
        val_metrics = compute_classification_metrics(y_val, val_pred, val_prob)

        test_prob = model.predict_proba(X_test)[:, 1]
        test_pred = (test_prob >= 0.5).astype(int)
        test_metrics = compute_classification_metrics(y_test, test_pred, test_prob)

        results[name] = {
            "role": roles[name],
            "validation": val_metrics,
            "holdout_test": test_metrics,
        }

    # Select model using validation F1 & ROC-AUC (not accuracy alone), preferring tree ensemble for SHAP
    selection_order = ["xgboost", "random_forest", "decision_tree", "logistic_regression"]
    best_name = max(
        selection_order,
        key=lambda m: (
            results[m]["validation"]["f1_score"],
            results[m]["validation"]["roc_auc"],
            -results[m]["validation"]["false_positive_rate"],
        ),
    )
    best_model = trained_models[best_name]

    # Calibrate risk thresholds on validation probabilities
    val_probs_best = best_model.predict_proba(X_val)[:, 1] * 100.0
    calibrated_thresholds = {
        "safe_max": 29,
        "suspicious_max": 69,
        "unsafe_min": 70,
        "uncertain_prob_low": 0.35,
        "uncertain_prob_high": 0.65,
        "validation_p10_score": round(float(np.percentile(val_probs_best, 10)), 2),
        "validation_p90_score": round(float(np.percentile(val_probs_best, 90)), 2),
    }

    SAVED_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    background_sample = X_train[: min(100, len(X_train))]

    artifact = {
        "model": best_model,
        "model_name": best_name,
        "model_version": "1.0.0",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "feature_names": FEATURE_NAMES,
        "feature_descriptions": FEATURE_DESCRIPTIONS,
        "feature_medians": {
            fname: round(float(np.median(X_train[:, idx])), 6)
            for idx, fname in enumerate(FEATURE_NAMES)
        },
        "background_sample": background_sample,
        "calibrated_thresholds": calibrated_thresholds,
        "holdout_test_metrics": results[best_name]["holdout_test"],
    }
    joblib.dump(artifact, MODEL_PATH)

    feature_schema = {
        "version": "1.0.0",
        "feature_count": len(FEATURE_NAMES),
        "features": [
            {"name": fname, "description": FEATURE_DESCRIPTIONS[fname], "type": "float"}
            for fname in FEATURE_NAMES
        ],
    }
    FEATURE_SCHEMA_PATH.write_text(json.dumps(feature_schema, indent=2), encoding="utf-8")

    report = {
        "selected_model": best_name,
        "selection_criterion": "Validation F1-score, ROC-AUC, and low False Positive Rate (never accuracy alone)",
        "trained_at": artifact["trained_at"],
        "split_sizes": {
            "train": int(len(X_train)),
            "validation": int(len(X_val)),
            "holdout_test": int(len(X_test)),
        },
        "models": results,
        "calibrated_thresholds": calibrated_thresholds,
        "limitations": [
            "Model evaluates URL lexical, hostname, and structural signals only; it does not inspect live page HTML/DOM.",
            "A compromised legitimate domain without deceptive URL patterns may receive a low ML risk score unless flagged by threat intelligence.",
            "SHAP/feature attributions reflect statistical associations in training data, not causal proof of malicious intent.",
            "Missing or unavailable external threat/domain intelligence must result in INCONCLUSIVE rather than assuming safety.",
        ],
    }
    EVAL_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Selected model: {best_name}")
    print(json.dumps(results[best_name]["holdout_test"], indent=2))
    return report


if __name__ == "__main__":
    train_and_evaluate()
