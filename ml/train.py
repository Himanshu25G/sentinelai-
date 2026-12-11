"""
SentinelAI ML Training v4.0 — Regularized Multi-View Char N-Gram + LightGBM/XGBoost/RF/ET Ensemble.

Key improvements over v3.0:
- Trained on ~64k+ clean, shortcut-free, domain-capped real URLs.
- Reduced n-gram overfitting (`min_df=6`, `C=1.0`, `max_features=20000`) so short/modern
  domains do not suffer extreme probability spikes.
- Adds GroupKFold-tuned LightGBM alongside regularized XGBoost, Random Forest, and Extra Trees.
- Derives ensemble blend weights via 5-fold GroupKFold OOF inside `train` only (zero val/test leakage).
- Sets `n_jobs=1` on saved tree models before serialization to eliminate single-row thread dispatch lag.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import joblib
import numpy as np
from lightgbm import LGBMClassifier
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupKFold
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
MODEL_VERSION = "4.0.0-multiview-lgbm-ensemble"


def split_url_views(urls: List[str]) -> Tuple[List[str], List[str], List[str]]:
    hosts: List[str] = []
    paths: List[str] = []
    fulls: List[str] = []
    for u in urls:
        p = urlparse(u)
        hosts.append((p.hostname or "").lower())
        pq = f"{p.path or '/'}?{p.query}" if p.query else (p.path or "/")
        paths.append(pq.lower())
        fulls.append(u.lower())
    return hosts, paths, fulls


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
        "brier_score": round(float(brier_score_loss(y_true, y_prob)), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def _build_ngram_pipeline(analyzer: str, ngram_range: Tuple[int, int], max_features: int, c_val: float) -> Pipeline:
    return Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer=analyzer,
                ngram_range=ngram_range,
                min_df=6,
                max_features=max_features,
                sublinear_tf=True,
                lowercase=True,
            ),
        ),
        ("clf", LogisticRegression(C=c_val, max_iter=1000, random_state=42)),
    ])


def _compute_oof_view(
    train_texts: List[str],
    y_train: np.ndarray,
    train_domains: List[str],
    val_texts: List[str],
    test_texts: List[str],
    analyzer: str,
    ngram_range: Tuple[int, int],
    max_features: int,
    c_val: float,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, Pipeline]:
    gkf = GroupKFold(n_splits=5)
    oof_probs = np.zeros(len(train_texts), dtype=np.float32)
    arr = np.asarray(train_texts, dtype=object)
    groups = np.asarray(train_domains, dtype=object)

    for tr_idx, va_idx in gkf.split(arr, y_train, groups=groups):
        pipe = _build_ngram_pipeline(analyzer, ngram_range, max_features, c_val)
        pipe.fit(arr[tr_idx], y_train[tr_idx])
        oof_probs[va_idx] = pipe.predict_proba(arr[va_idx])[:, 1].astype(np.float32)

    full_pipe = _build_ngram_pipeline(analyzer, ngram_range, max_features, c_val)
    full_pipe.fit(train_texts, y_train)
    val_probs = full_pipe.predict_proba(val_texts)[:, 1].astype(np.float32)
    test_probs = full_pipe.predict_proba(test_texts)[:, 1].astype(np.float32)
    return oof_probs, val_probs, test_probs, full_pipe


def _tune_xgboost_groupkfold(
    X_train: np.ndarray,
    y_train: np.ndarray,
    train_domains: List[str],
) -> Tuple[XGBClassifier, Dict[str, Any]]:
    gkf = GroupKFold(n_splits=3)
    groups_arr = np.asarray(train_domains, dtype=object)

    param_grid = [
        {"max_depth": 6, "min_child_weight": 5, "learning_rate": 0.06, "reg_lambda": 4.0, "n_estimators": 320},
        {"max_depth": 7, "min_child_weight": 6, "learning_rate": 0.05, "reg_lambda": 5.0, "n_estimators": 360},
    ]

    best_score = -1.0
    best_params: Dict[str, Any] = param_grid[0]

    for params in param_grid:
        fold_f1s = []
        fold_aucs = []
        for tr_idx, va_idx in gkf.split(X_train, y_train, groups=groups_arr):
            clf = XGBClassifier(
                **params,
                subsample=0.8,
                colsample_bytree=0.8,
                reg_alpha=0.5,
                eval_metric="logloss",
                random_state=42,
                n_jobs=-1,
            )
            clf.fit(X_train[tr_idx], y_train[tr_idx])
            probs = clf.predict_proba(X_train[va_idx])[:, 1]
            preds = (probs >= 0.5).astype(int)
            fold_f1s.append(f1_score(y_train[va_idx], preds, zero_division=0))
            fold_aucs.append(roc_auc_score(y_train[va_idx], probs))

        score = 0.6 * float(np.mean(fold_f1s)) + 0.4 * float(np.mean(fold_aucs))
        if score > best_score:
            best_score = score
            best_params = params

    final_xgb = XGBClassifier(
        **best_params,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_alpha=0.5,
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
    )
    final_xgb.fit(X_train, y_train)
    final_xgb.set_params(n_jobs=1)
    return final_xgb, {**best_params, "cv_composite_score": round(best_score, 4)}


def _tune_lightgbm_groupkfold(
    X_train: np.ndarray,
    y_train: np.ndarray,
    train_domains: List[str],
) -> Tuple[LGBMClassifier, Dict[str, Any]]:
    gkf = GroupKFold(n_splits=3)
    groups_arr = np.asarray(train_domains, dtype=object)

    param_grid = [
        {"num_leaves": 47, "max_depth": 7, "min_child_samples": 35, "learning_rate": 0.05, "n_estimators": 420, "reg_lambda": 4.0},
        {"num_leaves": 63, "max_depth": 8, "min_child_samples": 45, "learning_rate": 0.05, "n_estimators": 460, "reg_lambda": 5.0},
    ]

    best_score = -1.0
    best_params: Dict[str, Any] = param_grid[0]

    for params in param_grid:
        fold_f1s = []
        fold_aucs = []
        for tr_idx, va_idx in gkf.split(X_train, y_train, groups=groups_arr):
            clf = LGBMClassifier(
                **params,
                subsample=0.8,
                subsample_freq=1,
                colsample_bytree=0.8,
                reg_alpha=0.5,
                random_state=42,
                n_jobs=-1,
                verbose=-1,
            )
            clf.fit(X_train[tr_idx], y_train[tr_idx])
            probs = clf.predict_proba(X_train[va_idx])[:, 1]
            preds = (probs >= 0.5).astype(int)
            fold_f1s.append(f1_score(y_train[va_idx], preds, zero_division=0))
            fold_aucs.append(roc_auc_score(y_train[va_idx], probs))

        score = 0.6 * float(np.mean(fold_f1s)) + 0.4 * float(np.mean(fold_aucs))
        if score > best_score:
            best_score = score
            best_params = params

    final_lgb = LGBMClassifier(
        **best_params,
        subsample=0.8,
        subsample_freq=1,
        colsample_bytree=0.8,
        reg_alpha=0.5,
        random_state=42,
        n_jobs=-1,
        verbose=-1,
    )
    final_lgb.fit(X_train, y_train)
    final_lgb.set_params(n_jobs=1)
    return final_lgb, {**best_params, "cv_composite_score": round(best_score, 4)}


def _derive_oof_ensemble_weights(
    X_train: np.ndarray,
    y_train: np.ndarray,
    train_domains: List[str],
    lgb_params: Dict[str, Any],
    xgb_params: Dict[str, Any],
) -> Dict[str, float]:
    """Compute leak-free 3-fold GroupKFold OOF blend weights strictly inside X_train."""
    gkf = GroupKFold(n_splits=3)
    groups_arr = np.asarray(train_domains, dtype=object)

    clean_lgb = {k: v for k, v in lgb_params.items() if k != "cv_composite_score"}
    clean_xgb = {k: v for k, v in xgb_params.items() if k != "cv_composite_score"}

    oof = {m: np.zeros(len(y_train), dtype=np.float32) for m in ("lightgbm", "xgboost", "random_forest", "extra_trees")}

    for tr_idx, va_idx in gkf.split(X_train, y_train, groups=groups_arr):
        m_lgb = LGBMClassifier(**clean_lgb, subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_alpha=0.5, random_state=42, n_jobs=-1, verbose=-1)
        m_xgb = XGBClassifier(**clean_xgb, subsample=0.8, colsample_bytree=0.8, reg_alpha=0.5, eval_metric="logloss", random_state=42, n_jobs=-1)
        m_rf = RandomForestClassifier(n_estimators=160, max_depth=18, min_samples_leaf=5, max_features="sqrt", random_state=42, n_jobs=-1)
        m_et = ExtraTreesClassifier(n_estimators=160, max_depth=20, min_samples_leaf=5, max_features="sqrt", random_state=42, n_jobs=-1)

        for key, clf in (("lightgbm", m_lgb), ("xgboost", m_xgb), ("random_forest", m_rf), ("extra_trees", m_et)):
            clf.fit(X_train[tr_idx], y_train[tr_idx])
            oof[key][va_idx] = clf.predict_proba(X_train[va_idx])[:, 1].astype(np.float32)

    best_score = -1.0
    best_w = {"lightgbm": 0.4, "xgboost": 0.35, "random_forest": 0.15, "extra_trees": 0.10}
    for w_lgb in (0.30, 0.40, 0.50):
        for w_xgb in (0.25, 0.35, 0.45):
            for w_rf in (0.10, 0.15, 0.20):
                w_et = round(1.0 - w_lgb - w_xgb - w_rf, 4)
                if w_et < 0.05 or w_et > 0.30:
                    continue
                p = w_lgb * oof["lightgbm"] + w_xgb * oof["xgboost"] + w_rf * oof["random_forest"] + w_et * oof["extra_trees"]
                f1 = f1_score(y_train, (p >= 0.5).astype(int), zero_division=0)
                auc = roc_auc_score(y_train, p)
                brier = brier_score_loss(y_train, p)
                comp = 0.55 * f1 + 0.45 * auc - 0.15 * brier
                if comp > best_score:
                    best_score = comp
                    best_w = {"lightgbm": w_lgb, "xgboost": w_xgb, "random_forest": w_rf, "extra_trees": w_et}
    return best_w


def _fit_platt_calibrator(raw_val_probs: np.ndarray, y_val: np.ndarray) -> Tuple[LogisticRegression | None, np.ndarray]:
    eps = 1e-6
    clipped = np.clip(raw_val_probs, eps, 1.0 - eps)
    logits = np.log(clipped / (1.0 - clipped)).reshape(-1, 1)
    cal = LogisticRegression(C=1.0, max_iter=500, random_state=42)
    cal.fit(logits, y_val)
    cal_probs = cal.predict_proba(logits)[:, 1]
    if brier_score_loss(y_val, cal_probs) <= brier_score_loss(y_val, raw_val_probs):
        return cal, cal_probs
    return None, raw_val_probs


def apply_calibrator(raw_probs: np.ndarray, calibrator: LogisticRegression | None) -> np.ndarray:
    if calibrator is None:
        return raw_probs
    eps = 1e-6
    clipped = np.clip(raw_probs, eps, 1.0 - eps)
    logits = np.log(clipped / (1.0 - clipped)).reshape(-1, 1)
    return calibrator.predict_proba(logits)[:, 1]


def train_and_evaluate() -> Dict[str, Any]:
    run_preprocessing()
    data = joblib.load(PROCESSED_PATH)

    X_train_base, y_train = data["X_train"], data["y_train"]
    X_val_base, y_val = data["X_val"], data["y_val"]
    X_test_base, y_test = data["X_test"], data["y_test"]
    train_urls, val_urls, test_urls = data["train_urls"], data["val_urls"], data["test_urls"]
    train_domains = data["train_domains"]

    tr_hosts, tr_paths, tr_fulls = split_url_views(train_urls)
    va_hosts, va_paths, va_fulls = split_url_views(val_urls)
    te_hosts, te_paths, te_fulls = split_url_views(test_urls)

    # 1. Regularized leak-free GroupKFold OOF multi-view text sub-models (min_df=6, C=1.0 prevents short-domain spikes)
    tr_host_p, va_host_p, te_host_p, host_ngram_model = _compute_oof_view(
        tr_hosts, y_train, train_domains, va_hosts, te_hosts, "char_wb", (2, 5), 16000, 1.0
    )
    tr_path_p, va_path_p, te_path_p, path_ngram_model = _compute_oof_view(
        tr_paths, y_train, train_domains, va_paths, te_paths, "char_wb", (3, 6), 16000, 1.0
    )
    tr_full_p, va_full_p, te_full_p, full_ngram_model = _compute_oof_view(
        tr_fulls, y_train, train_domains, va_fulls, te_fulls, "char", (3, 5), 20000, 1.0
    )

    X_train = np.column_stack([X_train_base, tr_host_p, tr_path_p, tr_full_p]).astype(np.float32)
    X_val = np.column_stack([X_val_base, va_host_p, va_path_p, va_full_p]).astype(np.float32)
    X_test = np.column_stack([X_test_base, te_host_p, te_path_p, te_full_p]).astype(np.float32)
    ngram_feature_names = ["host_ngram_prob", "path_ngram_prob", "full_ngram_prob"]
    model_feature_names = list(FEATURE_NAMES) + ngram_feature_names

    # 2. Tune GBDTs strictly inside X_train via GroupKFold
    tuned_lgb, lgb_tuning_info = _tune_lightgbm_groupkfold(X_train, y_train, train_domains)
    tuned_xgb, xgb_tuning_info = _tune_xgboost_groupkfold(X_train, y_train, train_domains)
    blend_weights = _derive_oof_ensemble_weights(X_train, y_train, train_domains, lgb_tuning_info, xgb_tuning_info)

    candidates: Dict[str, Any] = {
        "logistic_regression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(C=1.0, max_iter=1000, random_state=42)),
        ]),
        "decision_tree": DecisionTreeClassifier(
            max_depth=9, min_samples_leaf=10, random_state=42
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=220, max_depth=18, min_samples_leaf=5, max_features="sqrt", random_state=42, n_jobs=-1
        ),
        "extra_trees": ExtraTreesClassifier(
            n_estimators=220, max_depth=20, min_samples_leaf=5, max_features="sqrt", random_state=42, n_jobs=-1
        ),
        "xgboost": tuned_xgb,
        "lightgbm": tuned_lgb,
    }

    roles = {
        "char_ngram_multiview": "Regularized multi-view URL character n-gram sub-models (host + path + full)",
        "logistic_regression": "Baseline (hybrid multiview)",
        "decision_tree": "Interpretable comparison (hybrid multiview)",
        "random_forest": "Bagged trees comparison (regularized)",
        "extra_trees": "Randomized trees comparison (regularized)",
        "xgboost": "GroupKFold-tuned XGBoost (regularized)",
        "lightgbm": "GroupKFold-tuned LightGBM (regularized)",
        "hybrid_ensemble": "OOF-weighted ensemble (LightGBM + XGBoost + Random Forest + Extra Trees)",
    }

    va_mv_prob = (va_host_p + va_path_p + va_full_p) / 3.0
    te_mv_prob = (te_host_p + te_path_p + te_full_p) / 3.0
    results: Dict[str, Any] = {
        "char_ngram_multiview": {
            "role": roles["char_ngram_multiview"],
            "validation": compute_classification_metrics(y_val, (va_mv_prob >= 0.5).astype(int), va_mv_prob),
            "holdout_test": compute_classification_metrics(y_test, (te_mv_prob >= 0.5).astype(int), te_mv_prob),
        }
    }

    trained_models: Dict[str, Any] = {}
    train_probs_map: Dict[str, np.ndarray] = {}
    val_probs_map: Dict[str, np.ndarray] = {}
    test_probs_map: Dict[str, np.ndarray] = {}

    for name, model in candidates.items():
        if name not in {"xgboost", "lightgbm"}:
            model.fit(X_train, y_train)
            if hasattr(model, "set_params") and name in {"random_forest", "extra_trees"}:
                model.set_params(n_jobs=1)
        trained_models[name] = model

        tr_prob = model.predict_proba(X_train)[:, 1]
        val_prob = model.predict_proba(X_val)[:, 1]
        test_prob = model.predict_proba(X_test)[:, 1]
        train_probs_map[name] = tr_prob
        val_probs_map[name] = val_prob
        test_probs_map[name] = test_prob

        tr_m = compute_classification_metrics(y_train, (tr_prob >= 0.5).astype(int), tr_prob)
        va_m = compute_classification_metrics(y_val, (val_prob >= 0.5).astype(int), val_prob)
        te_m = compute_classification_metrics(y_test, (test_prob >= 0.5).astype(int), test_prob)
        results[name] = {
            "role": roles[name],
            "train": tr_m,
            "validation": va_m,
            "holdout_test": te_m,
            "generalization_gap_f1": round(tr_m["f1_score"] - te_m["f1_score"], 4),
        }

    ens_tr_prob = sum(w * train_probs_map[m] for m, w in blend_weights.items())
    ens_val_prob = sum(w * val_probs_map[m] for m, w in blend_weights.items())
    ens_test_prob = sum(w * test_probs_map[m] for m, w in blend_weights.items())

    ens_tr_m = compute_classification_metrics(y_train, (ens_tr_prob >= 0.5).astype(int), ens_tr_prob)
    ens_va_m = compute_classification_metrics(y_val, (ens_val_prob >= 0.5).astype(int), ens_val_prob)
    ens_te_m = compute_classification_metrics(y_test, (ens_test_prob >= 0.5).astype(int), ens_test_prob)
    results["hybrid_ensemble"] = {
        "role": roles["hybrid_ensemble"],
        "weights": blend_weights,
        "train": ens_tr_m,
        "validation": ens_va_m,
        "holdout_test": ens_te_m,
        "generalization_gap_f1": round(ens_tr_m["f1_score"] - ens_te_m["f1_score"], 4),
    }

    selection_order = ["hybrid_ensemble", "lightgbm", "xgboost", "random_forest", "extra_trees"]
    best_name = max(
        selection_order,
        key=lambda m: (
            results[m]["validation"]["f1_score"],
            results[m]["validation"]["roc_auc"],
            -results[m]["validation"]["false_positive_rate"],
        ),
    )

    if best_name == "hybrid_ensemble":
        raw_val_probs = ens_val_prob
        raw_test_probs = ens_test_prob
        shap_primary_model = trained_models["lightgbm"]
        ensemble_models = {m: (trained_models[m], w) for m, w in blend_weights.items()}
    else:
        raw_val_probs = val_probs_map[best_name]
        raw_test_probs = test_probs_map[best_name]
        shap_primary_model = trained_models[best_name]
        ensemble_models = None

    calibrator, cal_val_probs = _fit_platt_calibrator(raw_val_probs, y_val)
    cal_test_probs = apply_calibrator(raw_test_probs, calibrator)

    if calibrator is not None:
        results[best_name]["holdout_test_calibrated"] = compute_classification_metrics(
            y_test, (cal_test_probs >= 0.5).astype(int), cal_test_probs
        )

    calibrated_thresholds = {
        "safe_max": 29,
        "suspicious_max": 69,
        "unsafe_min": 70,
        "uncertain_prob_low": 0.35,
        "uncertain_prob_high": 0.65,
        "validation_p10_score": round(float(np.percentile(cal_val_probs * 100.0, 10)), 2),
        "validation_p90_score": round(float(np.percentile(cal_val_probs * 100.0, 90)), 2),
    }

    SAVED_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    background_sample = X_train[: min(100, len(X_train))]

    all_descriptions = {
        **FEATURE_DESCRIPTIONS,
        "host_ngram_prob": "Character n-gram (2-5) hostname risk score",
        "path_ngram_prob": "Character n-gram (3-6) URL path/query risk score",
        "full_ngram_prob": "Character n-gram (3-5) full URL sequence risk score",
    }

    artifact = {
        "model": shap_primary_model,
        "ensemble_models": ensemble_models,
        "ngram_models": {
            "host_ngram_prob": host_ngram_model,
            "path_ngram_prob": path_ngram_model,
            "full_ngram_prob": full_ngram_model,
        },
        "calibrator": calibrator,
        "model_name": best_name,
        "model_version": MODEL_VERSION,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "feature_names": FEATURE_NAMES,
        "model_feature_names": model_feature_names,
        "feature_descriptions": all_descriptions,
        "feature_medians": {
            fname: round(float(np.median(X_train[:, idx])), 6)
            for idx, fname in enumerate(model_feature_names)
        },
        "background_sample": background_sample,
        "calibrated_thresholds": calibrated_thresholds,
        "holdout_test_metrics": results[best_name]["holdout_test"],
    }
    joblib.dump(artifact, MODEL_PATH)

    feature_schema = {
        "version": MODEL_VERSION,
        "base_feature_count": len(FEATURE_NAMES),
        "model_feature_count": len(model_feature_names),
        "features": [
            {"name": fname, "description": all_descriptions[fname], "type": "float"}
            for fname in model_feature_names
        ],
    }
    FEATURE_SCHEMA_PATH.write_text(json.dumps(feature_schema, indent=2), encoding="utf-8")

    report = {
        "selected_model": best_name,
        "model_version": MODEL_VERSION,
        "selection_criterion": "Validation F1-score, ROC-AUC, and low False Positive Rate (hyperparameters & weights tuned strictly inside train GroupKFold)",
        "lgb_groupkfold_tuning": lgb_tuning_info,
        "xgb_groupkfold_tuning": xgb_tuning_info,
        "ensemble_weights": blend_weights,
        "platt_calibration_applied": calibrator is not None,
        "trained_at": artifact["trained_at"],
        "split_sizes": {
            "train": int(len(X_train)),
            "validation": int(len(X_val)),
            "holdout_test": int(len(X_test)),
        },
        "models": results,
        "calibrated_thresholds": calibrated_thresholds,
        "limitations": [
            "Model evaluates URL lexical, hostname, structural, and multi-view char n-gram signals only; it does not inspect live page HTML/DOM.",
            "A compromised legitimate domain without deceptive URL patterns may receive a low ML risk score unless flagged by threat intelligence.",
            "SHAP/feature attributions reflect statistical associations in training data, not causal proof of malicious intent.",
            "Missing or unavailable external threat/domain intelligence must result in INCONCLUSIVE rather than assuming safety.",
        ],
    }
    EVAL_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Selected model: {best_name} ({MODEL_VERSION}) | weights={blend_weights} | calibrated={calibrator is not None}")
    print(json.dumps(results[best_name]["holdout_test"], indent=2))
    print(f"Train/Val/Holdout F1: {ens_tr_m['f1_score']} / {ens_va_m['f1_score']} / {ens_te_m['f1_score']} (gap={results['hybrid_ensemble']['generalization_gap_f1']})")
    return report


if __name__ == "__main__":
    train_and_evaluate()
