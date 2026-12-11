"""
On-Demand Explainable AI (TreeSHAP) Module.

Implements Section 2.3 and 7.3:
- Never computed automatically unless requested by the user.
- Uses shap.TreeExplainer if installed, otherwise uses XGBoost's native exact
  TreeSHAP (pred_contribs=True) or tree/linear contribution fallback.
- Includes explicit model-explanation limitations without claiming causal proof.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np
import xgboost as xgb

from app.ml.feature_extraction import FEATURE_DESCRIPTIONS, FEATURE_NAMES

LIMITATIONS = [
    "Feature attributions show statistical contributions to the URL classifier's score, not causal proof of malicious intent.",
    "The ML model inspects URL lexical, structural, and character sequence patterns only; it does not evaluate webpage HTML content.",
    "False positives or false negatives can occur on novel benign patterns or compromised legitimate domains.",
]


def compute_shap_explanation(
    model: Any,
    model_name: str,
    feature_values: Dict[str, float],
    feature_vector: List[float],
    prob_unsafe: float,
    feature_names: Optional[List[str]] = None,
    feature_descriptions: Optional[Dict[str, str]] = None,
    top_k: int = 5,
) -> Dict[str, Any]:
    names = feature_names or FEATURE_NAMES
    descriptions = feature_descriptions or FEATURE_DESCRIPTIONS
    x_arr = np.asarray([feature_vector], dtype=np.float32)
    base_value = 0.0
    method = "xgboost_native_treeshap"
    shap_vals: np.ndarray

    try:
        import shap  # type: ignore

        explainer = shap.TreeExplainer(model)
        sv = explainer.shap_values(x_arr)
        if isinstance(sv, list):
            shap_vals = np.asarray(sv[1][0], dtype=float).ravel()
            ev = np.asarray(explainer.expected_value).ravel()
            base_value = float(ev[1] if len(ev) > 1 else ev[0])
        else:
            sv_arr = np.asarray(sv, dtype=float)
            ev = np.asarray(explainer.expected_value).ravel()
            if sv_arr.ndim == 3:
                # Shape: (n_samples, n_features, n_classes)
                shap_vals = sv_arr[0, :, -1].ravel()
                base_value = float(ev[1] if len(ev) > 1 else ev[0])
            else:
                shap_vals = sv_arr[0].ravel()
                base_value = float(ev[0])
        method = "shap.TreeExplainer"
    except Exception:
        if isinstance(model, xgb.XGBClassifier):
            booster = model.get_booster()
            dmat = xgb.DMatrix(x_arr)
            contribs = booster.predict(dmat, pred_contribs=True)[0]
            shap_vals = np.asarray(contribs[:-1], dtype=float)
            base_value = float(contribs[-1])
            method = "xgboost_native_treeshap"
        elif hasattr(model, "feature_importances_"):
            importances = np.asarray(model.feature_importances_, dtype=float)
            sign = 1.0 if prob_unsafe >= 0.5 else -1.0
            shap_vals = importances * sign * (np.asarray(feature_vector, dtype=float) > 0).astype(float)
            base_value = 0.5
            method = "tree_importance_attribution"
        else:
            shap_vals = np.zeros(len(names), dtype=float)
            base_value = 0.5
            method = "fallback_attribution"

    contributions = []
    for idx, fname in enumerate(names):
        impact = round(float(shap_vals[idx]), 4)
        direction = "neutral"
        if impact > 0.01:
            direction = "risk_increasing"
        elif impact < -0.01:
            direction = "risk_decreasing"
        contributions.append({
            "feature": fname,
            "description": descriptions.get(fname, fname),
            "value": round(float(feature_values.get(fname, 0.0)), 4),
            "shap_impact": impact,
            "direction": direction,
        })

    risk_increasing = sorted(
        [c for c in contributions if c["direction"] == "risk_increasing"],
        key=lambda c: c["shap_impact"],
        reverse=True,
    )[:top_k]

    risk_decreasing = sorted(
        [c for c in contributions if c["direction"] == "risk_decreasing"],
        key=lambda c: c["shap_impact"],
    )[:top_k]

    return {
        "method": method,
        "model_name": model_name,
        "base_value": round(base_value, 4),
        "prediction_probability": round(float(prob_unsafe), 4),
        "top_risk_increasing": risk_increasing,
        "top_risk_decreasing": risk_decreasing,
        "limitations": LIMITATIONS,
    }
