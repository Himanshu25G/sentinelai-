"""
ML Inference Service.

Loads the trained SentinelAI model artifact, computes phishing probability,
distinct model confidence, and on-demand TreeSHAP explanations.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, Optional

import joblib
import numpy as np

from app.config import settings
from app.ml.explainer import compute_shap_explanation
from app.ml.feature_extraction import FEATURE_NAMES, extract_features


@dataclass
class MLPredictionResult:
    available: bool
    model_name: str
    prob_unsafe: Optional[float]
    ml_risk_score: Optional[float]  # 0–100
    model_confidence: Optional[float]  # 0.5–1.0 (certainty regardless of class)
    features: Dict[str, float]
    explanation: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


class MLService:
    def __init__(self) -> None:
        self._artifact: Optional[Dict[str, Any]] = None
        self._eval_report: Optional[Dict[str, Any]] = None
        self.load()

    def load(self) -> None:
        if settings.model_path.exists():
            self._artifact = joblib.load(settings.model_path)
        if settings.eval_report_path.exists():
            self._eval_report = json.loads(settings.eval_report_path.read_text(encoding="utf-8"))

    @property
    def is_loaded(self) -> bool:
        return self._artifact is not None and "model" in self._artifact

    def predict(self, url: str, include_explanation: bool = False) -> MLPredictionResult:
        features = extract_features(url)
        if not self.is_loaded:
            return MLPredictionResult(
                available=False,
                model_name="unavailable",
                prob_unsafe=None,
                ml_risk_score=None,
                model_confidence=None,
                features=features,
                error="Trained ML model artifact not found",
            )

        artifact = self._artifact
        assert artifact is not None
        model = artifact["model"]
        model_name = str(artifact.get("model_name", "unknown"))
        feature_order = artifact.get("feature_names", FEATURE_NAMES)
        vec = [float(features[name]) for name in feature_order]
        x_arr = np.asarray([vec], dtype=np.float32)

        proba = model.predict_proba(x_arr)[0]
        prob_unsafe = float(proba[1])
        ml_risk_score = round(prob_unsafe * 100.0, 2)
        # Distinct model confidence (how far from decision boundary 0.5)
        model_confidence = round(max(prob_unsafe, 1.0 - prob_unsafe), 4)

        explanation = None
        if include_explanation:
            explanation = compute_shap_explanation(
                model=model,
                model_name=model_name,
                feature_values=features,
                feature_vector=vec,
                prob_unsafe=prob_unsafe,
            )

        return MLPredictionResult(
            available=True,
            model_name=model_name,
            prob_unsafe=round(prob_unsafe, 4),
            ml_risk_score=ml_risk_score,
            model_confidence=model_confidence,
            features=features,
            explanation=explanation,
        )

    def get_metrics(self) -> Dict[str, Any]:
        if self._eval_report:
            return self._eval_report
        return {"status": "unavailable", "detail": "Evaluation report not generated yet."}


ml_service = MLService()
