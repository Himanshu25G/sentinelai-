"""
ML Inference Service.

Loads the trained SentinelAI multi-view ensemble artifact
(40 tabular features + host/path/full char n-gram sub-models + weighted ensemble + calibrator),
computes phishing probability, distinct model confidence, and on-demand TreeSHAP explanations.
"""

from __future__ import annotations

import json
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import joblib
import numpy as np

from app.config import settings
from app.ml.explainer import compute_shap_explanation
from app.ml.feature_extraction import FEATURE_DESCRIPTIONS, FEATURE_NAMES, extract_features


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
    _CACHE_MAX = 2048

    def __init__(self) -> None:
        self._artifact: Optional[Dict[str, Any]] = None
        self._eval_report: Optional[Dict[str, Any]] = None
        self._pred_cache: OrderedDict[tuple[str, bool], MLPredictionResult] = OrderedDict()
        self.load()

    def load(self) -> None:
        self._pred_cache.clear()
        if settings.model_path.exists():
            self._artifact = joblib.load(settings.model_path)
            if isinstance(self._artifact, dict):
                primary = self._artifact.get("model")
                if hasattr(primary, "n_jobs"):
                    primary.n_jobs = 1
                ens = self._artifact.get("ensemble_models")
                if isinstance(ens, dict):
                    for sub_clf, _w in ens.values():
                        if hasattr(sub_clf, "n_jobs"):
                            sub_clf.n_jobs = 1
        if settings.eval_report_path.exists():
            self._eval_report = json.loads(settings.eval_report_path.read_text(encoding="utf-8"))

    @property
    def is_loaded(self) -> bool:
        return self._artifact is not None and "model" in self._artifact

    def predict(self, url: str, include_explanation: bool = False) -> MLPredictionResult:
        cache_key = (url, bool(include_explanation))
        cached = self._pred_cache.get(cache_key)
        if cached is not None:
            self._pred_cache.move_to_end(cache_key)
            return cached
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

        enriched_features = dict(features)

        # v3.0 multi-view n-gram sub-models (host, path+query, full URL)
        ngram_models = artifact.get("ngram_models")
        if isinstance(ngram_models, dict):
            parsed = urlparse(url)
            host_txt = (parsed.hostname or "").lower()
            path_txt = (f"{parsed.path or '/'}?{parsed.query}" if parsed.query else (parsed.path or "/")).lower()
            full_txt = url.lower()
            view_inputs = {
                "host_ngram_prob": host_txt,
                "path_ngram_prob": path_txt,
                "full_ngram_prob": full_txt,
            }
            for fname, sub_model in ngram_models.items():
                txt = view_inputs.get(fname, full_txt)
                enriched_features[fname] = round(float(sub_model.predict_proba([txt])[0, 1]), 6)

        # Backwards compatibility with v2.0 single char_ngram_model
        char_ngram_model = artifact.get("char_ngram_model")
        if char_ngram_model is not None:
            enriched_features["char_ngram_prob"] = round(
                float(char_ngram_model.predict_proba([url])[0, 1]), 6
            )

        feature_order = artifact.get("model_feature_names") or artifact.get("feature_names", FEATURE_NAMES)
        feature_descriptions = artifact.get("feature_descriptions", FEATURE_DESCRIPTIONS)
        vec = [float(enriched_features.get(name, 0.0)) for name in feature_order]
        x_arr = np.asarray([vec], dtype=np.float32)

        ensemble_models = artifact.get("ensemble_models")
        if isinstance(ensemble_models, dict) and ensemble_models:
            raw_prob_unsafe = sum(
                float(weight) * float(sub_clf.predict_proba(x_arr)[0, 1])
                for sub_clf, weight in ensemble_models.values()
            )
        else:
            raw_prob_unsafe = float(model.predict_proba(x_arr)[0, 1])

        calibrator = artifact.get("calibrator")
        if calibrator is not None:
            eps = 1e-6
            clipped = float(np.clip(raw_prob_unsafe, eps, 1.0 - eps))
            logit = np.asarray([[np.log(clipped / (1.0 - clipped))]])
            prob_unsafe = float(calibrator.predict_proba(logit)[0, 1])
        else:
            prob_unsafe = raw_prob_unsafe

        ml_risk_score = round(prob_unsafe * 100.0, 2)
        model_confidence = round(max(prob_unsafe, 1.0 - prob_unsafe), 4)

        explanation = None
        if include_explanation:
            explanation = compute_shap_explanation(
                model=model,
                model_name=model_name,
                feature_values=enriched_features,
                feature_vector=vec,
                prob_unsafe=prob_unsafe,
                feature_names=list(feature_order),
                feature_descriptions=feature_descriptions,
            )

        result = MLPredictionResult(
            available=True,
            model_name=model_name,
            prob_unsafe=round(prob_unsafe, 4),
            ml_risk_score=ml_risk_score,
            model_confidence=model_confidence,
            features=enriched_features,
            explanation=explanation,
        )
        self._pred_cache[cache_key] = result
        if len(self._pred_cache) > self._CACHE_MAX:
            self._pred_cache.popitem(last=False)
        return result

    def get_metrics(self) -> Dict[str, Any]:
        if self._eval_report:
            return self._eval_report
        return {"status": "unavailable", "detail": "Evaluation report not generated yet."}


ml_service = MLService()
