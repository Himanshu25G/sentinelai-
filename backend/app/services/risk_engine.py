"""
SentinelAI Risk Assessment Engine.

Implements Section 7.1:
  R = 0.50*M + 0.30*T + 0.20*D
where M = ML risk (0-100), T = Threat-intel risk (0-100), D = URL/domain indicator risk (0-100).
- Confirmed malicious threat match triggers UNSAFE independently.
- Returns INCONCLUSIVE when model is unavailable/uncertain or domain evidence is insufficient.
- Never assumes absence from a threat feed or HTTPS equals safety.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.config import settings
from app.ml.feature_extraction import ParsedURLInfo
from app.services.domain_intel import compute_url_domain_indicator_risk, get_tranco_rank
from app.services.ml_service import MLPredictionResult
from app.services.threat_intel import ThreatCheckResult


@dataclass
class RiskAssessment:
    verdict: str  # SAFE | SUSPICIOUS | UNSAFE | INCONCLUSIVE
    risk_score: Optional[float]
    model_confidence: Optional[float]
    score_breakdown: Dict[str, Optional[float]]
    checks: Dict[str, Any]
    reasons: List[str]


def assess_risk(
    parsed: ParsedURLInfo,
    ml_res: MLPredictionResult,
    threat_res: ThreatCheckResult,
) -> RiskAssessment:
    reasons: List[str] = []
    d_score = compute_url_domain_indicator_risk(ml_res.features, parsed)
    tranco_rank = get_tranco_rank(parsed.registered_domain, parsed.hostname)
    m_score = ml_res.ml_risk_score
    t_score = threat_res.threat_risk_score

    checks: Dict[str, Any] = {
        "https": parsed.scheme == "https",
        "known_threat": threat_res.match_status,
        "threat_source": threat_res.source,
        "ml_model_available": ml_res.available,
        "ml_model_name": ml_res.model_name,
        "is_ip_literal": parsed.is_ip_literal,
        "is_url_shortener": bool(ml_res.features.get("is_url_shortener", 0.0)),
        "tranco_rank": tranco_rank,
    }

    # Build human-readable indicator reasons
    if threat_res.confirmed_malicious:
        reasons.append(f"Confirmed threat match from {threat_res.source} ({threat_res.category or 'malicious'}).")
    elif threat_res.match_status == "unknown":
        reasons.append("Live threat-intelligence reputation is UNKNOWN (local cache only or feed unavailable).")

    if ml_res.features.get("has_brand_impersonation", 0.0) == 1.0:
        reasons.append("Known brand name appears outside its official registered domain.")
    if ml_res.features.get("is_ip_literal", 0.0) == 1.0:
        reasons.append("URL uses a raw IP address instead of a domain name.")
    if ml_res.features.get("has_punycode", 0.0) == 1.0:
        reasons.append("Hostname uses Punycode (xn--) encoding, which can mask homoglyph spoofing.")
    if ml_res.features.get("at_symbol_count", 0.0) > 0:
        reasons.append("URL contains '@' symbol, which can obscure the true destination host.")
    if ml_res.features.get("has_double_slash_redirect", 0.0) == 1.0:
        reasons.append("URL path/query contains '//' redirect pattern.")
    if ml_res.features.get("is_suspicious_tld", 0.0) == 1.0:
        reasons.append(f"Top-level domain '.{parsed.tld}' is commonly abused in phishing campaigns.")
    if ml_res.features.get("is_url_shortener", 0.0) == 1.0:
        reasons.append("URL uses a link-shortening service that hides the final destination.")
    if ml_res.features.get("suspicious_keyword_count", 0.0) >= 2:
        reasons.append("Multiple credential or urgency keywords detected in URL.")
    if parsed.scheme != "https":
        reasons.append("Connection does not use HTTPS encryption.")

    # 1. Confirmed malicious threat match overrides weighted score
    if threat_res.confirmed_malicious:
        weighted = (
            settings.weight_ml * (m_score if m_score is not None else 85.0)
            + settings.weight_threat * 100.0
            + settings.weight_domain * d_score
        )
        final_score = round(max(weighted, 90.0), 2)
        return RiskAssessment(
            verdict="UNSAFE",
            risk_score=final_score,
            model_confidence=ml_res.model_confidence,
            score_breakdown={"ml_risk": m_score, "threat_risk": t_score, "domain_indicator_risk": d_score},
            checks=checks,
            reasons=reasons,
        )

    # 2. If ML model is unavailable or hostname is missing -> INCONCLUSIVE
    if not ml_res.available or m_score is None or not parsed.hostname:
        reasons.insert(0, "Insufficient signals or ML engine unavailable; risk cannot be verified.")
        return RiskAssessment(
            verdict="INCONCLUSIVE",
            risk_score=None,
            model_confidence=ml_res.model_confidence,
            score_breakdown={"ml_risk": m_score, "threat_risk": t_score, "domain_indicator_risk": d_score},
            checks=checks,
            reasons=reasons,
        )

    # 3. Calculate weighted risk R = 0.50M + 0.30T + 0.20D (or normalized M+D if T is UNKNOWN)
    if t_score is not None:
        raw_score = (
            settings.weight_ml * m_score
            + settings.weight_threat * t_score
            + settings.weight_domain * d_score
        )
    else:
        available_weight = settings.weight_ml + settings.weight_domain
        raw_score = (settings.weight_ml * m_score + settings.weight_domain * d_score) / available_weight

    risk_score = round(min(100.0, max(0.0, raw_score)), 2)

    # 4. Inconclusive path: uncertain ML prediction or unverified reserved/unknown domain without overt attack proof
    prob = ml_res.prob_unsafe if ml_res.prob_unsafe is not None else 0.5
    is_established_tranco = tranco_rank is not None and tranco_rank <= 50_000 and d_score < 20.0 and prob < 0.70
    if is_established_tranco:
        risk_score = round(min(risk_score, 24.0), 2)
        reasons.insert(
            0,
            f"Established domain reputation verified (Tranco rank #{tranco_rank:,}; not listed in cached phishing feeds).",
        )

    is_uncertain_model = (0.35 <= prob <= 0.65) and not is_established_tranco
    is_unverifiable_tld = parsed.tld in {"invalid", "local", "internal", ""}
    has_overt_attack_signal = any(
        ml_res.features.get(flag, 0.0) > 0.0
        for flag in ("is_ip_literal", "has_brand_impersonation", "at_symbol_count", "has_punycode")
    )

    if (is_uncertain_model and d_score < 45.0) or (is_unverifiable_tld and not has_overt_attack_signal):
        reasons.insert(
            0,
            "Model prediction is uncertain or domain cannot be externally verified; returning INCONCLUSIVE rather than assuming safety.",
        )
        return RiskAssessment(
            verdict="INCONCLUSIVE",
            risk_score=risk_score,
            model_confidence=ml_res.model_confidence,
            score_breakdown={"ml_risk": m_score, "threat_risk": t_score, "domain_indicator_risk": d_score},
            checks=checks,
            reasons=reasons,
        )

    # 5. Map calibrated score ranges (Section 7.1): 0-29 SAFE, 30-69 SUSPICIOUS, 70-100 UNSAFE
    if risk_score >= 70.0:
        verdict = "UNSAFE"
        if not any("ML" in r for r in reasons):
            reasons.insert(0, f"High combined risk score ({risk_score}/100) driven by ML & URL risk indicators.")
    elif risk_score >= 30.0:
        verdict = "SUSPICIOUS"
        if not any("suspicious" in r.lower() or "keyword" in r.lower() for r in reasons):
            reasons.insert(0, f"Moderate risk score ({risk_score}/100); proceed with caution.")
    else:
        verdict = "SAFE"
        if not reasons or all("UNKNOWN" in r for r in reasons):
            reasons.insert(
                0,
                "No deceptive URL patterns detected in automated checks (risk assessment only; not a guarantee of safety).",
            )

    return RiskAssessment(
        verdict=verdict,
        risk_score=risk_score,
        model_confidence=ml_res.model_confidence,
        score_breakdown={"ml_risk": m_score, "threat_risk": t_score, "domain_indicator_risk": d_score},
        checks=checks,
        reasons=reasons,
    )
