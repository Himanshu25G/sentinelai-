"""Pydantic request and response schemas matching Section 6 & 8 of SentinelAI spec."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field

VerdictType = Literal["SAFE", "SUSPICIOUS", "UNSAFE", "INCONCLUSIVE"]


class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    source: str = Field(default="chrome_extension", max_length=64)
    include_explanation: bool = Field(default=False)
    include_domain_intel: bool = Field(default=False)
    include_threat_details: bool = Field(default=False)
    save_history: bool = Field(default=False)


class FeatureContribution(BaseModel):
    feature: str
    description: str
    value: float
    shap_impact: float
    direction: Literal["risk_increasing", "risk_decreasing", "neutral"]


class ExplanationPayload(BaseModel):
    method: str
    model_name: str
    base_value: float
    prediction_probability: float
    top_risk_increasing: List[FeatureContribution]
    top_risk_decreasing: List[FeatureContribution]
    limitations: List[str]


class DomainIntelligencePayload(BaseModel):
    domain: str
    status: Literal["available", "partial", "unavailable"]
    rdap: Dict[str, Any] = Field(default_factory=dict)
    dns: Dict[str, Any] = Field(default_factory=dict)
    tls: Dict[str, Any] = Field(default_factory=dict)
    notes: List[str] = Field(default_factory=list)


class ThreatIntelligencePayload(BaseModel):
    source: str
    category: Optional[str] = None
    match_status: Literal["malicious_match", "suspicious_match", "not_listed", "unknown"]
    last_checked: str
    details: Optional[str] = None


class AnalyzeResponse(BaseModel):
    scan_id: str
    sanitized_url: str
    domain: str
    verdict: VerdictType
    risk_score: Optional[float] = None
    model_confidence: Optional[float] = None
    score_breakdown: Optional[Dict[str, Optional[float]]] = None
    checks: Dict[str, Any]
    reasons: List[str]
    analyzed_at: str
    explanation: Optional[ExplanationPayload] = None
    domain_intelligence: Optional[DomainIntelligencePayload] = None
    threat_intelligence: Optional[ThreatIntelligencePayload] = None


class UserRegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    email: str = Field(..., min_length=5, max_length=200)
    password: str = Field(..., min_length=8, max_length=128)


class UserLoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=200)
    password: str = Field(..., min_length=1, max_length=128)


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: Dict[str, Any]


class UserPreferencesSchema(BaseModel):
    automatic_analysis: bool = True
    warnings: bool = True
    explainable_ai: bool = False
    domain_intelligence: bool = False
    scan_history: bool = False  # OFF by default per Section 2.3 & 8 Privacy Rules
    retention_days: int = Field(default=30, ge=1, le=365)


class FeedbackRequest(BaseModel):
    scan_id: str = Field(..., min_length=1, max_length=128)
    reported_verdict: Literal["SAFE", "SUSPICIOUS", "UNSAFE", "FALSE_POSITIVE", "FALSE_NEGATIVE"]
    comments: str = Field(default="", max_length=1000)


class ScanRecord(BaseModel):
    scan_id: str
    user_id: str
    sanitized_url: str
    domain: str
    verdict: VerdictType
    risk_score: Optional[float] = None
    confidence: Optional[float] = None
    reasons: List[str] = Field(default_factory=list)
    source: str
    created_at: str
