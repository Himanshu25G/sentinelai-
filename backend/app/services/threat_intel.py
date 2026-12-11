"""
Threat Intelligence Service.

Checks local cache (threat_intelligence collection), vetted test/known-threat indicators,
and optionally external threat feeds (URLhaus) subject to timeouts and rate limits.
Per Section 3.3 and 7.1:
- If reputation services are unavailable or rate-limited, returns UNKNOWN rather than clean.
- Absence from a threat feed is never treated as proof of safety.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

import httpx

from app.config import settings
from app.database.mongo import utc_now_iso
from app.database.repositories import ThreatCacheRepository
from app.ml.feature_extraction import parse_url_info

_DATA_DIR = Path(__file__).resolve().parents[2] / "data"
_SNAPSHOT_PATH = _DATA_DIR / "threat_feeds_snapshot.json"

# Vetted controlled test & known-unsafe indicators (Section 11 safe testing + DNR sync)
VETTED_THREAT_INDICATORS = {
    "testsafebrowsing.appspot.com": ("phishing_test_feed", "controlled_test_phishing"),
    "phish-test.sentinelai.invalid": ("sentinelai_vetted_feed", "controlled_phishing_sample"),
    "malware-test.sentinelai.invalid": ("sentinelai_vetted_feed", "controlled_malware_sample"),
    "verify-account.sentinelai.invalid": ("sentinelai_vetted_feed", "credential_phishing"),
}


@dataclass
class ThreatCheckResult:
    source: str
    category: Optional[str]
    match_status: str  # malicious_match | suspicious_match | not_listed | unknown
    threat_risk_score: Optional[float]  # 0-100 or None when unknown
    confirmed_malicious: bool
    last_checked: str
    details: str


def _load_local_threat_snapshot() -> Tuple[frozenset[str], frozenset[str]]:
    if not _SNAPSHOT_PATH.exists():
        return frozenset(), frozenset()
    try:
        payload = json.loads(_SNAPSHOT_PATH.read_text(encoding="utf-8"))
        urls = frozenset(str(u).strip() for u in payload.get("urls", []) if u)
        domains = frozenset(str(d).strip().lower() for d in payload.get("domains", []) if d)
        return urls, domains
    except Exception:
        return frozenset(), frozenset()


class ThreatIntelService:
    def __init__(self) -> None:
        self._snapshot_urls, self._snapshot_domains = _load_local_threat_snapshot()
        self._mem_cache: Dict[str, Tuple[str, Optional[str], str, Optional[float], bool, str]] = {}

    async def check(self, url: str, domain: str) -> ThreatCheckResult:
        now_iso = utc_now_iso()
        clean_domain = (domain or "").lower().strip()
        norm_url = parse_url_info(url).normalized_url

        # 1. Check vetted local indicators (URL or domain)
        for indicator, (source, category) in VETTED_THREAT_INDICATORS.items():
            if clean_domain == indicator or indicator in url.lower():
                ThreatCacheRepository.upsert_cached(
                    indicator=clean_domain or indicator,
                    source=source,
                    threat_type=category,
                    status="malicious_match",
                    ttl_minutes=120,
                )
                return ThreatCheckResult(
                    source=source,
                    category=category,
                    match_status="malicious_match",
                    threat_risk_score=100.0,
                    confirmed_malicious=True,
                    last_checked=now_iso,
                    details=f"Matched vetted threat indicator '{indicator}' ({category}).",
                )

        # 2. Fast O(1) in-memory check against OpenPhish + Phishing.Database local snapshot
        if norm_url in self._snapshot_urls or (clean_domain and clean_domain in self._snapshot_domains):
            return ThreatCheckResult(
                source="openphish_phishingdb_snapshot",
                category="phishing",
                match_status="malicious_match",
                threat_risk_score=100.0,
                confirmed_malicious=True,
                last_checked=now_iso,
                details="Matched active phishing URL or malicious host in OpenPhish / Phishing.Database snapshot.",
            )

        # 3. Fast in-memory TTL check before hitting persistent threat_intelligence store
        if clean_domain and clean_domain in self._mem_cache:
            src, cat, st, score, conf, det = self._mem_cache[clean_domain]
            return ThreatCheckResult(
                source=src,
                category=cat,
                match_status=st,
                threat_risk_score=score,
                confirmed_malicious=conf,
                last_checked=now_iso,
                details=det,
            )

        # 4. Check local MongoDB/cache TTL store
        if clean_domain:
            cached = ThreatCacheRepository.get_cached(clean_domain)
            if cached:
                status = cached.get("status", "unknown")
                if status == "malicious_match":
                    return ThreatCheckResult(
                        source=cached.get("source", "threat_cache"),
                        category=cached.get("threat_type"),
                        match_status="malicious_match",
                        threat_risk_score=100.0,
                        confirmed_malicious=True,
                        last_checked=cached.get("last_checked", now_iso),
                        details="Matched cached threat-intelligence record.",
                    )
                if status == "not_listed":
                    return ThreatCheckResult(
                        source=cached.get("source", "threat_cache"),
                        category=None,
                        match_status="not_listed",
                        threat_risk_score=10.0,
                        confirmed_malicious=False,
                        last_checked=cached.get("last_checked", now_iso),
                        details="Not listed in cached threat feeds (absence is not proof of safety).",
                    )

        # 3. Optional live URLhaus lookup if explicitly enabled
        if settings.enable_live_threat_feeds:
            try:
                headers = {}
                if settings.urlhaus_auth_key:
                    headers["Auth-Key"] = settings.urlhaus_auth_key
                async with httpx.AsyncClient(timeout=settings.external_timeout_seconds) as client:
                    resp = await client.post(
                        settings.urlhaus_api_url,
                        data={"url": url},
                        headers=headers,
                    )
                    if resp.status_code == 429:
                        return ThreatCheckResult(
                            source="urlhaus",
                            category=None,
                            match_status="unknown",
                            threat_risk_score=None,
                            confirmed_malicious=False,
                            last_checked=now_iso,
                            details="URLhaus rate limit reached; threat reputation UNKNOWN.",
                        )
                    if resp.status_code == 200:
                        data = resp.json()
                        q_status = data.get("query_status")
                        if q_status == "ok":
                            threat_type = data.get("threat", "malware_url")
                            if clean_domain:
                                ThreatCacheRepository.upsert_cached(
                                    indicator=clean_domain,
                                    source="urlhaus",
                                    threat_type=threat_type,
                                    status="malicious_match",
                                    ttl_minutes=60,
                                )
                            return ThreatCheckResult(
                                source="urlhaus",
                                category=threat_type,
                                match_status="malicious_match",
                                threat_risk_score=100.0,
                                confirmed_malicious=True,
                                last_checked=now_iso,
                                details=f"Listed in URLhaus ({threat_type}).",
                            )
                        if q_status == "no_results":
                            if clean_domain:
                                ThreatCacheRepository.upsert_cached(
                                    indicator=clean_domain,
                                    source="urlhaus",
                                    threat_type=None,
                                    status="not_listed",
                                    ttl_minutes=30,
                                )
                            return ThreatCheckResult(
                                source="urlhaus",
                                category=None,
                                match_status="not_listed",
                                threat_risk_score=10.0,
                                confirmed_malicious=False,
                                last_checked=now_iso,
                                details="No match in URLhaus (absence from feed is not proof of safety).",
                            )
            except Exception:
                return ThreatCheckResult(
                    source="urlhaus",
                    category=None,
                    match_status="unknown",
                    threat_risk_score=None,
                    confirmed_malicious=False,
                    last_checked=now_iso,
                    details="External threat feed unavailable or timed out; reputation UNKNOWN.",
                )

        # Offline / local-only mode: report that external live feed was not queried
        return ThreatCheckResult(
            source="local_vetted_feed",
            category=None,
            match_status="unknown",
            threat_risk_score=None,
            confirmed_malicious=False,
            last_checked=now_iso,
            details="Not in vetted local threat feed; live external reputation not queried (UNKNOWN).",
        )


threat_intel_service = ThreatIntelService()
