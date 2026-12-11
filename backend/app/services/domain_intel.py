"""
Domain Intelligence & Structural Indicator Service.

Implements Section 2.3 and 7.1:
- Fast URL/domain indicator risk score D (0–100) for real-time evaluation.
- Expensive RDAP, DNS, and TLS certificate lookups run ONLY on demand when
  requested by the user (include_domain_intel=true or GET /analyze/{scan_id}).
"""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import httpx

from app.config import settings
from app.ml.feature_extraction import FREE_HOSTING_OR_DDNS, URL_SHORTENERS, ParsedURLInfo

_DATA_DIR = Path(__file__).resolve().parents[2] / "data"
_TRANCO_PATH = _DATA_DIR / "tranco_top_domains.txt"

_SHARED_PLATFORMS = frozenset(FREE_HOSTING_OR_DDNS) | frozenset(URL_SHORTENERS) | frozenset({
    "github.io", "gitlab.io", "bitbucket.io", "tumblr.com", "medium.com",
    "sites.google.com", "docs.google.com", "drive.google.com", "storage.googleapis.com",
    "s3.amazonaws.com", "sharepoint.com", "onedrive.live.com", "box.com", "dropbox.com",
    "notion.site", "canva.com", "forms.gle", "typeform.com", "t.me", "discord.gg",
    "azurewebsites.net", "cloudfront.net", "replit.app",
})


def _load_tranco_ranks() -> Dict[str, int]:
    if not _TRANCO_PATH.exists():
        return {}
    try:
        ranks: Dict[str, int] = {}
        with _TRANCO_PATH.open("r", encoding="utf-8", errors="ignore") as fh:
            for idx, line in enumerate(fh, start=1):
                dom = line.strip().lower()
                if dom:
                    ranks[dom] = idx
        return ranks
    except Exception:
        return {}


_TRANCO_RANKS: Dict[str, int] = _load_tranco_ranks()


def get_tranco_rank(registered_domain: str, hostname: str = "") -> Optional[int]:
    """Return 1-based Tranco popularity rank, excluding shared hosting/shortener platforms."""
    reg = (registered_domain or "").lower().strip()
    host = (hostname or "").lower().strip()
    if not reg and not host:
        return None
    if reg in _SHARED_PLATFORMS or host in _SHARED_PLATFORMS:
        return None
    return _TRANCO_RANKS.get(host) or _TRANCO_RANKS.get(reg)


def compute_url_domain_indicator_risk(features: Dict[str, float], parsed: ParsedURLInfo) -> float:
    """
    Compute URL/domain indicator risk D (0–100) from fast deterministic signals
    without blocking automatic scans on network RDAP/DNS lookups.
    """
    score = 0.0
    if features.get("is_ip_literal", 0.0) == 1.0:
        score += 35.0
    if features.get("has_punycode", 0.0) == 1.0:
        score += 25.0
    if features.get("has_brand_impersonation", 0.0) == 1.0:
        score += 30.0
    if features.get("is_suspicious_tld", 0.0) == 1.0:
        score += 20.0
    if features.get("at_symbol_count", 0.0) > 0:
        score += 25.0
    if features.get("has_double_slash_redirect", 0.0) == 1.0:
        score += 15.0
    if features.get("has_nonstandard_port", 0.0) == 1.0:
        score += 15.0
    if features.get("is_url_shortener", 0.0) == 1.0:
        score += 15.0
    if features.get("subdomain_count", 0.0) >= 3:
        score += 15.0
    if features.get("suspicious_keyword_count", 0.0) >= 2:
        score += 15.0
    if features.get("is_https", 0.0) == 0.0:
        score += 10.0

    # Non-routable RFC/reserved test domains shouldn't be silently assumed safe
    if parsed.tld in {"invalid", "local", "internal"}:
        score = max(score, 35.0)

    return round(min(100.0, score), 2)


def _blocking_dns_lookup(hostname: str) -> Dict[str, Any]:
    try:
        infos = socket.getaddrinfo(hostname, None)
        ips = sorted({item[4][0] for item in infos if item[4]})
        return {"available": True, "resolved_ips": ips[:8]}
    except Exception as exc:
        return {"available": False, "resolved_ips": [], "error": str(exc)}


def _blocking_tls_lookup(hostname: str, timeout: float) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"available": False, "error": "No peer certificate presented"}
                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))
                return {
                    "available": True,
                    "subject_common_name": subject.get("commonName"),
                    "issuer_organization": issuer.get("organizationName") or issuer.get("commonName"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san_count": len(cert.get("subjectAltName", [])),
                }
    except Exception as exc:
        return {"available": False, "error": str(exc)}


async def _rdap_lookup(registered_domain: str, timeout: float) -> Dict[str, Any]:
    if not registered_domain:
        return {"available": False, "error": "No registered domain"}
    url = f"https://rdap.org/domain/{registered_domain}"
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(url)
            if resp.status_code != 200:
                return {"available": False, "status_code": resp.status_code}
            data = resp.json()
            events = data.get("events", [])
            reg_date = None
            exp_date = None
            for ev in events:
                action = ev.get("eventAction")
                if action == "registration":
                    reg_date = ev.get("eventDate")
                elif action == "expiration":
                    exp_date = ev.get("eventDate")

            domain_age_days = None
            if reg_date:
                try:
                    dt = datetime.fromisoformat(reg_date.replace("Z", "+00:00"))
                    domain_age_days = max(0, (datetime.now(timezone.utc) - dt).days)
                except Exception:
                    domain_age_days = None

            nameservers = [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")]
            return {
                "available": True,
                "ldh_name": data.get("ldhName", registered_domain),
                "registration_date": reg_date,
                "expiration_date": exp_date,
                "domain_age_days": domain_age_days,
                "nameservers": nameservers[:6],
                "status": data.get("status", []),
            }
    except Exception as exc:
        return {"available": False, "error": str(exc)}


class DomainIntelService:
    async def fetch_on_demand(self, parsed: ParsedURLInfo) -> Dict[str, Any]:
        domain = parsed.registered_domain or parsed.hostname
        tranco_rank = get_tranco_rank(parsed.registered_domain, parsed.hostname)
        if not settings.enable_live_domain_intel or not parsed.hostname or parsed.is_ip_literal:
            return {
                "domain": domain,
                "tranco_rank": tranco_rank,
                "status": "unavailable",
                "rdap": {"available": False, "reason": "Skipped or IP literal / disabled"},
                "dns": {"available": False},
                "tls": {"available": False},
                "notes": ["Domain intelligence lookups are unavailable or not applicable for this target."],
            }

        timeout = settings.external_timeout_seconds
        dns_task = asyncio.to_thread(_blocking_dns_lookup, parsed.hostname)
        tls_task = (
            asyncio.to_thread(_blocking_tls_lookup, parsed.hostname, timeout)
            if parsed.scheme == "https"
            else asyncio.sleep(0, result={"available": False, "note": "Target URL is HTTP (no TLS)"})
        )
        rdap_task = _rdap_lookup(parsed.registered_domain, timeout)

        dns_res, tls_res, rdap_res = await asyncio.gather(dns_task, tls_task, rdap_task)
        avail_count = sum(1 for r in (dns_res, tls_res, rdap_res) if r.get("available"))
        status = "available" if avail_count == 3 else ("partial" if avail_count > 0 else "unavailable")

        notes = []
        if not rdap_res.get("available"):
            notes.append("RDAP registration data unavailable or timed out.")
        if not dns_res.get("available"):
            notes.append("DNS resolution failed for hostname.")
        if parsed.scheme == "https" and not tls_res.get("available"):
            notes.append("TLS handshake metadata unavailable.")

        return {
            "domain": domain,
            "tranco_rank": tranco_rank,
            "status": status,
            "rdap": rdap_res,
            "dns": dns_res,
            "tls": tls_res,
            "notes": notes,
        }


domain_intel_service = DomainIntelService()
