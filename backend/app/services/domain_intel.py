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
from typing import Any, Dict, List

import httpx

from app.config import settings
from app.ml.feature_extraction import ParsedURLInfo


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
        if not settings.enable_live_domain_intel or not parsed.hostname or parsed.is_ip_literal:
            return {
                "domain": domain,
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
            "status": status,
            "rdap": rdap_res,
            "dns": dns_res,
            "tls": tls_res,
            "notes": notes,
        }


domain_intel_service = DomainIntelService()
