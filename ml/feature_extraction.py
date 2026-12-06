"""
SentinelAI URL Feature Extraction Module (Single Source of Truth).

Implements Section 7.2 of the SentinelAI specification:
- Lexical URL features (lengths, digit counts, special chars, entropy)
- Hostname features (IP literal, subdomain count, domain length, punycode, TLD)
- Protocol & structure features (HTTPS, URL shortener, suspicious keywords,
  brand impersonation patterns, double-slash redirects, non-standard port)
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List
from urllib.parse import urlparse

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "mcaf.ee", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "clk.im", "s.id",
})

SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip",
    "mov", "work", "support", "buzz", "rest", "fit", "cam", "icu",
    "loan", "men", "date", "review", "country", "kim", "bid",
})

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "update",
    "secure", "security", "account", "banking", "wallet", "confirm",
    "suspend", "suspended", "unlock", "recover", "password", "passcode",
    "otp", "kyc", "billing", "invoice", "credential", "webscr", "auth",
)

TARGET_BRANDS = (
    "paypal", "microsoft", "apple", "google", "amazon", "netflix",
    "facebook", "instagram", "whatsapp", "chase", "wellsfargo",
    "bankofamerica", "citibank", "hdfcbank", "icicibank", "sbi",
    "coinbase", "binance", "dropbox", "adobe", "linkedin", "github",
)

FEATURE_DESCRIPTIONS: Dict[str, str] = {
    "url_length": "Total length of the URL",
    "hostname_length": "Length of the hostname",
    "path_length": "Length of the URL path",
    "query_length": "Length of the query string",
    "digit_count": "Number of numeric digits in the URL",
    "digit_ratio": "Proportion of digits relative to total URL length",
    "special_char_count": "Count of special characters (- _ ? = & % @ ! ~ +)",
    "dot_count": "Total number of dots in the URL",
    "hyphen_count": "Number of hyphens in the hostname",
    "underscore_count": "Number of underscores in the URL",
    "at_symbol_count": "Presence/count of '@' symbol in the URL",
    "percent_count": "Number of percent-encoded sequences ('%')",
    "slash_count": "Number of forward slashes in the URL",
    "query_param_count": "Number of query parameters",
    "hostname_entropy": "Shannon entropy of the hostname (randomness indicator)",
    "path_entropy": "Shannon entropy of the URL path",
    "is_ip_literal": "Hostname is a raw IPv4 or IPv6 address",
    "subdomain_count": "Number of subdomain levels beyond registered domain",
    "domain_length": "Length of the registered domain label",
    "tld_length": "Length of the top-level domain",
    "is_suspicious_tld": "Top-level domain is frequently abused in phishing",
    "has_punycode": "Hostname uses Punycode (xn--) internationalized encoding",
    "is_https": "URL uses HTTPS protocol (note: HTTPS alone is not proof of safety)",
    "is_url_shortener": "Hostname matches a known URL shortening service",
    "suspicious_keyword_count": "Count of credential/urgency keywords in URL",
    "has_brand_impersonation": "Known brand name appears outside its official domain",
    "has_nonstandard_port": "URL specifies an explicit non-default port",
    "has_double_slash_redirect": "Path or query contains '//' redirect pattern",
}

FEATURE_NAMES: List[str] = list(FEATURE_DESCRIPTIONS.keys())


@dataclass(frozen=True)
class ParsedURLInfo:
    normalized_url: str
    scheme: str
    hostname: str
    registered_domain: str
    tld: str
    subdomain_count: int
    is_ip_literal: bool
    port: int | None


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_ip_address(hostname: str) -> bool:
    if not hostname:
        return False
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def parse_url_info(url: str) -> ParsedURLInfo:
    raw = (url or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = f"http://{raw}"

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "http").lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")

    ip_literal = is_ip_address(hostname)
    if ip_literal or not hostname:
        registered_domain = hostname
        tld = ""
        subdomain_count = 0
    else:
        parts = [p for p in hostname.split(".") if p]
        # Ignore a single standard 'www.' prefix when counting deceptive subdomains
        effective_parts = parts[1:] if len(parts) >= 3 and parts[0] == "www" else parts
        if len(effective_parts) >= 2:
            # Handle common two-part public suffixes (e.g., co.uk, com.au, co.in)
            two_part_suffixes = {"co.uk", "org.uk", "ac.uk", "co.in", "com.au", "com.br", "co.jp"}
            last_two = ".".join(effective_parts[-2:])
            if len(effective_parts) >= 3 and last_two in two_part_suffixes:
                registered_domain = ".".join(effective_parts[-3:])
                tld = last_two
                subdomain_count = max(0, len(effective_parts) - 3)
            else:
                registered_domain = last_two
                tld = effective_parts[-1]
                subdomain_count = max(0, len(effective_parts) - 2)
        else:
            registered_domain = hostname
            tld = ""
            subdomain_count = 0

    try:
        port = parsed.port
    except ValueError:
        port = None

    return ParsedURLInfo(
        normalized_url=raw,
        scheme=scheme,
        hostname=hostname,
        registered_domain=registered_domain,
        tld=tld,
        subdomain_count=subdomain_count,
        is_ip_literal=ip_literal,
        port=port,
    )


def _detect_brand_impersonation(hostname: str, registered_domain: str, path_and_query: str) -> int:
    """Detect when a known brand appears in subdomains or path but NOT as the registered domain."""
    if not hostname:
        return 0
    reg_label = registered_domain.split(".")[0] if registered_domain else ""
    combined = f"{hostname}{path_and_query}".lower()
    for brand in TARGET_BRANDS:
        if brand in combined and reg_label != brand:
            return 1
    return 0


def extract_features(url: str) -> Dict[str, float]:
    """Extract the deterministic lexical, hostname, and structural feature dictionary."""
    info = parse_url_info(url)
    parsed = urlparse(info.normalized_url)
    full_url = info.normalized_url
    hostname = info.hostname
    path = parsed.path or ""
    query = parsed.query or ""

    url_len = len(full_url)
    digits = sum(1 for ch in full_url if ch.isdigit())
    special_chars = sum(1 for ch in full_url if ch in "-_?=&%@!~+")
    query_params = len([p for p in query.split("&") if p]) if query else 0

    reg_domain_label = info.registered_domain.split(".")[0] if info.registered_domain and not info.is_ip_literal else ""
    lower_url = full_url.lower()
    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)

    # Check '//' after scheme separator
    after_scheme = full_url.split("://", 1)[1] if "://" in full_url else full_url
    has_double_slash_redirect = 1.0 if "//" in after_scheme else 0.0

    nonstandard_port = 0.0
    if info.port is not None:
        if (info.scheme == "http" and info.port != 80) or (info.scheme == "https" and info.port != 443):
            nonstandard_port = 1.0

    features: Dict[str, float] = {
        "url_length": float(url_len),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "digit_count": float(digits),
        "digit_ratio": round(digits / url_len, 6) if url_len > 0 else 0.0,
        "special_char_count": float(special_chars),
        "dot_count": float(full_url.count(".")),
        "hyphen_count": float(hostname.count("-")),
        "underscore_count": float(full_url.count("_")),
        "at_symbol_count": float(full_url.count("@")),
        "percent_count": float(full_url.count("%")),
        "slash_count": float(full_url.count("/")),
        "query_param_count": float(query_params),
        "hostname_entropy": round(_shannon_entropy(hostname), 6),
        "path_entropy": round(_shannon_entropy(path), 6),
        "is_ip_literal": 1.0 if info.is_ip_literal else 0.0,
        "subdomain_count": float(info.subdomain_count),
        "domain_length": float(len(reg_domain_label)),
        "tld_length": float(len(info.tld)),
        "is_suspicious_tld": 1.0 if info.tld in SUSPICIOUS_TLDS else 0.0,
        "has_punycode": 1.0 if "xn--" in hostname else 0.0,
        "is_https": 1.0 if info.scheme == "https" else 0.0,
        "is_url_shortener": 1.0 if info.registered_domain in URL_SHORTENERS else 0.0,
        "suspicious_keyword_count": float(keyword_hits),
        "has_brand_impersonation": float(
            _detect_brand_impersonation(hostname, info.registered_domain, f"{path}?{query}")
        ),
        "has_nonstandard_port": nonstandard_port,
        "has_double_slash_redirect": has_double_slash_redirect,
    }
    return features


def extract_feature_vector(url: str) -> List[float]:
    """Return feature values ordered strictly by FEATURE_NAMES."""
    feats = extract_features(url)
    return [feats[name] for name in FEATURE_NAMES]
