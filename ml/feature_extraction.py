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

FREE_HOSTING_OR_DDNS = frozenset({
    "duckdns.org", "firebaseapp.com", "web.app", "blogspot.com", "wordpress.com",
    "wixsite.com", "pages.dev", "workers.dev", "plesk.page", "000webhostapp.com",
    "herokuapp.com", "netlify.app", "vercel.app", "ngrok-free.app", "ngrok.io",
    "weebly.com", "webs.com", "myfreesites.net", "glitch.me", "ddns.net",
})

_HEX_TOKEN_RE = re.compile(r"\b[0-9a-f]{16,}\b", re.IGNORECASE)
_HYPHEN_IP_RE = re.compile(r"(?:^|\.)\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}(?:\.|$)")
_TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")
_EMBEDDED_TLD_RE = re.compile(r"(?:^|[./-])(?:com|net|org|edu|gov|co\.uk)(?:[./-]|$)", re.IGNORECASE)
_SUSPICIOUS_EXT_RE = re.compile(r"\.(?:php|exe|scr|bat|cmd|vbs|cgi|asp|aspx)(?:$|\?)", re.IGNORECASE)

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
    "is_free_hosting_or_ddns": "Domain uses free hosting or dynamic DNS platform",
    "has_http_token_in_host_or_path": "Embedded 'http'/'https' token appears inside hostname or path",
    "has_hyphenated_ip_pattern": "Hostname contains hyphen-separated IPv4 pattern",
    "longest_token_length": "Length of the longest alphanumeric token in hostname/path",
    "hex_token_count": "Count of long hexadecimal hash-like tokens (>=16 hex chars)",
    "digit_letter_transitions": "Number of letter-to-digit / digit-to-letter switches",
    "vowel_ratio_hostname": "Proportion of vowels among letters in the hostname",
    "max_char_repeat": "Longest run of consecutive identical characters in URL",
    "path_segment_count": "Number of non-empty segments in the URL path",
    "max_subdomain_length": "Length of the longest subdomain label",
    "has_tld_in_subdomain_or_path": "Common TLD (.com/.net/.org) embedded inside subdomain or path",
    "has_script_or_binary_ext": "URL path ends with dynamic script or executable extension (.php/.asp/.exe)",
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

    try:
        parsed = urlparse(raw)
        hostname = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return ParsedURLInfo(
            normalized_url=raw,
            scheme="http",
            hostname="",
            registered_domain="",
            tld="",
            subdomain_count=0,
            is_ip_literal=False,
            port=None,
        )
    scheme = (parsed.scheme or "http").lower()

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


def _max_char_repeat(text: str) -> int:
    if not text:
        return 0
    best = 1
    cur = 1
    for i in range(1, len(text)):
        if text[i] == text[i - 1]:
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 1
    return best


def _digit_letter_transitions(text: str) -> int:
    transitions = 0
    prev_kind: str | None = None
    for ch in text:
        if ch.isalpha():
            kind = "a"
        elif ch.isdigit():
            kind = "d"
        else:
            prev_kind = None
            continue
        if prev_kind is not None and kind != prev_kind:
            transitions += 1
        prev_kind = kind
    return transitions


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

    host_and_path = f"{hostname}{path}".lower()
    tokens = [t for t in _TOKEN_SPLIT_RE.split(host_and_path) if t]
    longest_token = max((len(t) for t in tokens), default=0)
    hex_tokens = len(_HEX_TOKEN_RE.findall(f"{path}?{query}".lower()))
    host_letters = [ch for ch in hostname if ch.isalpha()]
    vowel_ratio = (
        sum(1 for ch in host_letters if ch in "aeiou") / len(host_letters)
        if host_letters
        else 0.0
    )
    is_free_host = 1.0 if (
        info.registered_domain in FREE_HOSTING_OR_DDNS
        or any(hostname.endswith("." + d) or hostname == d for d in FREE_HOSTING_OR_DDNS)
    ) else 0.0
    has_http_token = 1.0 if ("http" in hostname or "http" in path.lower()) else 0.0
    has_hyphen_ip = 1.0 if _HYPHEN_IP_RE.search(hostname) else 0.0

    path_segments = [seg for seg in path.split("/") if seg]
    host_labels = [p for p in hostname.split(".") if p]
    sub_labels = host_labels[: max(0, len(host_labels) - 2)] if not info.is_ip_literal else []
    max_sub_len = max((len(s) for s in sub_labels if s != "www"), default=0)
    subdomain_and_path = f"{'.'.join(sub_labels)}{path}".lower()
    has_embedded_tld = 1.0 if _EMBEDDED_TLD_RE.search(subdomain_and_path) else 0.0
    has_script_ext = 1.0 if _SUSPICIOUS_EXT_RE.search(f"{path}?{query}") else 0.0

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
        "is_free_hosting_or_ddns": is_free_host,
        "has_http_token_in_host_or_path": has_http_token,
        "has_hyphenated_ip_pattern": has_hyphen_ip,
        "longest_token_length": float(longest_token),
        "hex_token_count": float(hex_tokens),
        "digit_letter_transitions": float(_digit_letter_transitions(host_and_path)),
        "vowel_ratio_hostname": round(vowel_ratio, 6),
        "max_char_repeat": float(_max_char_repeat(host_and_path)),
        "path_segment_count": float(len(path_segments)),
        "max_subdomain_length": float(max_sub_len),
        "has_tld_in_subdomain_or_path": has_embedded_tld,
        "has_script_or_binary_ext": has_script_ext,
    }
    return features


def extract_feature_vector(url: str) -> List[float]:
    """Return feature values ordered strictly by FEATURE_NAMES."""
    feats = extract_features(url)
    return [feats[name] for name in FEATURE_NAMES]
