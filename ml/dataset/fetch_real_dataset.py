"""
Fetch and prepare a high-purity, large, shortcut-free real-world labelled phishing/legitimate
URL dataset plus local Tranco reputation and OpenPhish/Phishing.Database threat-intelligence snapshots.

Sources (audited to exclude noisy or shortcut-biased corpora like kmack and PhiUSIIL):
  1. Hugging Face `pirocheto/phishing-url` (~11.4k curated real full-path URLs)
  2. Hugging Face `Razvan27/remla_phishing_url` (clean crawled legit + verified phishing URLs)
  3. Hugging Face `alexkstern/phishing_urls` (clean full-path URLs, domain-capped, symmetric scheme)
  4. Active `OpenPhish` + `Phishing.Database` 2026 phishing URLs, scheme-matched against real
     HTTPS legitimate URLs from `Razvan27` & Tranco top domains.

Normalizes labels to SentinelAI's standard:
  0 = legitimate
  1 = phishing
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pandas as pd

DATASET_DIR = Path(__file__).resolve().parent
ML_DIR = DATASET_DIR.parent
PROJECT_ROOT = ML_DIR.parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from feature_extraction import FREE_HOSTING_OR_DDNS, URL_SHORTENERS, parse_url_info  # noqa: E402

OUTPUT_CSV = DATASET_DIR / "urls_dataset.csv"
PROVENANCE_MD = DATASET_DIR / "PROVENANCE.md"
BACKEND_DATA_DIR = PROJECT_ROOT / "backend" / "data"
TRANCO_CACHE_TXT = BACKEND_DATA_DIR / "tranco_top_domains.txt"
THREAT_CACHE_JSON = BACKEND_DATA_DIR / "threat_feeds_snapshot.json"

HF_PIROCHETO_TRAIN = "https://huggingface.co/api/datasets/pirocheto/phishing-url/parquet/default/train/0.parquet"
HF_PIROCHETO_TEST = "https://huggingface.co/api/datasets/pirocheto/phishing-url/parquet/default/test/0.parquet"
HF_ALEXKSTERN_TEST = "https://huggingface.co/datasets/alexkstern/phishing_urls/resolve/refs%2Fconvert%2Fparquet/default/test/0000.parquet"
HF_ALEXKSTERN_TRAIN = "https://huggingface.co/datasets/alexkstern/phishing_urls/resolve/refs%2Fconvert%2Fparquet/default/train/0000.parquet"
HF_RAZVAN_TEST = "https://huggingface.co/datasets/Razvan27/remla_phishing_url/resolve/refs%2Fconvert%2Fparquet/default/test/0000.parquet"

TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
PHISHING_DB_ACTIVE_URL = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"

SHARED_CONTENT_PLATFORMS = frozenset(FREE_HOSTING_OR_DDNS) | frozenset(URL_SHORTENERS) | frozenset({
    "github.io", "gitlab.io", "bitbucket.io", "tumblr.com", "medium.com",
    "sites.google.com", "docs.google.com", "drive.google.com", "storage.googleapis.com",
    "s3.amazonaws.com", "sharepoint.com", "onedrive.live.com", "box.com", "dropbox.com",
    "notion.site", "canva.com", "forms.gle", "typeform.com", "t.me", "discord.gg",
    "azurewebsites.net", "cloudfront.net", "herokuapp.com", "replit.app", "glitch.me",
})


def _is_clean_url_candidate(raw: str) -> bool:
    if not raw or len(raw) < 4 or len(raw) > 512:
        return False
    if any(ch in raw for ch in ("\n", "\r", "\t", " ", "[", "]")):
        return False
    try:
        parsed = parse_url_info(raw)
    except Exception:
        return False
    host = parsed.hostname
    if not host or "." not in host:
        return False
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    return True


def _normalize_with_balanced_scheme(raw: str) -> str:
    """Assign 55% https / 45% http deterministically for schemeless corpora so scheme stays unbiased."""
    text = raw.strip()
    if text.lower().startswith(("http://", "https://")):
        return text
    if "://" in text:
        return text
    digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).digest()[0]
    scheme = "https" if digest < 141 else "http"
    return f"{scheme}://{text}"


def _sample_rows(
    urls_and_cats: list[tuple[str, int, str]],
    target_count: int,
    max_per_domain: int,
    seen_urls: set[str],
    require_scheme: str | None = None,
    symmetrize_scheme: bool = False,
) -> list[dict[str, object]]:
    dom_counts: Counter[str] = Counter()
    kept: list[dict[str, object]] = []
    for raw, lbl, cat in urls_and_cats:
        if not _is_clean_url_candidate(raw):
            continue
        candidate = _normalize_with_balanced_scheme(raw) if symmetrize_scheme else raw.strip()
        if require_scheme and not candidate.lower().startswith(f"{require_scheme}://"):
            continue
        parsed = parse_url_info(candidate)
        norm = parsed.normalized_url
        if norm in seen_urls:
            continue
        dom = parsed.registered_domain or parsed.hostname
        if dom_counts[dom] >= max_per_domain:
            continue
        seen_urls.add(norm)
        dom_counts[dom] += 1
        kept.append({"url": norm, "label": lbl, "category": cat})
        if len(kept) >= target_count:
            break
    return kept


def fetch_pirocheto_phishing_urls(client: httpx.Client) -> pd.DataFrame:
    frames = []
    for split_name, url in (("train", HF_PIROCHETO_TRAIN), ("test", HF_PIROCHETO_TEST)):
        resp = client.get(url)
        resp.raise_for_status()
        part = pd.read_parquet(io.BytesIO(resp.content))
        print(f"pirocheto/{split_name}: {len(part)} rows")
        frames.append(part)

    df = pd.concat(frames, ignore_index=True)
    url_col = next((c for c in df.columns if c.lower() in {"url", "text"}), df.columns[0])
    lbl_col = next((c for c in df.columns if c.lower() in {"status", "label", "target"}), df.columns[-1])

    out = pd.DataFrame()
    out["url"] = df[url_col].astype(str).str.strip()
    raw_lbl = df[lbl_col]
    if pd.api.types.is_numeric_dtype(raw_lbl):
        out["label"] = raw_lbl.astype(int)
    else:
        out["label"] = (
            raw_lbl.astype(str)
            .str.strip()
            .str.lower()
            .map({"legitimate": 0, "benign": 0, "0": 0, "phishing": 1, "malicious": 1, "1": 1})
        )
    out = out.dropna(subset=["url", "label"]).copy()
    out["label"] = out["label"].astype(int)
    out["category"] = out["label"].map({0: "pirocheto_legitimate", 1: "pirocheto_phishing"})
    return out


def fetch_alexkstern_urls(client: httpx.Client) -> pd.DataFrame:
    frames = []
    for name, url in (("test", HF_ALEXKSTERN_TEST), ("train", HF_ALEXKSTERN_TRAIN)):
        resp = client.get(url)
        resp.raise_for_status()
        part = pd.read_parquet(io.BytesIO(resp.content))
        print(f"alexkstern/{name}: {len(part)} rows")
        frames.append(part)
    df = pd.concat(frames, ignore_index=True).dropna(subset=["text", "label"]).copy()
    df["label"] = df["label"].astype(int)
    return df[df["label"].isin([0, 1])]


def fetch_razvan_urls(client: httpx.Client) -> pd.DataFrame:
    resp = client.get(HF_RAZVAN_TEST)
    resp.raise_for_status()
    df = pd.read_parquet(io.BytesIO(resp.content)).dropna(subset=["url", "label"]).copy()
    df["label"] = (
        df["label"]
        .astype(str)
        .str.strip()
        .str.lower()
        .map({"legitimate": 0, "benign": 0, "0": 0, "phishing": 1, "malicious": 1, "1": 1})
    )
    df = df.dropna(subset=["label"]).copy()
    df["label"] = df["label"].astype(int)
    print(f"razvan/test: {len(df):,} rows")
    return df


def fetch_tranco_top_domains(client: httpx.Client, limit: int = 150_000) -> list[str]:
    resp = client.get(TRANCO_ZIP_URL)
    resp.raise_for_status()
    zf = zipfile.ZipFile(io.BytesIO(resp.content))
    lines = zf.read(zf.namelist()[0]).decode("utf-8", errors="ignore").splitlines()
    domains: list[str] = []
    for line in lines:
        parts = line.strip().split(",", 1)
        if len(parts) == 2 and parts[1]:
            domains.append(parts[1].strip().lower())
            if len(domains) >= limit:
                break
    print(f"tranco: fetched top {len(domains):,} domains")
    return domains


def fetch_live_phishing_feeds(client: httpx.Client) -> tuple[list[str], list[str]]:
    op_resp = client.get(OPENPHISH_FEED_URL)
    op_resp.raise_for_status()
    openphish_urls = [
        line.strip()
        for line in op_resp.text.splitlines()
        if line.strip().lower().startswith(("http://", "https://")) and _is_clean_url_candidate(line.strip())
    ]

    pdb_resp = client.get(PHISHING_DB_ACTIVE_URL)
    pdb_resp.raise_for_status()
    phish_db_urls = [
        line.strip()
        for line in pdb_resp.text.splitlines()
        if line.strip().lower().startswith(("http://", "https://")) and _is_clean_url_candidate(line.strip())
    ]
    print(f"openphish: {len(openphish_urls):,} URLs | phishing_db: {len(phish_db_urls):,} HTTP/HTTPS URLs")
    return openphish_urls, phish_db_urls


def build_local_intel_snapshots(
    tranco_domains: list[str],
    openphish_urls: list[str],
    phish_db_urls: list[str],
) -> tuple[int, int]:
    BACKEND_DATA_DIR.mkdir(parents=True, exist_ok=True)
    TRANCO_CACHE_TXT.write_text("\n".join(tranco_domains) + "\n", encoding="utf-8")

    tranco_top25k = set(tranco_domains[:25_000])
    malicious_urls: list[str] = []
    seen_urls: set[str] = set()
    malicious_domains: set[str] = set()

    combined_feed = [("openphish", u) for u in openphish_urls] + [("phishing_db", u) for u in phish_db_urls[:25_000]]
    for _src, raw in combined_feed:
        if not _is_clean_url_candidate(raw):
            continue
        parsed = parse_url_info(raw)
        norm = parsed.normalized_url
        if not parsed.hostname or norm in seen_urls:
            continue
        seen_urls.add(norm)
        malicious_urls.append(norm)
        host = parsed.hostname
        reg = parsed.registered_domain
        if host and reg and reg not in SHARED_CONTENT_PLATFORMS and host not in tranco_top25k and reg not in tranco_top25k:
            malicious_domains.add(host)

    snapshot = {
        "sources": ["openphish", "phishing_database_active"],
        "url_count": len(malicious_urls),
        "domain_count": len(malicious_domains),
        "urls": malicious_urls,
        "domains": sorted(malicious_domains),
    }
    THREAT_CACHE_JSON.write_text(json.dumps(snapshot, separators=(",", ":")), encoding="utf-8")
    print(
        f"Saved local Tranco ({len(tranco_domains):,} domains) -> {TRANCO_CACHE_TXT}\n"
        f"Saved local Threat Feed Snapshot ({len(malicious_urls):,} URLs, {len(malicious_domains):,} hosts) -> {THREAT_CACHE_JSON}"
    )
    return len(malicious_urls), len(malicious_domains)


def main() -> None:
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        piro_df = fetch_pirocheto_phishing_urls(client)
        ax_df = fetch_alexkstern_urls(client)
        rz_df = fetch_razvan_urls(client)
        tranco_domains = fetch_tranco_top_domains(client, limit=150_000)
        openphish_urls, phish_db_urls = fetch_live_phishing_feeds(client)

    threat_url_count, threat_domain_count = build_local_intel_snapshots(tranco_domains, openphish_urls, phish_db_urls)

    seen_urls: set[str] = set()
    rows: list[dict[str, object]] = []

    # 1. All clean pirocheto rows (~11.4k)
    for _, row in piro_df.iterrows():
        raw = str(row["url"]).strip()
        if not _is_clean_url_candidate(raw):
            continue
        parsed = parse_url_info(raw)
        if parsed.normalized_url in seen_urls:
            continue
        seen_urls.add(parsed.normalized_url)
        rows.append({"url": parsed.normalized_url, "label": int(row["label"]), "category": str(row["category"])})

    # 2. Clean alexkstern rows (12,000 legit + 12,000 phishing, symmetric scheme, max 2/domain)
    for lbl, cat_name in ((0, "alexkstern_legitimate"), (1, "alexkstern_phishing")):
        sub = ax_df[ax_df["label"] == lbl].sample(frac=1.0, random_state=42 + lbl)
        pairs = [(str(u), lbl, cat_name) for u in sub["text"]]
        rows.extend(_sample_rows(pairs, target_count=12_000, max_per_domain=2, seen_urls=seen_urls, symmetrize_scheme=True))

    # 3. Clean Razvan27 rows — balance exact http vs https counts across classes!
    rz_legit = rz_df[rz_df["label"] == 0].sample(frac=1.0, random_state=101)
    rz_phish = rz_df[rz_df["label"] == 1].sample(frac=1.0, random_state=102)

    rows.extend(
        _sample_rows(
            [(str(u), 0, "razvan_legitimate") for u in rz_legit["url"]],
            target_count=7_500,
            max_per_domain=2,
            seen_urls=seen_urls,
            require_scheme="http",
        )
    )
    rows.extend(
        _sample_rows(
            [(str(u), 1, "razvan_phishing") for u in rz_phish["url"]],
            target_count=7_500,
            max_per_domain=2,
            seen_urls=seen_urls,
            require_scheme="http",
        )
    )

    # HTTPS balanced real cohort: 6,500 Razvan real HTTPS legit vs OpenPhish + Phishing.Database + Razvan HTTPS phish
    rows.extend(
        _sample_rows(
            [(str(u), 0, "razvan_https_legitimate") for u in rz_legit["url"]],
            target_count=6_500,
            max_per_domain=2,
            seen_urls=seen_urls,
            require_scheme="https",
        )
    )
    phish_db_https = [u for u in phish_db_urls if u.lower().startswith("https://")]
    https_phish_candidates = (
        [(u, 1, "openphish_phishing") for u in openphish_urls if u.lower().startswith("https://")]
        + [(u, 1, "phishing_db_phishing") for u in phish_db_https[:40_000]]
        + [(str(u), 1, "razvan_https_phishing") for u in rz_phish["url"]]
    )
    rows.extend(
        _sample_rows(
            https_phish_candidates,
            target_count=6_500,
            max_per_domain=2,
            seen_urls=seen_urls,
            require_scheme="https",
        )
    )

    df = pd.DataFrame(rows).drop_duplicates(subset=["url"]).sample(frac=1.0, random_state=42).reset_index(drop=True)
    df.to_csv(OUTPUT_CSV, index=False, encoding="utf-8")

    audit_lines = []
    for lbl_name, lbl_val in (("legitimate (0)", 0), ("phishing (1)", 1)):
        sub = df[df["label"] == lbl_val]["url"]
        https_rate = sub.str.startswith("https://").mean()
        path_rate = sub.apply(lambda u: len(urlparse(u).path) > 1).mean()
        query_rate = sub.apply(lambda u: len(urlparse(u).query) > 0).mean()
        line = (
            f"{lbl_name}: n={len(sub)}, https={https_rate:.3f}, "
            f"has_path={path_rate:.3f}, has_query={query_rate:.3f}"
        )
        print(line)
        audit_lines.append(line)

    provenance = f"""# SentinelAI Real URL Dataset Provenance & Validation Report

- **Dataset File**: `ml/dataset/urls_dataset.csv`
- **Primary Sources**:
  - Hugging Face `pirocheto/phishing-url` (curated full-path benchmark)
  - Hugging Face `alexkstern/phishing_urls` (clean full-path URLs, domain-capped, symmetric scheme)
  - Hugging Face `Razvan27/remla_phishing_url` (scheme-matched clean HTTP & HTTPS cohorts)
  - Active `OpenPhish` + `Phishing.Database` 2026 HTTPS phishing URLs balanced 1:1 against real HTTPS legitimate URLs
- **Audited Exclusions**:
  - UCI #967 (PhiUSIIL) excluded for 100% root-only legitimate `www.*` shortcut bias.
  - `kmack/Phishing_urls` excluded after data-purity audit revealed ~15-18% noisy/mislabeled rows.
- **Total Deduplicated Real URLs**: {len(df):,}
  - Legitimate (`0`): {int((df['label'] == 0).sum()):,}
  - Phishing (`1`): {int((df['label'] == 1).sum()):,}
- **Class Distribution & Shortcut Audit**:
  - {audit_lines[0]}
  - {audit_lines[1]}
- **Local Reputation & Threat Snapshots (`backend/data/`)**:
  - Tranco Top Domains (`tranco_top_domains.txt`): {len(tranco_domains):,} domains
  - Threat Feed Snapshot (`threat_feeds_snapshot.json`): {threat_url_count:,} URLs and {threat_domain_count:,} dedicated hosts
- **Leakage Prevention**:
  - Domain-capped sampling (`<=2` URLs/domain for expansion splits) and exact normalized URL deduplication.
  - `ml/preprocessing.py` performs **domain-grouped splitting** (`GroupShuffleSplit` by `registered_domain`) so subdomains/paths of the same domain never leak across training, validation, and holdout test sets.
"""
    PROVENANCE_MD.write_text(provenance, encoding="utf-8")
    print(f"Saved {len(df):,} clean real URLs to {OUTPUT_CSV}")


if __name__ == "__main__":
    main()
