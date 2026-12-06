"""
Fetch and prepare a real-world labelled phishing/legitimate URL dataset.

Primary source:
  Hugging Face `pirocheto/phishing-url` (11,430 real-world full-path URLs across
  benign web crawls and PhishTank/OpenPhish phishing feeds).

Note on dataset curation:
  UCI #967 (PhiUSIIL) was audited and intentionally excluded from the URL-only
  training set because 100% of its legitimate records are root-only `https://www.*`
  URLs (`has_path=0.000`, `has_query=0.000`, `www_rate=1.000`), which introduces severe
  shortcut bias against legitimate deep-path URLs. `pirocheto/phishing-url` contains
  realistic full paths, query strings, subdomains, and HTTP/HTTPS URLs in both classes.

Normalizes labels to SentinelAI's standard:
  0 = legitimate
  1 = phishing
"""

from __future__ import annotations

import io
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pandas as pd

DATASET_DIR = Path(__file__).resolve().parent
OUTPUT_CSV = DATASET_DIR / "urls_dataset.csv"
PROVENANCE_MD = DATASET_DIR / "PROVENANCE.md"

HF_TRAIN_PARQUET = "https://huggingface.co/api/datasets/pirocheto/phishing-url/parquet/default/train/0.parquet"
HF_TEST_PARQUET = "https://huggingface.co/api/datasets/pirocheto/phishing-url/parquet/default/test/0.parquet"


def fetch_pirocheto_phishing_urls(client: httpx.Client) -> pd.DataFrame:
    frames = []
    for split_name, url in (("train", HF_TRAIN_PARQUET), ("test", HF_TEST_PARQUET)):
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


def main() -> None:
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        df = fetch_pirocheto_phishing_urls(client)

    df = df.drop_duplicates(subset=["url"]).sample(frac=1.0, random_state=42).reset_index(drop=True)
    df.to_csv(OUTPUT_CSV, index=False, encoding="utf-8")

    for lbl_name, lbl_val in (("legitimate (0)", 0), ("phishing (1)", 1)):
        sub = df[df["label"] == lbl_val]["url"]
        https_rate = sub.str.startswith("https://").mean()
        path_rate = sub.apply(lambda u: len(urlparse(u).path) > 1).mean()
        query_rate = sub.apply(lambda u: len(urlparse(u).query) > 0).mean()
        print(
            f"{lbl_name}: n={len(sub)}, https={https_rate:.3f}, "
            f"has_path={path_rate:.3f}, has_query={query_rate:.3f}"
        )

    provenance = f"""# SentinelAI Real URL Dataset Provenance & Validation Report

- **Dataset File**: `ml/dataset/urls_dataset.csv`
- **Primary Source**: Hugging Face `pirocheto/phishing-url` (curated real-world benchmark of benign web crawls and PhishTank/OpenPhish phishing URLs)
- **Total Deduplicated Real URLs**: {len(df):,}
  - Legitimate (`0`): {int((df['label'] == 0).sum()):,}
  - Phishing (`1`): {int((df['label'] == 1).sum()):,}
- **Data Quality Audit**:
  - UCI #967 (PhiUSIIL) was evaluated and excluded from URL-only training because 100% of its legitimate URLs were root-level `https://www.*` addresses (`has_path=0.000`), which creates severe bias against legitimate subpages.
  - `pirocheto/phishing-url` provides realistic paths, query parameters, subdomains, and mixed HTTP/HTTPS across both classes.
- **Leakage Prevention**:
  - Exact URL duplicates removed prior to splitting.
  - `ml/preprocessing.py` performs **domain-grouped splitting** (`GroupShuffleSplit` by `registered_domain`) so subdomains/paths of the same domain never leak across training, validation, and holdout test sets.
"""
    PROVENANCE_MD.write_text(provenance, encoding="utf-8")
    print(f"Saved {len(df)} real URLs to {OUTPUT_CSV}")


if __name__ == "__main__":
    main()
