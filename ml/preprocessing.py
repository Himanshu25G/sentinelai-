"""
SentinelAI Preprocessing & Domain-Grouped Splitting Pipeline.

Implements Section 7.2:
- Validate label quality and remove duplicates
- Extract lexical, hostname, and structural URL features
- Perform domain-grouped train/validation/test splits to prevent domain leakage
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from feature_extraction import FEATURE_NAMES, extract_features, parse_url_info

DATASET_CSV = ML_DIR / "dataset" / "urls_dataset.csv"
PROCESSED_PATH = ML_DIR / "dataset" / "processed_splits.joblib"
SUMMARY_PATH = ML_DIR / "dataset" / "preprocessing_summary.json"


def load_and_clean_dataset(csv_path: Path = DATASET_CSV) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset must contain 'url' and 'label' columns.")

    initial_rows = len(df)
    df = df.dropna(subset=["url", "label"]).copy()
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].str.len() > 0]
    df["label"] = df["label"].astype(int)
    df = df[df["label"].isin([0, 1])]

    # Normalize URL string for duplicate detection
    parsed_infos = [parse_url_info(u) for u in df["url"]]
    df["normalized_url"] = [p.normalized_url for p in parsed_infos]
    df["registered_domain"] = [p.registered_domain or f"unknown_{i}" for i, p in enumerate(parsed_infos)]

    df = df.drop_duplicates(subset=["normalized_url"]).reset_index(drop=True)
    cleaned_rows = len(df)

    # Extract features deterministically
    feat_rows = [extract_features(u) for u in df["normalized_url"]]
    feat_df = pd.DataFrame(feat_rows, columns=FEATURE_NAMES)
    combined = pd.concat([df, feat_df], axis=1)
    combined.attrs["initial_rows"] = initial_rows
    combined.attrs["cleaned_rows"] = cleaned_rows
    return combined


def create_domain_grouped_splits(
    df: pd.DataFrame,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split into 70% train / 15% val / 15% test grouped by registered_domain."""
    groups = df["registered_domain"]

    gss_test = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=random_state)
    train_val_idx, test_idx = next(gss_test.split(df, df["label"], groups=groups))
    train_val_df = df.iloc[train_val_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)

    # Split remaining 85% into ~70% train / ~15% val (0.15 / 0.85 ≈ 0.1765)
    gss_val = GroupShuffleSplit(n_splits=1, test_size=0.1765, random_state=random_state)
    train_idx, val_idx = next(
        gss_val.split(train_val_df, train_val_df["label"], groups=train_val_df["registered_domain"])
    )
    train_df = train_val_df.iloc[train_idx].reset_index(drop=True)
    val_df = train_val_df.iloc[val_idx].reset_index(drop=True)

    # Verify strict zero domain leakage across all split pairs
    train_domains = set(train_df["registered_domain"])
    val_domains = set(val_df["registered_domain"])
    test_domains = set(test_df["registered_domain"])
    assert train_domains.isdisjoint(test_domains), "Domain leakage detected between train and test!"
    assert train_domains.isdisjoint(val_domains), "Domain leakage detected between train and val!"
    assert val_domains.isdisjoint(test_domains), "Domain leakage detected between val and test!"

    return train_df, val_df, test_df


def run_preprocessing() -> Dict[str, object]:
    df = load_and_clean_dataset()
    train_df, val_df, test_df = create_domain_grouped_splits(df)

    payload = {
        "feature_names": FEATURE_NAMES,
        "X_train": train_df[FEATURE_NAMES].to_numpy(dtype=np.float32),
        "y_train": train_df["label"].to_numpy(dtype=np.int64),
        "X_val": val_df[FEATURE_NAMES].to_numpy(dtype=np.float32),
        "y_val": val_df["label"].to_numpy(dtype=np.int64),
        "X_test": test_df[FEATURE_NAMES].to_numpy(dtype=np.float32),
        "y_test": test_df["label"].to_numpy(dtype=np.int64),
        "train_urls": train_df["normalized_url"].tolist(),
        "val_urls": val_df["normalized_url"].tolist(),
        "test_urls": test_df["normalized_url"].tolist(),
        "train_domains": train_df["registered_domain"].tolist(),
        "val_domains": val_df["registered_domain"].tolist(),
        "test_domains": test_df["registered_domain"].tolist(),
    }
    joblib.dump(payload, PROCESSED_PATH)

    summary = {
        "initial_rows": int(df.attrs.get("initial_rows", len(df))),
        "cleaned_unique_rows": len(df),
        "feature_count": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "class_balance": {
            "legitimate_0": int((df["label"] == 0).sum()),
            "phishing_1": int((df["label"] == 1).sum()),
        },
        "splits": {
            "train": {"rows": len(train_df), "positive_rate": round(float(train_df["label"].mean()), 4)},
            "validation": {"rows": len(val_df), "positive_rate": round(float(val_df["label"].mean()), 4)},
            "test": {"rows": len(test_df), "positive_rate": round(float(test_df["label"].mean()), 4)},
        },
        "leakage_check": "PASS (zero registered_domain overlap across train/val/test)",
    }
    SUMMARY_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    run_preprocessing()
