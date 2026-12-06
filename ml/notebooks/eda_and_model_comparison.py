"""
SentinelAI Exploratory Analysis & Model Comparison Script (Notebook-ready).
"""

from __future__ import annotations

import json
from pathlib import Path

ML_DIR = Path(__file__).resolve().parents[1]
EVAL_PATH = ML_DIR / "saved_model" / "evaluation_report.json"
PREP_PATH = ML_DIR / "dataset" / "preprocessing_summary.json"


def print_summary() -> None:
    prep = json.loads(PREP_PATH.read_text(encoding="utf-8"))
    eval_rep = json.loads(EVAL_PATH.read_text(encoding="utf-8"))

    print("=== Dataset Summary ===")
    print(f"Total unique URLs: {prep['cleaned_unique_rows']}")
    print(f"Class balance: {prep['class_balance']}")
    print(f"Leakage check: {prep['leakage_check']}")

    print("\n=== Holdout Test Metrics Across Models ===")
    for name, info in eval_rep["models"].items():
        m = info["holdout_test"]
        print(
            f"{name:22s} | Role: {info['role']:24s} | "
            f"P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1_score']:.4f} "
            f"AUC={m['roc_auc']:.4f} FPR={m['false_positive_rate']:.4f}"
        )
    print(f"\nSelected Model: {eval_rep['selected_model']}")


if __name__ == "__main__":
    print_summary()
