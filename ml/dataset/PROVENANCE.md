# SentinelAI Real URL Dataset Provenance & Validation Report

- **Dataset File**: `ml/dataset/urls_dataset.csv`
- **Primary Source**: Hugging Face `pirocheto/phishing-url` (curated real-world benchmark of benign web crawls and PhishTank/OpenPhish phishing URLs)
- **Total Deduplicated Real URLs**: 11,429
  - Legitimate (`0`): 5,715
  - Phishing (`1`): 5,714
- **Data Quality Audit**:
  - UCI #967 (PhiUSIIL) was evaluated and excluded from URL-only training because 100% of its legitimate URLs were root-level `https://www.*` addresses (`has_path=0.000`, `www_rate=1.000`), which creates severe bias against legitimate subpages.
  - `pirocheto/phishing-url` provides realistic paths, query parameters, subdomains, and mixed HTTP/HTTPS across both classes.
- **Leakage Prevention**:
  - Exact URL duplicates removed prior to splitting.
  - `ml/preprocessing.py` performs **domain-grouped splitting** (`GroupShuffleSplit` by `registered_domain`) so subdomains/paths of the same domain never leak across training, validation, and holdout test sets.
