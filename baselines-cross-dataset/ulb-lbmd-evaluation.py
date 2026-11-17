#!/usr/bin/env python3
"""
ULB Credit-Card Fraud — LBMD-style inline classifier evaluation
================================================================
Trains and tests Logistic Regression, Random Forest and XGBoost on the
ULB/Kaggle credit-card fraud dataset (real European cardholder transactions,
2013, PCA-anonymized; 284,807 rows, 492 frauds, 0.172 %).

Outputs:
  ulb-lbmd-results.json  — F1 / precision / recall / P99 latency per model
  ulb-lbmd-results.md    — human-readable report

Usage (run from ddos-data root or pass CSV path as first argument):
  python3 -I baselines-cross-dataset/ulb-lbmd-evaluation.py \\
          /path/to/creditcard.csv

The CSV is treated as untrusted external data; this script lives in a
separate directory and receives the path as an argument.
"""

import json
import math
import os
import platform
import sys
import time
from datetime import datetime

import numpy as np

try:
    import pandas as pd
    HAS_PANDAS = True
except ImportError:
    HAS_PANDAS = False
    print("[FAIL] pandas is required: pip install pandas")
    sys.exit(1)

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import (average_precision_score, f1_score,
                                  precision_score, recall_score,
                                  roc_auc_score)
    from sklearn.model_selection import StratifiedShuffleSplit
    from sklearn.preprocessing import StandardScaler
    HAS_SKLEARN = True
    print("[OK] scikit-learn available")
except ImportError:
    HAS_SKLEARN = False
    print("[FAIL] scikit-learn is required: pip install scikit-learn")
    sys.exit(1)

try:
    import xgboost as xgb
    HAS_XGBOOST = True
    print("[OK] xgboost available")
except ImportError:
    HAS_XGBOOST = False
    print("[SKIP] xgboost not available; XGBoost rows omitted")

RANDOM_SEED = 42
np.random.seed(RANDOM_SEED)

LATENCY_SAMPLES = 1000
LATENCY_WARMUP  = 50
TPS_BUDGETS_MS  = {
    "50K+_TPS":    5.0,
    "10K-50K_TPS": 15.0,
    "1K-10K_TPS":  50.0,
}

# ---------------------------------------------------------------------------
# Load data
# ---------------------------------------------------------------------------

def load_ulb(csv_path: str) -> tuple:
    print(f"Loading {csv_path} ...", flush=True)
    df = pd.read_csv(csv_path)
    assert "Class" in df.columns, "Expected 'Class' column"
    assert "Amount" in df.columns, "Expected 'Amount' column"

    # Features: Time + V1-V28 + log(Amount+1)
    feature_cols = ["Time"] + [c for c in df.columns if c.startswith("V")] + ["Amount"]
    X = df[feature_cols].values.astype(np.float64)
    y = df["Class"].values.astype(int)

    # Log-scale Amount to reduce skew
    amount_idx = feature_cols.index("Amount")
    X[:, amount_idx] = np.log1p(X[:, amount_idx])

    n_fraud   = int(y.sum())
    n_legit   = len(y) - n_fraud
    fraud_pct = 100.0 * n_fraud / len(y)
    print(f"  Rows: {len(y):,}  Fraud: {n_fraud:,} ({fraud_pct:.3f}%)  Legit: {n_legit:,}")
    return X, y, feature_cols


def split_data(X, y):
    sss = StratifiedShuffleSplit(n_splits=1, test_size=0.30, random_state=RANDOM_SEED)
    train_idx, test_idx = next(sss.split(X, y))
    return X[train_idx], X[test_idx], y[train_idx], y[test_idx]


# ---------------------------------------------------------------------------
# Model definitions
# ---------------------------------------------------------------------------

def build_models():
    models = [
        ("Logistic Regression", LogisticRegression(
            C=1.0, max_iter=2000, solver="lbfgs", class_weight="balanced",
            random_state=RANDOM_SEED)),
        ("Random Forest", RandomForestClassifier(
            n_estimators=100, max_depth=10, class_weight="balanced",
            random_state=RANDOM_SEED, n_jobs=-1)),
    ]
    if HAS_XGBOOST:
        n_neg = 0  # filled after split
        models.append(("XGBoost", None))  # placeholder; built after we know class balance
    return models


# ---------------------------------------------------------------------------
# Measure P99 single-sample inference latency
# ---------------------------------------------------------------------------

def measure_p99_latency_ms(model, X_test: np.ndarray,
                            n_samples: int = LATENCY_SAMPLES,
                            n_warmup: int = LATENCY_WARMUP) -> float:
    rng = np.random.default_rng(RANDOM_SEED)
    indices = rng.integers(0, len(X_test), size=n_warmup + n_samples)

    # Warm up
    for i in indices[:n_warmup]:
        model.predict(X_test[i:i+1])

    times = []
    for i in indices[n_warmup:]:
        t0 = time.perf_counter()
        model.predict(X_test[i:i+1])
        times.append((time.perf_counter() - t0) * 1000.0)

    return float(np.percentile(times, 99))


# ---------------------------------------------------------------------------
# DER: Detection Efficiency Ratio
# ---------------------------------------------------------------------------

def compute_der(f1: float, p99_ms: float, budgets: dict) -> dict:
    return {
        label: round(f1 * max(0.0, 1.0 - p99_ms / budget_ms), 4)
        for label, budget_ms in budgets.items()
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    csv_path = sys.argv[1] if len(sys.argv) > 1 else \
        os.path.join(os.path.dirname(__file__),
                     "../../../ddos/10-payment-fraud/ulb-creditcard/creditcard.csv")
    csv_path = os.path.abspath(csv_path)

    if not os.path.exists(csv_path):
        print(f"[FAIL] CSV not found: {csv_path}")
        sys.exit(1)

    X, y, feature_cols = load_ulb(csv_path)
    X_train, X_test, y_train, y_test = split_data(X, y)

    n_fraud_test = int(y_test.sum())
    n_legit_test = len(y_test) - n_fraud_test
    print(f"  Train: {len(y_train):,}  Test: {len(y_test):,}  "
          f"Fraud(test): {n_fraud_test}  Legit(test): {n_legit_test}")

    # Scale for LR
    scaler = StandardScaler()
    X_train_sc = scaler.fit_transform(X_train)
    X_test_sc  = scaler.transform(X_test)

    # scale_pos_weight for XGBoost
    n_neg_train = int((y_train == 0).sum())
    n_pos_train = int((y_train == 1).sum())
    spw = n_neg_train / max(n_pos_train, 1)

    models_to_run = [
        ("Logistic Regression", LogisticRegression(
            C=1.0, max_iter=2000, solver="lbfgs", class_weight="balanced",
            random_state=RANDOM_SEED),
         X_train_sc, X_test_sc),
        ("Random Forest", RandomForestClassifier(
            n_estimators=100, max_depth=10, class_weight="balanced",
            random_state=RANDOM_SEED, n_jobs=-1),
         X_train, X_test),
    ]
    if HAS_XGBOOST:
        models_to_run.append((
            "XGBoost",
            xgb.XGBClassifier(
                n_estimators=100, max_depth=6, learning_rate=0.1,
                scale_pos_weight=spw, eval_metric="logloss",
                random_state=RANDOM_SEED, n_jobs=-1, verbosity=0),
            X_train, X_test,
        ))

    results = {}
    for name, model, Xtr, Xte in models_to_run:
        print(f"\nFitting {name} ...", flush=True)
        t_fit_0 = time.perf_counter()
        model.fit(Xtr, y_train)
        t_fit = time.perf_counter() - t_fit_0
        print(f"  Fit time: {t_fit:.2f} s")

        y_pred  = model.predict(Xte)
        y_score = model.predict_proba(Xte)[:, 1] if hasattr(model, "predict_proba") else y_pred

        f1   = float(f1_score(y_test, y_pred, zero_division=0))
        prec = float(precision_score(y_test, y_pred, zero_division=0))
        rec  = float(recall_score(y_test, y_pred, zero_division=0))
        try:
            auroc  = float(roc_auc_score(y_test, y_score))
            auprc  = float(average_precision_score(y_test, y_score))
        except Exception:
            auroc, auprc = None, None

        print(f"  F1={f1:.4f}  Prec={prec:.4f}  Rec={rec:.4f}", flush=True)

        print(f"  Measuring P99 latency ({LATENCY_SAMPLES} single-sample calls) ...",
              flush=True)
        p99_ms = measure_p99_latency_ms(model, Xte)
        print(f"  P99 latency: {p99_ms:.4f} ms")

        der = compute_der(f1, p99_ms, TPS_BUDGETS_MS)

        results[name] = {
            "f1":          round(f1,   4),
            "precision":   round(prec, 4),
            "recall":      round(rec,  4),
            "auroc":       round(auroc, 4) if auroc is not None else None,
            "auprc":       round(auprc, 4) if auprc is not None else None,
            "p99_latency_ms": round(p99_ms, 4),
            "der":         der,
            "n_train":     len(y_train),
            "n_test":      len(y_test),
            "n_fraud_test": n_fraud_test,
            "n_legit_test": n_legit_test,
            "fit_time_s":  round(t_fit, 3),
        }

    # -------------------------------------------------------------------
    # Write JSON
    # -------------------------------------------------------------------
    out_dir  = os.path.dirname(os.path.abspath(__file__))
    json_out = os.path.join(out_dir, "ulb-lbmd-results.json")
    md_out   = os.path.join(out_dir, "ulb-lbmd-results.md")

    meta = {
        "generated":  datetime.utcnow().isoformat() + "Z",
        "script":     "baselines-cross-dataset/ulb-lbmd-evaluation.py",
        "dataset":    "ULB/Kaggle Credit Card Fraud Detection (2013)",
        "source":     "https://www.kaggle.com/datasets/mlg-ulb/creditcardfraud",
        "license":    "DbCL 1.0 (open)",
        "rows":       284807,
        "fraud_rows": 492,
        "fraud_pct":  0.172,
        "features":   "Time + V1-V28 (PCA) + log(Amount+1)",
        "split":      "70/30 stratified, seed=42",
        "hardware":   platform.node(),
        "python":     sys.version.split()[0],
        "seed":       RANDOM_SEED,
        "results":    results,
    }
    with open(json_out, "w") as f:
        json.dump(meta, f, indent=2)
    print(f"\nJSON written: {json_out}")

    # -------------------------------------------------------------------
    # Write Markdown report
    # -------------------------------------------------------------------
    n_total = 284807
    with open(md_out, "w") as f:
        f.write(f"# ULB Credit-Card Fraud — LBMD Inline Classifier Results\n\n")
        f.write(f"**Generated:** {meta['generated']}  \n")
        f.write(f"**Script:** `{meta['script']}`  \n")
        f.write(f"**Dataset:** {meta['dataset']}  \n")
        f.write(f"**Rows:** {n_total:,} · Fraud: {meta['fraud_rows']:,} "
                f"({meta['fraud_pct']:.3f}%)  \n")
        f.write(f"**Features:** {meta['features']}  \n")
        f.write(f"**Split:** {meta['split']}  \n\n")

        f.write("## Classification Performance\n\n")
        f.write("| Model | F1 | Precision | Recall | AUROC | AUPRC | P99 (ms) |\n")
        f.write("|---|---|---|---|---|---|---|\n")
        for name, r in results.items():
            auroc_s = f"{r['auroc']:.4f}" if r['auroc'] is not None else "—"
            auprc_s = f"{r['auprc']:.4f}" if r['auprc'] is not None else "—"
            f.write(f"| {name} | {r['f1']:.4f} | {r['precision']:.4f} | "
                    f"{r['recall']:.4f} | {auroc_s} | {auprc_s} | {r['p99_latency_ms']:.4f} |\n")

        f.write("\n## Detection Efficiency Ratio (DER = F1 × max(0, 1 − P99/budget))\n\n")
        budget_labels = list(TPS_BUDGETS_MS.keys())
        header = "| Model | " + " | ".join(f"DER @{b.replace('_',' ')}" for b in budget_labels) + " |"
        sep    = "|---|" + "---|" * len(budget_labels)
        f.write(header + "\n" + sep + "\n")
        for name, r in results.items():
            der_vals = " | ".join(str(r["der"][b]) for b in budget_labels)
            f.write(f"| {name} | {der_vals} |\n")

        f.write("\n## Notes\n\n")
        f.write("- ULB is genuine credit-card transaction data (not synthetic); "
                "features are PCA-anonymized so no ISO 8583 protocol fields are visible.\n")
        f.write("- AUROC and AUPRC are more informative than F1 for this 0.172%-fraud dataset; "
                "F1 is reported for consistency with Table S4.\n")
        f.write("- P99 latency is single-sample, 1,000 calls after 50-call warmup, "
                "same method as `real-dataset-results.md`.\n")
        f.write("- Class-imbalance handling: `class_weight='balanced'` for LR and RF; "
                f"`scale_pos_weight={spw:.1f}` for XGBoost.\n")

    print(f"Markdown written: {md_out}")
    print("\nDone.")


if __name__ == "__main__":
    main()
