# ULB Credit-Card Fraud — LBMD Inline Classifier Results

**Generated:** 2026-11-17T13:17:35.698892Z  
**Script:** `baselines-cross-dataset/ulb-lbmd-evaluation.py`  
**Dataset:** ULB/Kaggle Credit Card Fraud Detection (2013)  
**Rows:** 284,807 · Fraud: 492 (0.172%)  
**Features:** Time + V1-V28 (PCA) + log(Amount+1)  
**Split:** 70/30 stratified, seed=42  

## Classification Performance

| Model | F1 | Precision | Recall | AUROC | AUPRC | P99 (ms) |
|---|---|---|---|---|---|---|
| Logistic Regression | 0.1206 | 0.0648 | 0.8716 | 0.9677 | 0.7022 | 0.0268 |
| Random Forest | 0.7986 | 0.8370 | 0.7635 | 0.9717 | 0.7784 | 15.5013 |
| XGBoost | 0.7852 | 0.7800 | 0.7905 | 0.9592 | 0.8274 | 0.3468 |

## Detection Efficiency Ratio (DER = F1 × max(0, 1 − P99/budget))

| Model | DER @50K+ TPS | DER @10K-50K TPS | DER @1K-10K TPS |
|---|---|---|---|
| Logistic Regression | 0.1199 | 0.1203 | 0.1205 |
| Random Forest | 0.0 | 0.0 | 0.551 |
| XGBoost | 0.7308 | 0.7671 | 0.7798 |

## Notes

- ULB is genuine credit-card transaction data (not synthetic); features are PCA-anonymized so no ISO 8583 protocol fields are visible.
- AUROC and AUPRC are more informative than F1 for this 0.172%-fraud dataset; F1 is reported for consistency with Table S4.
- P99 latency is single-sample, 1,000 calls after 50-call warmup, same method as `real-dataset-results.md`.
- Class-imbalance handling: `class_weight='balanced'` for LR and RF; `scale_pos_weight=578.5` for XGBoost.
