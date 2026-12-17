"""Run from the package root:
  python3 -I card-dataset-check/r11_electricsheep.py data/ng-card-auth/parts . card-dataset-check/r11_electricsheep.json
R-11 (baseline-excess) check on the bundled synthetic card dataset (electricsheep2026).
Grouping: merchant_category_code stands in for BIN family (the dataset has no BIN).
Uses the package's own FDCEDetector (fdce/fdce.py) unchanged.
Arguments: <parquet parts dir> <package root, for importing fdce> <output json>."""
import sys, json, math
import pyarrow.parquet as pq, pandas as pd, numpy as np
sys.path.insert(0, sys.argv[2])            # ddos-data checkout (code, not data)
from fdce.fdce import FDCEDetector, R11C_DELTA, R11_MIN_RESPONSES
t = pq.read_table(sys.argv[1], columns=["card_id","timestamp","merchant_category_code","authorization_result","decline_reason","issuer_response_code","fraud_flag"]).to_pandas()
t["timestamp"] = pd.to_datetime(t["timestamp"]); t = t.sort_values("timestamp", kind="stable").reset_index(drop=True)
t["ts"] = (t.timestamp - t.timestamp.min()).dt.total_seconds()
t["dec"] = t.authorization_result.eq("declined")
t["day"] = t.timestamp.dt.date
out = {}
out["rows"] = len(t); out["decline_rate"] = float(t.dec.mean())
out["referral_rate"] = float(t.authorization_result.eq("referral").mean())
out["decline_reason_shares"] = t.loc[t.dec,"decline_reason"].value_counts(normalize=True).round(4).to_dict()
out["de39_codes"] = t.issuer_response_code.value_counts().to_dict()
pm = t.groupby(t.timestamp.dt.floor("min")).size(); out["max_tx_per_minute_all"] = int(pm.max())
pmm = t.groupby(["merchant_category_code", t.timestamp.dt.floor("min")]).size(); out["max_tx_per_minute_per_mcc"] = int(pmm.max())
md = t.groupby(["merchant_category_code","day"]).dec.agg(["mean","size"])
out["mcc_day"] = {"n": int(len(md)), "decline_share_p01": float(md["mean"].quantile(.01)), "p50": float(md["mean"].median()), "p99": float(md["mean"].quantile(.99)), "max": float(md["mean"].max())}
out["mcc_decline_share"] = t.groupby("merchant_category_code").dec.mean().round(4).to_dict()
out["decline_share_fraud_vs_not"] = t.groupby("fraud_flag").dec.mean().round(4).to_dict()

def run(ts_fn, label):
    fires = {}; elig = set(); fired_days = set(); maxstat = -1
    for mcc, g in t.groupby("merchant_category_code", sort=True):
        det = FDCEDetector(block_ttl_s=None)
        ts = ts_fn(g); codes = np.where(g.authorization_result.eq("approved"), "00", g.issuer_response_code.values)
        days = g.day.values
        for i in range(len(g)):
            det.observe_auth_response(mcc, float(ts[i]), codes[i])
            r = det.check_r11(mcc, float(ts[i]))
            if r.n_responses >= R11_MIN_RESPONSES:
                elig.add((mcc, days[i])); maxstat = max(maxstat, r.statistic)
                if r.statistic > R11C_DELTA: fired_days.add((mcc, days[i]))
    n = len(elig); k = len(fired_days)
    ub = 1 - 0.025**(1/n) if (n and k == 0) else None
    out[label] = {"eligible_family_days": n, "fired_family_days": k, "max_statistic": round(float(maxstat),4), "exact95_upper_if_zero": ub}

# native timestamps (minute resolution)
run(lambda g: g.ts.values, "native")
# order-preserving rescaled replay: 1 response/s per family (60 per 60 s window), keeping arrival order and day labels.
run(lambda g: np.arange(len(g), dtype=float), "rescaled_1_per_s")
run(lambda g: np.arange(len(g)) * 0.6, "rescaled_100_per_min")
json.dump(out, open(sys.argv[3], "w"), indent=1, default=str); print(json.dumps(out, indent=1, default=str))
