"""
live_threshold_whatif.py  (isolated experiment, changes nothing in the app)
--------------------------------------------------------------------------
If the decision threshold were raised until X% of the captured live laptop
flows counted as normal, how many TON_IoT attacks would still be caught?
Uses the VALIDATION split only (never the test split), so nothing here is
tuned on test data. Also prints which features of the live flows fall
outside the training-normal range.

Usage: .venv\\Scripts\\python.exe "System Code\\experiments\\live_threshold_whatif.py" <csv> <live.json> [...]
"""
import json
import os
import sys

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "backend"))
from evaluate_ton_iot import raw_features, rebuild_splits  # noqa: E402
from inference_pipeline import CyberSentryInferencePipeline  # noqa: E402


def scores(pipe, X):
    return np.array([r["anomaly_score"] for r in pipe.predict(X)])


def main():
    csv, lives = sys.argv[1], sys.argv[2:]
    pipe = CyberSentryInferencePipeline()
    names = pipe.feature_names
    feats, label, atype = raw_features(pd.read_csv(csv, low_memory=False))
    splits, X, y = rebuild_splits(feats, label, atype)
    va, tr = splits["val"], splits["train"]
    s_val = scores(pipe, X[va]); y_val = y[va]; t_val = atype.values[va]
    lo, hi = X[tr].min(axis=0), X[tr].max(axis=0)
    p99 = np.percentile(X[tr], 99, axis=0)
    out = {}
    for path in lives:
        d = json.load(open(path))
        rows = np.asarray(d["final_rows"], dtype=np.float64)
        s_live = scores(pipe, rows)
        res = {"n_live_final_flows": int(len(rows)), "rows": []}
        for keep_normal in (0.5, 0.8, 0.95):
            t = float(np.quantile(s_live, keep_normal))
            res["rows"].append({
                "live_flows_counted_normal": keep_normal, "threshold": t,
                "val_attack_recall": float((s_val[y_val == 1] > t).mean()),
                "val_normal_fpr": float((s_val[y_val == 0] > t).mean()),
                "val_recall_by_type": {k: round(float((s_val[t_val == k] > t).mean()), 3)
                                       for k in sorted(set(t_val)) if k != "normal"},
            })
        res["features_outside_train_range"] = {
            n: {"above_train_max": float((rows[:, i] > hi[i]).mean()),
                "below_train_min": float((rows[:, i] < lo[i]).mean()),
                "above_train_p99": float((rows[:, i] > p99[i]).mean())}
            for i, n in enumerate(names)}
        out[os.path.basename(path)] = res
    dst = os.path.join(HERE, "results", "live_threshold_whatif.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    for k, v in out.items():
        print(k, "n=", v["n_live_final_flows"])
        for r in v["rows"]:
            print(f"   {int(r['live_flows_counted_normal']*100)}% live normal -> val recall {r['val_attack_recall']:.3f}, "
                  f"val FPR {r['val_normal_fpr']:.3f}  {r['val_recall_by_type']}")
        bad = {n: f for n, f in v["features_outside_train_range"].items()
               if f["above_train_p99"] > 0.2 or f["above_train_max"] > 0 or f["below_train_min"] > 0}
        print("   features beyond training range:", json.dumps(bad))
    print("[+] wrote", dst)


if __name__ == "__main__":
    main()
