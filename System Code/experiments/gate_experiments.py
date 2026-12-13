"""
gate_experiments.py  (isolated experiment for decision D2; changes nothing in the app)
---------------------------------------------------------------------------------------
Compares the CURRENT live alert gate (LiveNetworkIDS) with the proposed
alternatives. All rules are fixed in advance (constants below); none is
chosen from test results.

Labelled part: TON_IoT TEST records, each treated as one finished flow.
  S1  finished-flow scoring, trained threshold, no packet minimum
      (= the offline evaluation)
  S2  S1 + the current 5-packet minimum
  S3  reach of the current gate: a flow is scored from its 5th packet on,
      and an alert needs 4 anomalous votes among its last 5 scoring events,
      so a flow needs >= 8 packets before it can ever alert. Upper bound:
      assumes every scoring event of that flow is anomalous.
  S4  S1 + the current 30-sample live calibration
      (live threshold = max(trained, p95(first 30 scores) + 0.01)),
      bootstrapped over 500 random 30-record warm-ups drawn from normal
      records (a clean warm-up) and from the mixed test stream
  S5  per-source aggregation: alert on a source IP when >= N of its
      finished flows are anomalous (no timestamps in the CSV, so this is a
      whole-capture grouping; it shows the idea, not a timing result)

Live part (saved 60 s captures, no labels): what each rule does to the
volume of alerts on ordinary laptop traffic.

Usage: .venv\\Scripts\\python.exe "System Code\\experiments\\gate_experiments.py" <csv> <live.json> [...]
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
from offline_evaluation import compute_metrics  # noqa: E402

# current gate (live_sniffer_ids.LiveNetworkIDS)
CALIBRATION_SAMPLES, BASELINE_PERCENTILE, THRESHOLD_MARGIN = 30, 95.0, 0.01
FLOW_MIN_PACKETS, FLOW_WINDOW, FLOW_REQUIRED = 5, 5, 4
MIN_PACKETS_TO_ALERT = FLOW_MIN_PACKETS + FLOW_REQUIRED - 1  # 8
# proposed per-source aggregation (pre-declared)
SOURCE_MIN_ANOMALOUS_FLOWS = 10
BOOTSTRAPS = 500


def short(m):
    cm = m["confusion_matrix"]
    return {"tn": cm["tn"], "fp": cm["fp"], "fn": cm["fn"], "tp": cm["tp"],
            "accuracy": round(m["accuracy"], 4), "precision": round(m["precision"], 4),
            "recall": round(m["recall"], 4), "f1": round(m["f1"], 4), "fpr": round(m["fpr"], 4)}


def per_type(pred, types):
    return {t: round(float(pred[types == t].mean()), 4) for t in sorted(set(types))}


def main():
    csv, lives = sys.argv[1], sys.argv[2:]
    pipe = CyberSentryInferencePipeline()
    thr = pipe.threshold
    df = pd.read_csv(csv, low_memory=False)
    feats, label, atype = raw_features(df)
    splits, X, y = rebuild_splits(feats, label, atype)
    te = splits["test"]
    yt, tt = y[te], atype.values[te]
    src = df["src_ip"].astype(str).values[te]
    pk = (df["src_pkts"] + df["dst_pkts"]).values[te]
    s = np.array([r["anomaly_score"] for r in pipe.predict(X[te])])
    model = (s > thr).astype(int)
    R = {"rules": {"threshold": thr, "min_packets_to_alert_current_gate": MIN_PACKETS_TO_ALERT,
                   "source_min_anomalous_flows": SOURCE_MIN_ANOMALOUS_FLOWS}}

    # packet-count reality of the records
    R["records_by_total_packets"] = {
        t: {"n": int((tt == t).sum()),
            "share_lt_5_pkts": round(float((pk[tt == t] < FLOW_MIN_PACKETS).mean()), 4),
            "share_lt_8_pkts": round(float((pk[tt == t] < MIN_PACKETS_TO_ALERT).mean()), 4),
            "median_pkts": float(np.median(pk[tt == t]))}
        for t in sorted(set(tt))}

    S = {}
    S["S1_finished_flow_trained_threshold"] = {"overall": short(compute_metrics(yt, model, s)),
                                               "per_type_flagged": per_type(model, tt)}
    p2 = model * (pk >= FLOW_MIN_PACKETS)
    S["S2_plus_5_packet_minimum"] = {"overall": short(compute_metrics(yt, p2, s)),
                                     "per_type_flagged": per_type(p2, tt)}
    p3 = model * (pk >= MIN_PACKETS_TO_ALERT)
    S["S3_current_gate_reach_upper_bound"] = {"overall": short(compute_metrics(yt, p3, s)),
                                              "per_type_flagged": per_type(p3, tt)}

    rng = np.random.default_rng(42)
    for warm_name, pool in (("clean_normal_warmup", np.where(yt == 0)[0]), ("mixed_stream_warmup", np.arange(len(yt)))):
        thr_live, rec, fpr = [], [], []
        for _ in range(BOOTSTRAPS):
            w = rng.choice(pool, CALIBRATION_SAMPLES, replace=False)
            t_live = max(thr, float(np.percentile(s[w], BASELINE_PERCENTILE)) + THRESHOLD_MARGIN)
            p = s > t_live
            thr_live.append(t_live); rec.append(p[yt == 1].mean()); fpr.append(p[yt == 0].mean())
        S[f"S4_calibration_{warm_name}"] = {
            "live_threshold_median": float(np.median(thr_live)),
            "recall_median": round(float(np.median(rec)), 4),
            "recall_p5_p95": [round(float(np.percentile(rec, 5)), 4), round(float(np.percentile(rec, 95)), 4)],
            "fpr_median": round(float(np.median(fpr)), 4),
            "fpr_p5_p95": [round(float(np.percentile(fpr, 5)), 4), round(float(np.percentile(fpr, 95)), 4)],
        }

    # S5 per-source aggregation (ground truth: a source is "attacking" if any of its test rows is an attack)
    g = pd.DataFrame({"src": src, "y": yt, "pred": model}).groupby("src").agg(
        attacker=("y", "max"), flows=("y", "size"), anomalous=("pred", "sum"))
    g["alert"] = (g["anomalous"] >= SOURCE_MIN_ANOMALOUS_FLOWS).astype(int)
    g["any_flow_alert"] = (g["anomalous"] >= 1).astype(int)
    mixed = pd.DataFrame({"src": src, "y": yt}).groupby("src")["y"].nunique()
    S["S5_per_source_aggregation"] = {
        "sources": int(len(g)), "attacker_sources": int(g["attacker"].sum()),
        "sources_with_both_normal_and_attack_rows": int((mixed > 1).sum()),
        f">={SOURCE_MIN_ANOMALOUS_FLOWS}_anomalous_flows": short(compute_metrics(
            g["attacker"].values, g["alert"].values, g["anomalous"].values.astype(float))),
        "any_single_anomalous_flow": short(compute_metrics(
            g["attacker"].values, g["any_flow_alert"].values, g["anomalous"].values.astype(float))),
        "alerts_raised": {"per_source": int(g["alert"].sum()), "per_flow": int(model.sum())},
    }
    R["labelled_TON_test"] = S

    # live captures
    L = {}
    for path in lives:
        d = json.load(open(path))
        name = os.path.basename(path)
        for part in ("app_rows", "final_rows"):
            rows = np.asarray(d.get(part, []), dtype=np.float64)
            if not len(rows):
                continue
            sc = np.array([r["anomaly_score"] for r in pipe.predict(rows)])
            info = {"n": int(len(rows)), "trained_threshold_flagged": round(float((sc > thr).mean()), 4)}
            if part == "app_rows" and len(rows) > CALIBRATION_SAMPLES:
                t_live = max(thr, float(np.percentile(sc[:CALIBRATION_SAMPLES], BASELINE_PERCENTILE)) + THRESHOLD_MARGIN)
                after = sc[CALIBRATION_SAMPLES:]
                info["current_gate_live_threshold"] = t_live
                info["current_gate_score_above_live_threshold"] = round(float((after > t_live).mean()), 4)
                info["note"] = ("app_rows carry no flow key, so the 4-of-5 vote cannot be replayed exactly; "
                                "this is the share of post-calibration scoring events that would cast an anomalous vote")
            L[f"{name}:{part}"] = info
    R["live_unlabelled"] = L

    out = os.path.join(HERE, "results", "gate_experiments.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(R, f, indent=2)
    print(json.dumps(R, indent=1))


if __name__ == "__main__":
    main()
