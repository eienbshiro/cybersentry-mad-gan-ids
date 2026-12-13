"""
detection_analysis.py  (isolated experiment, changes nothing in the app)
------------------------------------------------------------------------
Questions answered with the labelled TON_IoT CSV and the saved live captures:

  A. Threshold: does the training rule, applied to VALIDATION scores only,
     reproduce threshold.pkl? Was the fallback used? How do alternative
     rules, each chosen on validation only, behave on test?
  B. Leakage: how many test rows are exact feature duplicates of training
     rows, and do the metrics hold on the test rows that are not?
  C. Protocol breakdown of the normal-class false-positive rate.
  D. Score components: ROC-AUC of raw MSE, IF score, discriminator alone,
     DR-Score (reported on test, nothing chosen from it).
  E. Context: ROC-AUC of single raw features (direction fixed on validation).
  F. Live mismatch: per-feature scaled values and per-feature share of the
     reconstruction error for TON normal / TON attack / live flows, range
     checks against the training rows, and nearest-neighbour distance to
     the training normal set.

Usage (inner CyberSentry folder):
  .venv\\Scripts\\python.exe "System Code\\experiments\\detection_analysis.py" <csv> [--live <json> ...]
Writes System Code/experiments/results/detection_analysis.json
"""
import argparse
import json
import os
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score
from sklearn.neighbors import NearestNeighbors

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.join(os.path.dirname(HERE), "backend")
sys.path.insert(0, BACKEND)

from evaluate_ton_iot import raw_features, rebuild_splits  # noqa: E402
from inference_pipeline import CyberSentryInferencePipeline  # noqa: E402
from offline_evaluation import compute_metrics  # noqa: E402

TARGET_RECALL = 0.90


def components(pipe, X, batch=16384):
    """MSE, IF score, discriminator validity and per-feature squared error."""
    out = {"mse": [], "score": [], "validity": [], "sq": []}
    for s in range(0, len(X), batch):
        xs = pipe.preprocess(X[s:s + batch])
        rec = np.asarray(pipe.generator.predict(xs, verbose=0, batch_size=4096), dtype=np.float32)
        sq = np.square(xs - rec).astype(np.float64)
        mse = sq.mean(axis=1)
        sc = -pipe.iso_forest.decision_function(pipe.error_scaler.transform(mse.reshape(-1, 1)))
        val = np.asarray(pipe.discriminator.predict(xs, verbose=0, batch_size=4096)).reshape(-1)
        out["mse"].append(mse); out["score"].append(sc); out["validity"].append(val); out["sq"].append(sq)
    return {k: np.concatenate(v) for k, v in out.items()}


def training_threshold_rule(y_val, s_val):
    """mad_gan_prototype_ver5.py: best val F1 among thresholds with val recall >= 0.90."""
    order = np.sort(np.unique(s_val))
    pos = (y_val == 1)
    n_pos, n_neg = pos.sum(), (~pos).sum()
    # vectorised: prediction = score > t
    s_pos = np.sort(s_val[pos]); s_neg = np.sort(s_val[~pos])
    tp = n_pos - np.searchsorted(s_pos, order, side="right")
    fp = n_neg - np.searchsorted(s_neg, order, side="right")
    recall = tp / n_pos
    prec = np.where(tp + fp > 0, tp / np.maximum(tp + fp, 1), 0)
    f1 = np.where(prec + recall > 0, 2 * prec * recall / np.maximum(prec + recall, 1e-12), 0)
    ok = recall >= TARGET_RECALL
    if not ok.any():
        return None, order, tp, fp, n_pos, n_neg
    f1_ok = np.where(ok, f1, -1)
    return float(order[int(np.argmax(f1_ok))]), order, tp, fp, n_pos, n_neg


def rule_at_fpr(order, fp, n_neg, max_fpr):
    """Smallest threshold whose validation FPR <= max_fpr."""
    fpr = fp / n_neg
    ok = np.where(fpr <= max_fpr)[0]
    return float(order[ok[0]])


def youden(order, tp, fp, n_pos, n_neg):
    j = tp / n_pos - fp / n_neg
    return float(order[int(np.argmax(j))])


def short(m):
    cm = m["confusion_matrix"]
    return {"tn": cm["tn"], "fp": cm["fp"], "fn": cm["fn"], "tp": cm["tp"],
            "accuracy": round(m["accuracy"], 4), "precision": round(m["precision"], 4),
            "recall": round(m["recall"], 4), "f1": round(m["f1"], 4), "fpr": round(m["fpr"], 4)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--live", nargs="*", default=[])
    ap.add_argument("--out", default=os.path.join(HERE, "results", "detection_analysis.json"))
    a = ap.parse_args()

    pipe = CyberSentryInferencePipeline()
    names = pipe.feature_names
    df = pd.read_csv(a.csv, low_memory=False)
    feats, label, atype = raw_features(df)
    splits, X, y = rebuild_splits(feats, label, atype)
    types = atype.values
    proto_raw = df["proto"].astype(str).str.lower().values
    R = {}

    tr, va, te = splits["train"], splits["val"], splits["test"]
    print("[*] scoring train/val/test ...")
    C = {k: components(pipe, X[idx]) for k, idx in (("train", tr), ("val", va), ("test", te))}

    # ---------------- A. threshold ----------------
    t_rule, order, tp, fp, n_pos, n_neg = training_threshold_rule(y[va], C["val"]["score"])
    saved = pipe.threshold
    # MSE at which the IF score crosses the threshold (search on a fine grid)
    grid = np.logspace(-4, 2, 20001)
    gsc = -pipe.iso_forest.decision_function(pipe.error_scaler.transform(grid.reshape(-1, 1)))
    above = gsc > saved
    crossings = np.where(np.diff(above.astype(int)) != 0)[0]
    A = {
        "saved_threshold": saved,
        "reproduced_from_validation": t_rule,
        "matches": (t_rule is not None and abs(t_rule - saved) < 1e-9),
        "fallback_used": t_rule is None,
        "min_validation_score": float(order[0]),
        "mse_crossings_of_threshold": [float(grid[i + 1]) for i in crossings],
        "train_mse_percentiles": {p: float(np.percentile(C["train"]["mse"], p)) for p in (50, 90, 95, 98, 99, 99.9)},
        "train_flagged_rate": float((C["train"]["score"] > saved).mean()),
    }
    alt = {
        "training_rule (saved)": saved,
        "val_fpr<=0.02": rule_at_fpr(order, fp, n_neg, 0.02),
        "val_fpr<=0.01": rule_at_fpr(order, fp, n_neg, 0.01),
        "val_youden_max": youden(order, tp, fp, n_pos, n_neg),
    }
    A["alternatives_chosen_on_validation"] = {}
    for nm, t in alt.items():
        A["alternatives_chosen_on_validation"][nm] = {
            "threshold": t,
            "val": short(compute_metrics(y[va], (C["val"]["score"] > t).astype(int), C["val"]["score"])),
            "test": short(compute_metrics(y[te], (C["test"]["score"] > t).astype(int), C["test"]["score"])),
        }
    # validation sensitivity curve (no test data)
    A["validation_curve"] = []
    for q in (0.5, 0.8, 0.9, 0.95, 0.98, 0.99):
        t = float(np.quantile(C["val"]["score"][y[va] == 0], q))
        p = (C["val"]["score"] > t).astype(int)
        A["validation_curve"].append({"normal_quantile": q, "threshold": t,
                                      **short(compute_metrics(y[va], p, C["val"]["score"]))})
    R["A_threshold"] = A

    # ---------------- B. duplicates / leakage ----------------
    key = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).values
    train_keys = set(key[tr])
    dup_mask = np.array([k in train_keys for k in key[te]])
    pred_te = (C["test"]["score"] > saved).astype(int)
    # identical feature vectors carrying both labels anywhere in the file
    kdf = pd.DataFrame({"k": key, "y": y})
    both = kdf.groupby("k")["y"].nunique()
    conflict_keys = set(both[both > 1].index)
    B = {
        "test_rows": int(len(te)),
        "test_rows_identical_to_a_training_row": int(dup_mask.sum()),
        "of_which_label_attack": int((y[te][dup_mask] == 1).sum()),
        "of_which_label_normal": int((y[te][dup_mask] == 0).sum()),
        "rows_whose_feature_vector_has_both_labels": int(np.isin(key, list(conflict_keys)).sum()),
        "test_metrics_all": short(compute_metrics(y[te], pred_te, C["test"]["score"])),
        "test_metrics_excluding_train_duplicates": short(compute_metrics(
            y[te][~dup_mask], pred_te[~dup_mask], C["test"]["score"][~dup_mask])),
        "test_roc_auc_excluding_train_duplicates": float(roc_auc_score(y[te][~dup_mask], C["test"]["score"][~dup_mask])),
    }
    R["B_leakage"] = B

    # ---------------- C. protocol breakdown ----------------
    Cp = {}
    pr_te = proto_raw[te]
    for p in ("tcp", "udp", "icmp"):
        for lab in (0, 1):
            sel = (pr_te == p) & (y[te] == lab)
            if sel.sum():
                Cp[f"{p}_label{lab}"] = {"n": int(sel.sum()), "flagged_rate": float(pred_te[sel].mean())}
    Cp["train_normal_proto_share"] = {p: float((proto_raw[tr] == p).mean()) for p in ("tcp", "udp", "icmp")}
    Cp["all_attack_proto_share"] = {p: float((proto_raw[y == 1] == p).mean()) for p in ("tcp", "udp", "icmp")}
    R["C_protocol"] = Cp

    # ---------------- D. score components ----------------
    yt = y[te]
    R["D_components_test_auc"] = {
        "isolation_forest_score (the decision)": float(roc_auc_score(yt, C["test"]["score"])),
        "raw_reconstruction_mse": float(roc_auc_score(yt, C["test"]["mse"])),
        "discriminator_alone (1 - validity)": float(roc_auc_score(yt, 1 - C["test"]["validity"])),
        "dr_score (0.5 recon + 0.5 disc)": float(roc_auc_score(
            yt, 0.5 * C["test"]["mse"] / (1 + C["test"]["mse"]) + 0.5 * (1 - np.clip(C["test"]["validity"], 0, 1)))),
        "discriminator_validity_mean": {"train_normal": float(C["train"]["validity"].mean()),
                                        "test_normal": float(C["test"]["validity"][yt == 0].mean()),
                                        "test_attack": float(C["test"]["validity"][yt == 1].mean())},
    }

    # ---------------- E. single-feature context ----------------
    E = {}
    for i, n in enumerate(names):
        v_auc = roc_auc_score(y[va], X[va, i])
        sign = 1.0 if v_auc >= 0.5 else -1.0  # direction chosen on validation
        E[n] = float(roc_auc_score(y[te], sign * X[te, i]))
    R["E_single_feature_test_auc"] = dict(sorted(E.items(), key=lambda kv: -kv[1]))

    # ---------------- F. live mismatch ----------------
    Xs_train = pipe.preprocess(X[tr])
    nn = NearestNeighbors(n_neighbors=2).fit(Xs_train)
    lo, hi = X[tr].min(axis=0), X[tr].max(axis=0)
    p1, p99 = np.percentile(X[tr], 1, axis=0), np.percentile(X[tr], 99, axis=0)

    def profile(Xraw, sq, is_train=False):
        Xs = pipe.preprocess(Xraw)
        d, _ = nn.kneighbors(Xs)
        dist = d[:, 1] if is_train else d[:, 0]
        share = sq / np.maximum(sq.sum(axis=1, keepdims=True), 1e-12)
        return {
            "n": int(len(Xraw)),
            "flagged_rate": float(((-pipe.iso_forest.decision_function(
                pipe.error_scaler.transform(sq.mean(axis=1).reshape(-1, 1)))) > saved).mean()),
            "median_mse": float(np.median(sq.mean(axis=1))),
            "median_nn_distance_to_train_normal": float(np.median(dist)),
            "proto_share": {str(int(k)): float((Xraw[:, 2] == k).mean()) for k in (1, 6, 17)},
            "per_feature": {n: {
                "median_raw": float(np.median(Xraw[:, i])),
                "median_scaled_z": float(np.median(Xs[:, i])),
                "mean_share_of_error": float(share[:, i].mean()),
                "outside_train_min_max": float(((Xraw[:, i] < lo[i]) | (Xraw[:, i] > hi[i])).mean()),
                "outside_train_p1_p99": float(((Xraw[:, i] < p1[i]) | (Xraw[:, i] > p99[i])).mean()),
            } for i, n in enumerate(names)},
        }

    sub = np.random.default_rng(0).choice(len(tr), 3000, replace=False)
    F = {"ton_train_normal(sample)": profile(X[tr][sub], C["train"]["sq"][sub], is_train=True),
         "ton_test_normal": profile(X[te][yt == 0], C["test"]["sq"][yt == 0]),
         "ton_test_attack": profile(X[te][yt == 1], C["test"]["sq"][yt == 1])}
    for path in a.live:
        d = json.load(open(path))
        for part in ("final_rows", "app_rows"):
            rows = np.asarray(d.get(part, []), dtype=np.float64)
            if len(rows):
                cc = components(pipe, rows)
                F[f"live:{os.path.basename(path)}:{part}"] = profile(rows, cc["sq"])
    R["F_mismatch"] = F

    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(R, f, indent=2, default=float)
    print(json.dumps({k: R[k] for k in ("A_threshold", "B_leakage", "C_protocol", "D_components_test_auc",
                                        "E_single_feature_test_auc")}, indent=1, default=float)[:12000])
    print("\n[F] summary")
    for k, v in F.items():
        top = sorted(v["per_feature"].items(), key=lambda kv: -kv[1]["mean_share_of_error"])[:4]
        print(f"  {k:70s} n={v['n']:6d} flagged={v['flagged_rate']:.3f} medMSE={v['median_mse']:.4f} "
              f"NN={v['median_nn_distance_to_train_normal']:.3f} proto={v['proto_share']}")
        print("      top error features:", [(n, round(s['mean_share_of_error'], 3), round(s['median_scaled_z'], 2)) for n, s in top])
    print(f"\n[+] wrote {a.out}")


if __name__ == "__main__":
    main()
