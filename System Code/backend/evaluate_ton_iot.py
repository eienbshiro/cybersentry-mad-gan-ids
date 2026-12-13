"""
evaluate_ton_iot.py
-------------------
Offline evaluation of the deployed MAD-GAN model (System Code/model) on the
labelled TON_IoT network dataset it was trained from.

Usage (from the inner CyberSentry folder):
    .venv\\Scripts\\python.exe "System Code\\backend\\evaluate_ton_iot.py" "<path>\\train_test_network(in).csv"
or  .\\run_cybersentry.ps1 evaluate "<path>\\train_test_network(in).csv"

What it does, and why it can be trusted:
  1. Applies the training script's preprocess() column handling
     (model/mad_gan_prototype_ver5.py) to build the 18 raw features. The
     log1p step is left to the inference pipeline, which applies the same
     transform on the same 11 columns.
  2. Rebuilds the training script's splits exactly: same row order, same
     SEED=42, the same three train_test_split() calls. Only the held-out
     TEST rows (20% of normal + 90% of attacks) are scored; the
     validation rows are reported separately because the threshold was
     chosen on them.
  3. Verifies the rebuild: it refits a StandardScaler on the rebuilt
     training rows and compares it with model/feature_scaler.pkl. If they
     differ, the CSV is not the file the model was trained on (or rows
     were reordered) and the script stops instead of reporting numbers.
  4. Scores with the unchanged model and threshold, using
     CyberSentryInferencePipeline, the same code the live app uses.

Outputs (System Code/data/evaluation/):
  ton_iot_evaluation.json      metrics, confusion matrices, per-attack-type
                               recall, provenance (CSV hash, model hash, time)
  ton_iot_test_predictions.csv one row per test sample: label, type,
                               prediction, anomaly score, reconstruction error

Nothing here tunes the model or threshold, and the test rows are never
used to choose anything.
"""
import argparse
import datetime
import hashlib
import json
import os
import sys

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
SYSTEM_CODE = os.path.dirname(BACKEND_DIR)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from inference_pipeline import CyberSentryInferencePipeline  # noqa: E402
from offline_evaluation import compute_metrics  # noqa: E402

SEED = 42  # mad_gan_prototype_ver5.py
DEFAULT_MODEL_DIR = os.path.join(SYSTEM_CODE, "model")
DEFAULT_OUT_DIR = os.path.join(SYSTEM_CODE, "data", "evaluation")

# --- copied from mad_gan_prototype_ver5.py preprocess() -------------------
DROP_COLUMNS = [
    'id', 'attack_cat', 'type',
    'srcip', 'dstip', 'src_ip', 'dst_ip', 'source_ip', 'destination_ip',
    'srcaddr', 'dstaddr', 'service', 'conn_state', 'missed_bytes',
    'dns_query', 'dns_qclass', 'dns_qtype', 'dns_rcode',
    'dns_aa', 'dns_rd', 'dns_ra', 'dns_rejected',
    'ssl_version', 'ssl_cipher', 'ssl_resumed', 'ssl_established',
    'ssl_subject', 'ssl_issuer',
    'http_trans_depth', 'http_method', 'http_uri', 'http_version',
    'http_request_body_len', 'http_response_body_len', 'http_status_code',
    'http_user_agent', 'http_orig_mime_types', 'http_resp_mime_types',
    'weird_name', 'weird_addl', 'weird_notice',
]
PROTO_MAP = {'tcp': 6, 'udp': 17, 'icmp': 1}
SKEWED_FEATURES = [
    'duration', 'src_bytes', 'dst_bytes',
    'src_pkts', 'dst_pkts', 'src_ip_bytes', 'dst_ip_bytes',
    'total_bytes', 'total_pkts', 'byte_rate', 'pkt_rate',
]


def raw_features(dataframe):
    """
    Training preprocess() without its final log1p step.
    Returns (features_df, label_series, type_series_or_None).
    """
    df = dataframe.copy()
    df.columns = df.columns.str.lower()
    attack_type = df['type'].astype(str) if 'type' in df.columns else None

    df = df.drop(columns=DROP_COLUMNS, errors='ignore')
    if 'proto' in df.columns:
        df['proto'] = df['proto'].astype(str).str.lower().map(PROTO_MAP).fillna(0).astype(float)

    # Training used select_dtypes('object'); pandas 3 reads text as the 'str'
    # dtype, which that call can miss, so test "not numeric" instead.
    leftover = [c for c in df.columns if not pd.api.types.is_numeric_dtype(df[c])]
    if leftover:
        raise ValueError(f"Unexpected categorical columns (training would also stop here): {leftover}")

    eps = 1e-6
    df['total_bytes'] = df['src_bytes'] + df['dst_bytes']
    df['total_pkts'] = df['src_pkts'] + df['dst_pkts']
    df['byte_rate'] = df['total_bytes'] / (df['duration'] + eps)
    df['pkt_rate'] = df['total_pkts'] / (df['duration'] + eps)
    df['avg_src_pkt_size'] = df['src_bytes'] / (df['src_pkts'] + eps)
    df['avg_dst_pkt_size'] = df['dst_bytes'] / (df['dst_pkts'] + eps)
    df['src_dst_byte_ratio'] = df['src_bytes'] / (df['dst_bytes'] + 1.0)
    df['src_dst_pkt_ratio'] = df['src_pkts'] / (df['dst_pkts'] + 1.0)

    # Training replaced inf/NaN with 0 after the log transform; doing it
    # before gives identical values (log1p(0) == 0, clip handles negatives).
    df = df.replace([np.inf, -np.inf], 0.0).fillna(0.0)

    label = df.pop('label').astype(int)
    return df, label, attack_type


def log_space(X, feature_names):
    """The log1p(clip(0)) step training applied before fitting the scaler."""
    X = np.array(X, dtype=np.float64, copy=True)
    for i, name in enumerate(feature_names):
        if name in SKEWED_FEATURES:
            X[:, i] = np.log1p(np.clip(X[:, i], 0, None))
    return X


def rebuild_splits(features, label, attack_type):
    """Exactly the three train_test_split calls of the training script."""
    X = features.values
    y = label.values
    idx = np.arange(len(y))
    normal_idx, attack_idx = idx[y == 0], idx[y == 1]

    train_idx, temp_idx = train_test_split(normal_idx, test_size=0.40, random_state=SEED, shuffle=True)
    val_idx, normal_test_idx = train_test_split(temp_idx, test_size=0.50, random_state=SEED, shuffle=True)
    attack_val_idx, attack_test_idx = train_test_split(attack_idx, test_size=0.90, random_state=SEED, shuffle=True)
    return {
        "train": train_idx,
        "val": np.concatenate([val_idx, attack_val_idx]),
        "test": np.concatenate([normal_test_idx, attack_test_idx]),
    }, X, y


def verify_against_saved_scaler(X_train_raw, feature_names, saved_scaler):
    """Relative differences between a scaler refit on the rebuilt training
    rows and the saved one; ~1e-12 when the split is reproduced exactly."""
    refit = StandardScaler().fit(log_space(X_train_raw, feature_names))
    mean_diff = float(np.max(np.abs(refit.mean_ - saved_scaler.mean_) / (np.abs(saved_scaler.mean_) + 1e-9)))
    scale_diff = float(np.max(np.abs(refit.scale_ / saved_scaler.scale_ - 1.0)))
    return mean_diff, scale_diff


def sha256_file(path, limit=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def score(pipeline, X, batch=8192):
    preds, scores, errors, dr = [], [], [], []
    for start in range(0, len(X), batch):
        for r in pipeline.predict(X[start:start + batch]):
            preds.append(int(r["model_is_anomaly"]))
            scores.append(r["anomaly_score"])
            errors.append(r["reconstruction_error"])
            dr.append(r["dr_score"])
    return np.array(preds), np.array(scores), np.array(errors), np.array(dr)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", help="TON_IoT network CSV the model was trained on, e.g. train_test_network(in).csv")
    ap.add_argument("--model-dir", default=DEFAULT_MODEL_DIR)
    ap.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    ap.add_argument("--allow-unverified-split", action="store_true",
                    help="Report even if the rebuilt training split does not match the saved scaler. "
                         "Results are then marked UNVERIFIED (test rows may overlap training rows).")
    args = ap.parse_args(argv)

    pipeline = CyberSentryInferencePipeline(model_dir=args.model_dir)
    names = pipeline.feature_names

    print(f"[*] Reading {args.csv}")
    df = pd.read_csv(args.csv, low_memory=False)
    features, label, attack_type = raw_features(df)
    if list(features.columns) != names:
        raise SystemExit(f"Feature columns after preprocessing do not match model/config.json.\n"
                         f"  data:  {list(features.columns)}\n  model: {names}")
    print(f"    rows={len(df)}  normal={(label == 0).sum()}  attack={(label == 1).sum()}")

    splits, X, y = rebuild_splits(features, label, attack_type)
    mean_diff, scale_diff = verify_against_saved_scaler(X[splits["train"]], names, pipeline.scaler)
    split_verified = mean_diff < 1e-7 and scale_diff < 1e-7
    print(f"[*] Split check vs feature_scaler.pkl: max relative mean diff={mean_diff:.3g}, "
          f"max scale ratio diff={scale_diff:.3g} -> {'VERIFIED' if split_verified else 'MISMATCH'}")
    if not split_verified and not args.allow_unverified_split:
        raise SystemExit("[!] The rebuilt training split does not reproduce the saved scaler, so the test "
                         "split cannot be trusted to exclude training rows. Use the exact CSV the model "
                         "was trained on, or pass --allow-unverified-split (results marked UNVERIFIED).")

    results = {}
    os.makedirs(args.out_dir, exist_ok=True)
    for split in ("val", "test"):
        idx = splits[split]
        pred, sc, err, dr = score(pipeline, X[idx])
        m = compute_metrics(y[idx], pred, sc)
        m["dr_score_roc_auc"] = compute_metrics(y[idx], pred, dr)["roc_auc"]
        if attack_type is not None:
            types = attack_type.values[idx]
            per_type = {}
            for t in sorted(set(types)):
                sel = types == t
                per_type[t] = {"n": int(sel.sum()),
                               "flagged_rate": float(pred[sel].mean()),
                               "median_score": float(np.median(sc[sel]))}
            m["per_type"] = per_type
        results[split] = m
        if split == "test":
            out = pd.DataFrame({
                "row_index": idx, "label": y[idx],
                "type": attack_type.values[idx] if attack_type is not None else "",
                "prediction": pred, "anomaly_score": sc,
                "reconstruction_error": err, "dr_score": dr,
            })
            out.to_csv(os.path.join(args.out_dir, "ton_iot_test_predictions.csv"), index=False)

    report = {
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "status": "VERIFIED" if split_verified else "UNVERIFIED",
        "dataset": {"path": os.path.abspath(args.csv), "sha256": sha256_file(args.csv),
                    "rows": int(len(df)), "normal": int((label == 0).sum()), "attack": int((label == 1).sum())},
        "split_check": {"max_relative_mean_diff": mean_diff, "max_scale_ratio_diff": scale_diff},
        "model": {"dir": os.path.abspath(args.model_dir), "threshold": pipeline.threshold,
                  "feature_scaler_sha256": sha256_file(os.path.join(args.model_dir, "feature_scaler.pkl")),
                  "generator_sha256": sha256_file(os.path.join(args.model_dir, "generator.keras"))},
        "decision_rule": "anomaly if -IsolationForest.decision_function(error_scaler(MSE)) > threshold "
                         "(model decision, no live calibration gate)",
        "splits": {"val": "20% of normal held out + 10% of attacks; the threshold was CHOSEN on this split",
                   "test": "20% of normal held out + 90% of attacks; never used for any choice"},
        "results": results,
    }
    path = os.path.join(args.out_dir, "ton_iot_evaluation.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    t = results["test"]
    cm = t["confusion_matrix"]
    print(f"\n=== TEST split ({report['status']}) n={t['n']} (normal {t['n_normal']}, attack {t['n_anomaly']})")
    print(f"    TN={cm['tn']} FP={cm['fp']} FN={cm['fn']} TP={cm['tp']}")
    print(f"    accuracy={t['accuracy']:.4f} precision={t['precision']:.4f} recall/DR={t['recall']:.4f} "
          f"F1={t['f1']:.4f} FPR={t['fpr']:.4f} ROC-AUC={t['roc_auc']:.4f} (DR-Score AUC {t['dr_score_roc_auc']:.4f})")
    for name, v in t.get("per_type", {}).items():
        print(f"    {name:12s} n={v['n']:7d} flagged={v['flagged_rate']*100:6.2f}%")
    print(f"\n[+] Wrote {path}")


if __name__ == "__main__":
    main()
