"""
train_experimental.py - experimental MAD-GAN trained with representative normal traffic (separate from the original).

  .venv\\Scripts\\python.exe "System Code\\experiments\\laptop_normal\\train_experimental.py"

Data (no row is ever used in more than one split):
  TON_IoT            original SEED=42 splits (train normal / val / test), verified against the original scaler
  laptop Wi-Fi       today's session split by TIME: first 60% train, next 20% val, last 20% test, flows that
                     start within BUFFER_S of a boundary are dropped (no near-duplicates across splits);
                     the earlier session (another day) is an extra, fully independent test set
  simulator          separate capture sessions per split (capture_sim_flows.py); attacks only in val/test

Variants (same architecture and 800-step schedule as mad_gan_prototype_ver5.py):
  laptop_v1   training normal = TON train normal + laptop Wi-Fi train block
  laptop_v2   laptop_v1 + simulator normal train sessions
Change from the original method, documented: each training batch is half TON normal, half local normal
(otherwise the ~4% local rows are barely seen in 800 steps). Scaler, error scaler, Isolation Forest and
threshold are refitted for each variant on its own training data; the threshold uses the original rule
(best validation F1 with validation recall >= 0.90) on the pooled validation set.

The original model in System Code/model is only READ (scored on the same test sets for comparison).
Artifacts: System Code/model_experimental/<variant>/ ; results: experiments/results/experimental_models.json
"""
import glob
import json
import os
import sys
import time

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
EXP = os.path.dirname(HERE)
SYSTEM_CODE = os.path.dirname(EXP)
ROOT = os.path.dirname(SYSTEM_CODE)
sys.path[:0] = [os.path.join(SYSTEM_CODE, "backend"), EXP]
from evaluate_ton_iot import log_space, raw_features, rebuild_splits, verify_against_saved_scaler  # noqa: E402
from offline_evaluation import compute_metrics  # noqa: E402
from detection_analysis import training_threshold_rule  # noqa: E402
from baseline_comparison import BATCH, LR, STEPS, build_discriminator, build_generator  # noqa: E402

CSV = os.path.join(ROOT, "data", "train_test_network(in).csv")
DATA = os.path.join(HERE, "data")
OUT_MODELS = os.path.join(SYSTEM_CODE, "model_experimental")
SEED = 42
BUFFER_S = 30.0
FEATURES = None


def load_laptop():
    files = sorted(glob.glob(os.path.join(DATA, "laptop_normal_flows_*.csv")))
    sessions = {os.path.basename(f)[len("laptop_normal_flows_"):-4]: pd.read_csv(f) for f in files}
    return sessions


def time_split(df, fractions=(0.6, 0.8)):
    t_end = df["t_start_s"].max()
    cuts = [t_end * f for f in fractions]
    near = np.zeros(len(df), dtype=bool)
    for c in cuts:
        near |= (df["t_start_s"] - c).abs() < BUFFER_S
    part = np.where(df["t_start_s"] < cuts[0], "train", np.where(df["t_start_s"] < cuts[1], "val", "test"))
    return {s: df[(part == s) & ~near] for s in ("train", "val", "test")}, int(near.sum())


def macro_threshold(sources_val):
    """Pre-declared iteration-2 rule, VALIDATION ONLY: maximise (mean recall over suspicious sources)
    - (mean FPR over normal sources), every source weighted equally.
    sources_val: list of (scores, is_suspicious_source: bool)."""
    cand = np.unique(np.concatenate([s for s, _ in sources_val]))
    best_t, best_j = None, -9.0
    for t in cand[:: max(1, len(cand) // 4000)]:
        rec = [float((s > t).mean()) for s, sus in sources_val if sus]
        fpr = [float((s > t).mean()) for s, sus in sources_val if not sus]
        j = np.mean(rec) - np.mean(fpr)
        if j > best_j:
            best_j, best_t = j, float(t)
    return best_t, best_j


def train_gan(X_ton, X_local, seed, steps=STEPS):
    """mad_gan_prototype_ver5 training loop; batches are half TON normal, half local normal."""
    import tensorflow as tf
    tf.keras.utils.set_random_seed(seed)
    rng = np.random.default_rng(seed)
    f = X_ton.shape[1]
    G, D = build_generator(f), build_discriminator(f)
    opt = tf.keras.optimizers.Adam(LR, beta_1=0.5)

    @tf.function
    def g_step(noisy, real):
        with tf.GradientTape() as tape:
            out = G(noisy, training=True)
            val = D(out, training=False)
            loss = 0.9 * tf.reduce_mean(tf.square(real - out)) + \
                0.1 * tf.reduce_mean(tf.keras.losses.binary_crossentropy(tf.ones_like(val), val))
        opt.apply_gradients(zip(tape.gradient(loss, G.trainable_variables), G.trainable_variables))
        return loss

    half = BATCH // 2
    for step in range(steps):
        real = np.vstack([X_ton[rng.integers(0, len(X_ton), half)],
                          X_local[rng.integers(0, len(X_local), BATCH - half)]]).astype(np.float32)
        noise_std = max(0.01, 0.05 * (1.0 - step / steps))
        noisy = (real + rng.normal(0, noise_std, real.shape)).astype(np.float32)
        fake = G(noisy, training=False).numpy()
        D.train_on_batch(real, rng.uniform(0.9, 1.0, (BATCH, 1)).astype(np.float32))
        D.train_on_batch(fake, rng.uniform(0.0, 0.1, (BATCH, 1)).astype(np.float32))
        g_step(tf.constant(noisy), tf.constant(real))
    return G, D


ITERATION = 1


def load_scorer(d, names):
    import joblib
    import tensorflow as tf
    return Scorer(joblib.load(os.path.join(d, "feature_scaler.pkl")),
                  tf.keras.models.load_model(os.path.join(d, "generator.keras")),
                  joblib.load(os.path.join(d, "error_scaler.pkl")), joblib.load(os.path.join(d, "isolation_forest.pkl")),
                  float(joblib.load(os.path.join(d, "threshold.pkl"))), names)


class Scorer:
    """Same scoring stack as the deployed pipeline: log1p -> scaler -> generator MSE -> error scaler -> IF."""

    def __init__(self, scaler, G, err_scaler, iso, threshold, names):
        self.scaler, self.G, self.err, self.iso, self.threshold, self.names = scaler, G, err_scaler, iso, threshold, names

    def scores(self, Xraw):
        Xs = self.scaler.transform(log_space(Xraw, self.names)).astype(np.float32)
        mse = np.mean(np.square(Xs - self.G.predict(Xs, batch_size=4096, verbose=0)), axis=1)
        return -self.iso.decision_function(self.err.transform(mse.reshape(-1, 1)))


def metrics_block(y, s, thr):
    p = (s > thr).astype(int)
    m = compute_metrics(y, p, s)
    cm = m["confusion_matrix"]
    out = {"n": int(len(y)), "tn": cm["tn"], "fp": cm["fp"], "fn": cm["fn"], "tp": cm["tp"],
           "fpr": None if m["fpr"] != m["fpr"] else round(m["fpr"], 4),
           "recall": None if m["recall"] != m["recall"] else round(m["recall"], 4)}
    if 0 < y.sum() < len(y):
        out.update({k: round(m[k], 4) for k in ("precision", "f1", "accuracy", "roc_auc")})
    return out


def main():
    from inference_pipeline import CyberSentryInferencePipeline
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    import joblib

    orig = CyberSentryInferencePipeline()
    names = orig.feature_names
    df = pd.read_csv(CSV, low_memory=False)
    feats, label, atype = raw_features(df)
    splits, X, y = rebuild_splits(feats, label, atype)
    md, sd = verify_against_saved_scaler(X[splits["train"]], names, orig.scaler)
    assert md < 1e-7 and sd < 1e-7, "TON split not reproduced"
    ton = {k: (X[i], y[i], atype.values[i]) for k, i in splits.items()}

    laptop = load_laptop()
    sess = sorted(laptop)
    today, earlier = sess[-1], sess[:-1]
    lt, dropped = time_split(laptop[today])
    lap = {k: v[names].to_numpy(float) for k, v in lt.items()}
    lap_other = np.vstack([laptop[s][names].to_numpy(float) for s in earlier]) if earlier else np.empty((0, 18))
    sim = pd.read_csv(os.path.join(DATA, "sim_flows.csv"))
    simx = {k: sim[sim.split == k] for k in ("train", "val", "test")}

    data_meta = {
        "ton": {k: int(len(v[1])) for k, v in ton.items()},
        "laptop_sessions": {s: int(len(laptop[s])) for s in sess},
        "laptop_today": today, "laptop_split_rows": {k: int(len(v)) for k, v in lap.items()},
        "laptop_dropped_near_boundaries": dropped, "laptop_other_sessions_test_rows": int(len(lap_other)),
        "sim_rows": {k: {"normal": int((v.label == "normal").sum()), "attack-like": int((v.label != "normal").sum())}
                     for k, v in simx.items()},
    }
    print(json.dumps(data_meta, indent=1), flush=True)

    # ---- identical validation / test sets for every model
    def sim_xy(part, normal_only=False):
        d = simx[part]
        if normal_only:
            d = d[d.label == "normal"]
        return d[names].to_numpy(float), (d.label != "normal").astype(int).to_numpy(), d.profile.to_numpy()
    sv_x, sv_y, _ = sim_xy("val")
    val_x = np.vstack([ton["val"][0], lap["val"], sv_x])
    val_y = np.concatenate([ton["val"][1], np.zeros(len(lap["val"]), int), sv_y])
    st_x, st_y, st_prof = sim_xy("test")
    tests = {
        "TON_IoT test split (normal + attacks)": (ton["test"][0], ton["test"][1]),
        "Laptop Wi-Fi normal, held-out time block": (lap["test"], np.zeros(len(lap["test"]), int)),
        "Laptop Wi-Fi normal, other session (other day)": (lap_other, np.zeros(len(lap_other), int)),
        "Simulator normal, test sessions": (st_x[st_y == 0], st_y[st_y == 0]),
        "Simulator suspicious, test sessions": (st_x[st_y == 1], st_y[st_y == 1]),
        "Simulator mixed test sessions (normal + suspicious)": (st_x, st_y),
    }

    results = {"data": data_meta, "models": {}}

    def evaluate(name, score_fn, thr, extra=None):
        r = {"threshold": float(thr)}
        sv = score_fn(val_x)
        r["validation_pooled"] = metrics_block(val_y, sv, thr)
        for tname, (tx, ty) in tests.items():
            if len(tx):
                t0 = time.perf_counter()
                s = score_fn(tx)
                r[tname] = metrics_block(ty, s, thr)
                r[tname]["ms_per_flow"] = round((time.perf_counter() - t0) / len(tx) * 1000, 3)
        s_att = score_fn(st_x[st_y == 1])
        r["simulator_suspicious_detected_by_profile"] = {
            p: round(float((s_att[st_prof[st_y == 1] == p] > thr).mean()), 3) for p in sorted(set(st_prof[st_y == 1]))}
        s_nor = score_fn(st_x[st_y == 0])
        r["simulator_normal_flagged_by_profile"] = {
            p: round(float((s_nor[st_prof[st_y == 0] == p] > thr).mean()), 3) for p in sorted(set(st_prof[st_y == 0]))}
        if extra:
            r.update(extra)
        results["models"][name] = r
        t = r
        print(f"\n== {name} (threshold {thr:.5f})")
        for k, v in t.items():
            if isinstance(v, dict) and "n" in v:
                print(f"   {k:52s} n={v['n']:6d} FPR={v['fpr']} recall={v['recall']} "
                      f"prec={v.get('precision')} AUC={v.get('roc_auc')}")
        print("   suspicious by profile:", r["simulator_suspicious_detected_by_profile"])
        print("   normal flagged by profile:", r["simulator_normal_flagged_by_profile"], flush=True)

    def orig_scores(Xraw):
        out = []
        for chunk in np.array_split(Xraw, max(1, len(Xraw) // 8192 + 1)):
            if len(chunk):
                out += [r["anomaly_score"] for r in orig.predict(chunk)]
        return np.array(out)
    evaluate("original (System Code/model, unchanged)", orig_scores, orig.threshold)

    sim_train_normal = simx["train"][simx["train"].label == "normal"][names].to_numpy(float)
    if ITERATION == 2:
        def val_sources(score_fn):
            tv_x, tv_y = ton["val"][0], ton["val"][1]
            return [(score_fn(tv_x[tv_y == 0]), False), (score_fn(lap["val"]), False),
                    (score_fn(sv_x[sv_y == 0]), False),
                    (score_fn(tv_x[tv_y == 1]), True), (score_fn(sv_x[sv_y == 1]), True)]
        t, j = macro_threshold(val_sources(orig_scores))
        evaluate("original + macro threshold (threshold-only control)", orig_scores, t, {"validation_macro_J": j})
        v2 = load_scorer(os.path.join(OUT_MODELS, "laptop_v2"), names)
        t, j = macro_threshold(val_sources(v2.scores))
        evaluate("laptop_v2 + macro threshold (threshold-only control)", v2.scores, t, {"validation_macro_J": j})
        variants = {"laptop_v3": ([lap["train"], sim_train_normal], 3000, "macro")}
    else:
        variants = {"laptop_v1": ([lap["train"]], STEPS, "f1_recall90"),
                    "laptop_v2": ([lap["train"], sim_train_normal], STEPS, "f1_recall90")}
    for vname, (local_parts, steps, rule) in variants.items():
        X_local_raw = np.vstack(local_parts)
        X_train_raw = np.vstack([ton["train"][0], X_local_raw])
        scaler = StandardScaler().fit(log_space(X_train_raw, names))
        Xt = scaler.transform(log_space(ton["train"][0], names)).astype(np.float32)
        Xl = scaler.transform(log_space(X_local_raw, names)).astype(np.float32)
        t0 = time.time()
        G, D = train_gan(Xt, Xl, SEED, steps)
        train_s = time.time() - t0
        Xall = np.vstack([Xt, Xl])
        mse = np.mean(np.square(Xall - G.predict(Xall, batch_size=4096, verbose=0)), axis=1)
        err = StandardScaler().fit(mse.reshape(-1, 1))
        iso = IsolationForest(n_estimators=1000, contamination=0.02, random_state=42, n_jobs=-1)
        iso.fit(err.transform(mse.reshape(-1, 1)))
        sc = Scorer(scaler, G, err, iso, None, names)
        extra = {"train_rows": {"ton_normal": int(len(Xt)), "local_normal": int(len(Xl))},
                 "train_seconds": round(train_s, 1), "steps": steps, "threshold_rule": rule}
        if rule == "macro":
            thr, j = macro_threshold(val_sources(sc.scores))
            extra["validation_macro_J"] = j
        else:
            thr, *_ = training_threshold_rule(val_y, sc.scores(val_x))
        sc.threshold = thr
        evaluate(vname, sc.scores, thr, extra)
        d = os.path.join(OUT_MODELS, vname)
        os.makedirs(d, exist_ok=True)
        G.save(os.path.join(d, "generator.keras"))
        D.save(os.path.join(d, "discriminator.keras"))
        joblib.dump(scaler, os.path.join(d, "feature_scaler.pkl"))
        joblib.dump(err, os.path.join(d, "error_scaler.pkl"))
        joblib.dump(iso, os.path.join(d, "isolation_forest.pkl"))
        joblib.dump(float(thr), os.path.join(d, "threshold.pkl"))
        with open(os.path.join(SYSTEM_CODE, "model", "config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg.setdefault("model_parameters", {})["threshold"] = float(thr)
        cfg["experimental"] = {"variant": vname, "trained": time.strftime("%Y-%m-%d %H:%M:%S"), "seed": SEED,
                               "steps": steps,
                               "training_normal": "TON_IoT train normal + laptop Wi-Fi train block"
                               + (" + simulator normal train sessions" if vname != "laptop_v1" else ""),
                               "batch_sampling": "half TON normal, half local normal",
                               "threshold_rule": ("best pooled-validation F1 with validation recall >= 0.90"
                                                  if rule != "macro" else
                                                  "validation only: max(mean recall over suspicious sources - "
                                                  "mean FPR over normal sources), sources weighted equally"),
                               "data": data_meta}
        with open(os.path.join(d, "config.json"), "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=1)
        print(f"[+] saved {d}", flush=True)

    os.makedirs(os.path.join(EXP, "results"), exist_ok=True)
    path = os.path.join(EXP, "results", "experimental_models.json" if ITERATION == 1
                        else f"experimental_models_iter{ITERATION}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=1, default=float)
    print("[+] wrote", path)


if __name__ == "__main__":
    import argparse
    _ap = argparse.ArgumentParser()
    _ap.add_argument("--iteration", type=int, default=1, choices=[1, 2],
                     help="1: laptop_v1/v2 (original threshold rule); 2: laptop_v3 (3000 steps, macro "
                          "validation threshold) + threshold-only controls")
    ITERATION = _ap.parse_args().iteration
    main()
