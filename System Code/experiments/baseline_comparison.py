"""
baseline_comparison.py  (isolated experiment for decision D4; overwrites no model artifact)
-------------------------------------------------------------------------------------------
A leakage-free comparison on IDENTICAL inputs: the 18 deployed features
(no `type`, no label-derived columns), the same SEED=42 splits, the same
saved feature scaler, the same scoring stack and the same threshold rule
(best validation F1 with validation recall >= 0.90). The test split is
scored once per model and never used for any choice.

Models
  M0  deployed MAD-GAN (System Code/model artifacts)                - reference
  B1  Isolation Forest on the 18 scaled features (1000 trees, 0.02) - classic baseline
  B2  plain autoencoder: the MAD-GAN generator architecture trained
      with reconstruction loss only (no discriminator), same 800
      steps x 512 batch, same noise schedule and optimiser          - ablation
  M1  MAD-GAN retrained here with the training script's code         - seed-variance reference
B2 and M1 are trained with 3 seeds each so a difference between them can
be told apart from seed-to-seed variation. For reconstruction models the
score is the training stack: MSE -> StandardScaler(train MSE) ->
IsolationForest(1 feature) -> -decision_function.

Usage: .venv\\Scripts\\python.exe "System Code\\experiments\\baseline_comparison.py" <csv>
Writes System Code/experiments/results/baseline_comparison.json
"""
import json
import os
import sys
import time

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "backend"))
sys.path.insert(0, HERE)
from evaluate_ton_iot import log_space, raw_features, rebuild_splits  # noqa: E402
from inference_pipeline import CyberSentryInferencePipeline  # noqa: E402
from offline_evaluation import compute_metrics  # noqa: E402
from detection_analysis import training_threshold_rule  # noqa: E402

SEEDS = (42, 7, 123)
STEPS, BATCH, LR, LATENT = 800, 512, 1e-4, 128


def build_generator(features):
    from tensorflow.keras import Model, layers
    inp = layers.Input(shape=(features,))
    x = inp
    for units, drop in ((256, 0.2), (128, 0), (64, 0)):
        x = layers.Dense(units)(x); x = layers.BatchNormalization()(x); x = layers.LeakyReLU(0.2)(x)
        if drop:
            x = layers.Dropout(drop)(x)
    x = layers.Dense(LATENT, activation="linear")(x)
    for units in (64, 128, 256):
        x = layers.Dense(units)(x); x = layers.BatchNormalization()(x); x = layers.LeakyReLU(0.2)(x)
    return Model(inp, layers.Dense(features, activation="linear")(x))


def build_discriminator(features):
    import tensorflow as tf
    from tensorflow.keras import Model, layers
    inp = layers.Input(shape=(features,))
    x = inp
    for units, drop in ((256, 0.3), (128, 0.3), (64, 0.2), (32, 0)):
        x = layers.Dense(units)(x); x = layers.LeakyReLU(0.2)(x)
        if drop:
            x = layers.Dropout(drop)(x)
    m = Model(inp, layers.Dense(1, activation="sigmoid")(x))
    m.compile(optimizer=tf.keras.optimizers.Adam(LR, beta_1=0.5), loss="binary_crossentropy")
    return m


def train(X_train, seed, adversarial):
    """Training loop of mad_gan_prototype_ver5.py; adversarial=False drops the discriminator term."""
    import tensorflow as tf
    tf.keras.utils.set_random_seed(seed)
    rng = np.random.default_rng(seed)
    f = X_train.shape[1]
    G = build_generator(f)
    D = build_discriminator(f) if adversarial else None
    opt = tf.keras.optimizers.Adam(LR, beta_1=0.5)
    w_rec, w_adv = (0.9, 0.1) if adversarial else (1.0, 0.0)

    @tf.function
    def g_step(noisy, real):
        with tf.GradientTape() as tape:
            out = G(noisy, training=True)
            loss = w_rec * tf.reduce_mean(tf.square(real - out))
            if adversarial:
                val = D(out, training=False)
                loss += w_adv * tf.reduce_mean(tf.keras.losses.binary_crossentropy(tf.ones_like(val), val))
        grads = tape.gradient(loss, G.trainable_variables)
        opt.apply_gradients(zip(grads, G.trainable_variables))
        return loss

    for step in range(STEPS):
        real = X_train[rng.integers(0, len(X_train), BATCH)].astype(np.float32)
        noise_std = max(0.01, 0.05 * (1.0 - step / STEPS))
        noisy = (real + rng.normal(0, noise_std, real.shape)).astype(np.float32)
        if adversarial:
            fake = G(noisy, training=False).numpy()
            D.train_on_batch(real, rng.uniform(0.9, 1.0, (BATCH, 1)).astype(np.float32))
            D.train_on_batch(fake, rng.uniform(0.0, 0.1, (BATCH, 1)).astype(np.float32))
        g_step(tf.constant(noisy), tf.constant(real))
    return G


def recon_scores(G, Xs_by_split):
    """MSE -> error scaler (train) -> IF on 1-D error -> -decision_function (training stack)."""
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    mse = {k: np.mean(np.square(v - G.predict(v, batch_size=4096, verbose=0)), axis=1) for k, v in Xs_by_split.items()}
    es = StandardScaler().fit(mse["train"].reshape(-1, 1))
    iso = IsolationForest(n_estimators=1000, contamination=0.02, random_state=42, n_jobs=-1)
    iso.fit(es.transform(mse["train"].reshape(-1, 1)))
    return {k: -iso.decision_function(es.transform(v.reshape(-1, 1))) for k, v in mse.items()}


def evaluate(name, scores, y_val, y_test, types_test):
    t, *_ = training_threshold_rule(y_val, scores["val"])
    if t is None:
        return {"model": name, "error": "no threshold reaches validation recall 0.90"}
    pv = (scores["val"] > t).astype(int)
    pt = (scores["test"] > t).astype(int)
    mv, mt = compute_metrics(y_val, pv, scores["val"]), compute_metrics(y_test, pt, scores["test"])
    cm = mt["confusion_matrix"]
    return {"model": name, "threshold_from_validation": float(t),
            "val": {k: round(mv[k], 4) for k in ("recall", "fpr", "f1", "roc_auc")},
            "test": {"tn": cm["tn"], "fp": cm["fp"], "fn": cm["fn"], "tp": cm["tp"],
                     **{k: round(mt[k], 4) for k in ("accuracy", "precision", "recall", "f1", "fpr", "roc_auc")}},
            "test_per_type_flagged": {ty: round(float(pt[types_test == ty].mean()), 4)
                                      for ty in sorted(set(types_test))}}


def main():
    csv = sys.argv[1]
    pipe = CyberSentryInferencePipeline()
    names = pipe.feature_names
    feats, label, atype = raw_features(pd.read_csv(csv, low_memory=False))
    splits, X, y = rebuild_splits(feats, label, atype)
    Xs = {k: pipe.scaler.transform(log_space(X[idx], names)).astype(np.float32) for k, idx in splits.items()}
    y_val, y_test = y[splits["val"]], y[splits["test"]]
    types_test = atype.values[splits["test"]]
    out = {"setup": {"features": names, "splits": {k: int(len(v)) for k, v in splits.items()},
                     "threshold_rule": "best validation F1 with validation recall >= 0.90",
                     "steps": STEPS, "batch": BATCH, "seeds": list(SEEDS)}, "results": []}

    def run(name, scores):
        r = evaluate(name, scores, y_val, y_test, types_test)
        out["results"].append(r)
        print(json.dumps({k: r[k] for k in r if k != "test_per_type_flagged"}), flush=True)

    # M0 deployed
    m0 = {}
    for k in ("val", "test"):
        m0[k] = np.concatenate([[r["anomaly_score"] for r in pipe.predict(Xraw)]
                                for Xraw in np.array_split(X[splits[k]], 20)])
    run("M0 deployed MAD-GAN", m0)

    # B1 IF on features
    from sklearn.ensemble import IsolationForest
    iso = IsolationForest(n_estimators=1000, contamination=0.02, random_state=42, n_jobs=-1).fit(Xs["train"])
    run("B1 IsolationForest on 18 features", {k: -iso.decision_function(Xs[k]) for k in ("val", "test")})

    for seed in SEEDS:
        for adversarial, nm in ((False, "B2 autoencoder (no discriminator)"), (True, "M1 MAD-GAN retrained")):
            t0 = time.time()
            G = train(Xs["train"], seed, adversarial)
            run(f"{nm} seed {seed}", recon_scores(G, Xs))
            out["results"][-1]["train_seconds"] = round(time.time() - t0, 1)

    def summary(prefix):
        rs = [r for r in out["results"] if r["model"].startswith(prefix) and "test" in r]
        return {k: {"mean": round(float(np.mean([r["test"][k] for r in rs])), 4),
                    "min": round(float(np.min([r["test"][k] for r in rs])), 4),
                    "max": round(float(np.max([r["test"][k] for r in rs])), 4)}
                for k in ("roc_auc", "recall", "fpr", "f1", "accuracy")}
    out["summary_over_seeds"] = {"B2 autoencoder": summary("B2"), "M1 MAD-GAN retrained": summary("M1")}
    dst = os.path.join(HERE, "results", "baseline_comparison.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out["summary_over_seeds"], indent=1))
    print("[+] wrote", dst)


if __name__ == "__main__":
    main()
