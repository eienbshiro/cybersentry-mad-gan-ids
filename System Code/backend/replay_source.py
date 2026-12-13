"""
replay_source.py
----------------
Labelled TON_IoT replay for the presentation demo (decision D1).

Replays recorded, labelled TON_IoT TEST-split records through the real
MAD-GAN inference pipeline (CyberSentryInferencePipeline.predict_single,
the same call the live IDS makes) and compares each model decision with
the record's ground-truth label.

What it guarantees:
  * Only held-out TEST rows are replayed. The split is rebuilt exactly as
    in training (evaluate_ton_iot.rebuild_splits) and verified against
    model/feature_scaler.pkl; if the CSV is not the training file, the
    scenario is refused.
  * The decision is the model's own (anomaly_score > trained threshold).
    The live calibration gate is NOT used, and nothing here can set or
    alter a prediction: ReplayRecord.prediction comes only from the
    pipeline result.
  * Ground truth is stored in separate fields (ground_truth, true_type)
    and is used only to score the decision afterwards.
  * Reproducible: the same CSV + seed + segments always select the same
    rows in the same order (the resolved scenario is written to
    data/demo/ as evidence).

This module has no Tk code. TensorFlow is imported only when a scenario
is built or a pipeline is created, so report code and tests can import
the session classes cheaply.
"""
import datetime
import hashlib
import json
import os
import sys
import threading
import time
from dataclasses import asdict, dataclass

import numpy as np

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)
SYSTEM_CODE = os.path.dirname(BACKEND_DIR)
DEFAULT_MODEL_DIR = os.path.join(SYSTEM_CODE, "model")
DEFAULT_SCENARIO_DIR = os.path.join(SYSTEM_CODE, "data", "demo")
DEFAULT_CSV = os.path.join(os.path.dirname(SYSTEM_CODE), "data", "train_test_network(in).csv")

SOURCE_NAME = "TON_IoT Replay"
CLASS_PREFIX = "REPLAY"  # data_store classification prefix, e.g. "REPLAY ANOMALY"
DEFAULT_SEED = 2026
DEFAULT_RATE = 4.0  # records per second

# Presentation order: normal first, then attack families, normal again.
# (segment label, TON_IoT `type`, number of records)
DEFAULT_SEGMENTS = (
    ("Normal traffic", "normal", 60),
    ("Scanning", "scanning", 40),
    ("DDoS", "ddos", 40),
    ("Normal traffic", "normal", 30),
    ("DoS", "dos", 40),
    ("Password attack", "password", 40),
    ("Injection", "injection", 40),
    ("XSS", "xss", 40),
    ("Backdoor", "backdoor", 30),
    ("Ransomware", "ransomware", 30),
    ("Man-in-the-middle", "mitm", 20),
    ("Normal traffic", "normal", 50),
)

_current_session = None
_current_lock = threading.Lock()


def current_session():
    """The most recent replay session in this process (or None)."""
    with _current_lock:
        return _current_session


def replay_running():
    s = current_session()
    return bool(s and s.running)


def _set_current(session):
    global _current_session
    with _current_lock:
        _current_session = session


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Scenario
# ---------------------------------------------------------------------------

@dataclass
class ScenarioRecord:
    seq: int
    segment_index: int
    segment: str
    row_index: int      # row in the original CSV (0-based, header excluded)
    true_type: str      # TON_IoT `type`
    true_label: int     # TON_IoT `label` (0 normal, 1 attack)
    features: list      # 18 raw features, model/config.json order


class ScenarioError(RuntimeError):
    pass


def build_scenario(csv_path, segments=DEFAULT_SEGMENTS, seed=DEFAULT_SEED, model_dir=DEFAULT_MODEL_DIR,
                   scaler=None, feature_names=None):
    """
    Select replay rows from the verified TEST split.
    Returns (meta, [ScenarioRecord]). Raises ScenarioError if the CSV cannot
    be verified as the training dataset.
    """
    import joblib
    import pandas as pd
    from evaluate_ton_iot import raw_features, rebuild_splits, verify_against_saved_scaler

    if not os.path.exists(csv_path):
        raise ScenarioError(f"Dataset not found: {csv_path}")
    if scaler is None:
        scaler = joblib.load(os.path.join(model_dir, "feature_scaler.pkl"))
    if feature_names is None:
        with open(os.path.join(model_dir, "config.json"), encoding="utf-8") as f:
            feature_names = json.load(f)["data_schema"]["feature_names"]

    df = pd.read_csv(csv_path, low_memory=False)
    feats, label, atype = raw_features(df)
    if list(feats.columns) != list(feature_names):
        raise ScenarioError("Feature columns after preprocessing do not match model/config.json")
    splits, X, y = rebuild_splits(feats, label, atype)
    mean_diff, scale_diff = verify_against_saved_scaler(X[splits["train"]], feature_names, scaler)
    if not (mean_diff < 1e-7 and scale_diff < 1e-7):
        raise ScenarioError(
            "This CSV does not reproduce the training split (scaler check failed: "
            f"mean diff {mean_diff:.3g}, scale diff {scale_diff:.3g}). Replay refused: "
            "test rows could not be guaranteed to be unseen by the model.")

    test_idx = np.sort(splits["test"])
    types = atype.values
    rng = np.random.default_rng(seed)
    used = set()
    records = []
    for seg_i, (seg_name, seg_type, count) in enumerate(segments):
        pool = np.array([i for i in test_idx[types[test_idx] == seg_type] if i not in used])
        if len(pool) < count:
            raise ScenarioError(f"Only {len(pool)} unused test rows of type '{seg_type}', need {count}")
        chosen = rng.choice(pool, size=count, replace=False)
        for i in chosen:
            used.add(int(i))
            records.append(ScenarioRecord(
                seq=len(records) + 1, segment_index=seg_i, segment=seg_name, row_index=int(i),
                true_type=str(types[i]), true_label=int(y[i]),
                features=[float(v) for v in X[i]]))

    meta = {
        "source": SOURCE_NAME,
        "dataset_path": os.path.abspath(csv_path),
        "dataset_sha256": sha256_file(csv_path),
        "split": "TEST (20% of normal + 90% of attacks, SEED=42), verified against feature_scaler.pkl",
        "split_check": {"max_relative_mean_diff": mean_diff, "max_scale_ratio_diff": scale_diff},
        "seed": int(seed),
        "segments": [{"segment": s, "type": t, "count": int(c)} for s, t, c in segments],
        "n_records": len(records),
        "built_at": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    return meta, records


def save_scenario(meta, records, folder=DEFAULT_SCENARIO_DIR):
    """Write the resolved scenario (row order) as presentation evidence."""
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, f"replay_scenario_seed{meta['seed']}.json")
    doc = dict(meta)
    doc["rows"] = [{"seq": r.seq, "segment": r.segment, "row_index": r.row_index,
                    "type": r.true_type, "label": r.true_label} for r in records]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1)
    return path


# ---------------------------------------------------------------------------
# Session (results) - pure Python, thread-safe
# ---------------------------------------------------------------------------

@dataclass
class ReplayRecord:
    seq: int
    timestamp: str
    segment: str
    row_index: int
    true_type: str
    ground_truth: str        # "ATTACK" / "NORMAL"  (dataset label)
    prediction: str          # "ANOMALY" / "NORMAL" (model decision)
    outcome: str             # TP / TN / FP / FN
    correct: bool
    anomaly_score: float     # -IsolationForest.decision_function(...)
    threshold: float         # trained decision threshold on anomaly_score
    reconstruction_error: float  # generator MSE
    dr_score: float          # diagnostic only


def outcome_of(true_label, model_anomaly):
    if true_label == 1:
        return "TP" if model_anomaly else "FN"
    return "FP" if model_anomaly else "TN"


def record_from_result(scenario_record, result, timestamp=None):
    """Build a ReplayRecord. The prediction comes ONLY from the pipeline result."""
    model_anomaly = bool(result["model_is_anomaly"])
    out = outcome_of(scenario_record.true_label, model_anomaly)
    return ReplayRecord(
        seq=scenario_record.seq,
        timestamp=timestamp or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        segment=scenario_record.segment,
        row_index=scenario_record.row_index,
        true_type=scenario_record.true_type,
        ground_truth="ATTACK" if scenario_record.true_label == 1 else "NORMAL",
        prediction="ANOMALY" if model_anomaly else "NORMAL",
        outcome=out,
        correct=out in ("TP", "TN"),
        anomaly_score=float(result["anomaly_score"]),
        threshold=float(result["model_threshold"]),
        reconstruction_error=float(result["reconstruction_error"]),
        dr_score=float(result["dr_score"]),
    )


class ReplaySession:
    def __init__(self, meta, total, threshold, mse_cutoff=None):
        self.meta = dict(meta)
        self.total = int(total)
        self.threshold = float(threshold)
        self.mse_cutoff = mse_cutoff
        self.records = []
        self.running = False
        self.finished = False
        self.error = None
        self.current_segment = ""
        self.started_at = datetime.datetime.now().isoformat(timespec="seconds")
        self._lock = threading.Lock()

    def add(self, rec):
        with self._lock:
            self.records.append(rec)
            self.current_segment = rec.segment

    def snapshot(self):
        with self._lock:
            return list(self.records)

    def metrics(self):
        from offline_evaluation import compute_metrics
        recs = self.snapshot()
        if not recs:
            return None
        y = np.array([1 if r.ground_truth == "ATTACK" else 0 for r in recs])
        p = np.array([1 if r.prediction == "ANOMALY" else 0 for r in recs])
        s = np.array([r.anomaly_score for r in recs])
        return compute_metrics(y, p, s)

    def per_type(self):
        out = {}
        for r in self.snapshot():
            d = out.setdefault(r.true_type, {"n": 0, "flagged": 0})
            d["n"] += 1
            d["flagged"] += r.prediction == "ANOMALY"
        for d in out.values():
            d["flagged_rate"] = d["flagged"] / d["n"]
        return out

    def to_dict(self):
        return {"meta": self.meta, "threshold": self.threshold, "mse_cutoff": self.mse_cutoff,
                "started_at": self.started_at, "finished": self.finished, "total": self.total,
                "records": [asdict(r) for r in self.snapshot()]}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def mse_cutoff(pipeline):
    """Reconstruction MSE at which the IF score crosses the trained threshold
    (display only; the decision itself is made on the IF score)."""
    grid = np.logspace(-5, 3, 4001)
    sc = -pipeline.iso_forest.decision_function(pipeline.error_scaler.transform(grid.reshape(-1, 1)))
    above = sc > pipeline.threshold
    changes = np.where(np.diff(above.astype(int)) != 0)[0]
    if len(changes) != 1:
        return None  # not a single cut-off; show the score threshold only
    return float(grid[changes[0] + 1])


def _mirror_to_store(data_store, rec):
    if data_store is None:
        return
    data_store.add_packet_result(
        timestamp=rec.timestamp,
        classification=f"{CLASS_PREFIX} {rec.prediction}",
        dr_score=rec.dr_score,
        log_entry=(f"REPLAY | {SOURCE_NAME} row {rec.row_index} | truth={rec.ground_truth} ({rec.true_type}) | "
                   f"model={rec.prediction} | score {rec.anomaly_score:.4f} vs threshold {rec.threshold:.4f} | "
                   f"MSE {rec.reconstruction_error:.4f} | {rec.outcome}"),
    )


class ReplayRunner(threading.Thread):
    """Feeds scenario records through pipeline.predict_single at a fixed rate."""

    def __init__(self, pipeline, meta, records, data_store=None, rate=DEFAULT_RATE, on_record=None):
        super().__init__(daemon=True)
        self.pipeline = pipeline
        self.records = list(records)
        self.data_store = data_store
        self.rate = float(rate)
        self.on_record = on_record
        self._stop = threading.Event()
        self._pause = threading.Event()
        self.session = ReplaySession(meta, len(self.records), pipeline.threshold, mse_cutoff(pipeline))
        _set_current(self.session)

    def stop(self):
        self._stop.set()

    def pause(self, paused=True):
        if paused:
            self._pause.set()
        else:
            self._pause.clear()

    @property
    def paused(self):
        return self._pause.is_set()

    def run(self):
        s = self.session
        s.running = True
        try:
            for sr in self.records:
                while self._pause.is_set() and not self._stop.is_set():
                    time.sleep(0.05)
                if self._stop.is_set():
                    break
                t0 = time.perf_counter()
                result = self.pipeline.predict_single(sr.features)
                rec = record_from_result(sr, result)
                s.add(rec)
                _mirror_to_store(self.data_store, rec)
                if self.on_record:
                    self.on_record(rec)
                if self.rate > 0:
                    delay = 1.0 / self.rate - (time.perf_counter() - t0)
                    if delay > 0:
                        self._stop.wait(delay)
            s.finished = len(s.records) == s.total
        except Exception as exc:  # shown in the UI, never swallowed silently
            s.error = f"{type(exc).__name__}: {exc}"
        finally:
            s.running = False


def run_headless(csv_path, seed=DEFAULT_SEED, segments=DEFAULT_SEGMENTS, rate=0.0, model_dir=DEFAULT_MODEL_DIR,
                 pipeline=None, scenario_dir=DEFAULT_SCENARIO_DIR):
    """Run a whole scenario without the UI (tests, rehearsal). Returns the session."""
    if pipeline is None:
        from inference_pipeline import CyberSentryInferencePipeline
        pipeline = CyberSentryInferencePipeline(model_dir=model_dir)
    pipe = pipeline
    meta, records = build_scenario(csv_path, segments, seed, model_dir, pipe.scaler, pipe.feature_names)
    if scenario_dir:
        save_scenario(meta, records, scenario_dir)
    runner = ReplayRunner(pipe, meta, records, data_store=None, rate=rate)
    runner.run()
    return runner.session


if __name__ == "__main__":
    import argparse
    ap =argparse.ArgumentParser(description="Headless labelled TON_IoT replay (rehearsal / evidence)")
    ap.add_argument("csv", nargs="?", default=DEFAULT_CSV)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    a = ap.parse_args()
    sess = run_headless(a.csv, a.seed)
    m = sess.metrics()
    cm = m["confusion_matrix"]
    print(f"replayed {len(sess.records)}/{sess.total}  TN={cm['tn']} FP={cm['fp']} FN={cm['fn']} TP={cm['tp']}  "
          f"acc={m['accuracy']:.4f} prec={m['precision']:.4f} rec={m['recall']:.4f} f1={m['f1']:.4f} fpr={m['fpr']:.4f}")
    for t, d in sorted(sess.per_type().items()):
        print(f"  {t:12s} {d['flagged']}/{d['n']} flagged")
