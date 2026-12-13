"""
Integration tests with the real labelled dataset and the real deployed model:
dataset loading/validation, preprocessing, split verification, threshold
reproduction (validation split only), evaluation-file consistency, and the
replay demo end to end. Skipped (with a reason) when the CSV is not present.
These never modify the CSV; the last test checks its hash is unchanged.
"""
import hashlib
import json
import os
import sys
import unittest

import numpy as np
import pandas as pd

SYSTEM_CODE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))

CSV = os.environ.get("CYBERSENTRY_TON_IOT_CSV") or os.path.join(
    os.path.dirname(SYSTEM_CODE), "data", "train_test_network(in).csv")
EVAL_DIR = os.path.join(SYSTEM_CODE, "data", "evaluation")
HAVE_CSV = os.path.exists(CSV)
EXPECTED_SHA256 = "5d1cd89966e62d0ddf5673e849b916d5e5ddb85af4135d8218602b005ac554c8"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@unittest.skipUnless(HAVE_CSV, f"labelled TON_IoT CSV not found at {CSV}")
class RealDataset(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        import evaluate_ton_iot as E
        from inference_pipeline import CyberSentryInferencePipeline
        cls.E = E
        cls.sha_before = sha256(CSV)
        cls.pipe = CyberSentryInferencePipeline()
        cls.df = pd.read_csv(CSV, low_memory=False)
        cls.feats, cls.label, cls.atype = E.raw_features(cls.df)
        cls.splits, cls.X, cls.y = E.rebuild_splits(cls.feats, cls.label, cls.atype)

    def test_01_dataset_shape_and_labels(self):
        self.assertEqual(self.df.shape, (211043, 44))
        self.assertEqual(int((self.df["label"] == 0).sum()), 50000)
        self.assertEqual(int((self.df["label"] == 1).sum()), 161043)
        # label and type agree everywhere
        self.assertTrue(((self.df["type"] == "normal") == (self.df["label"] == 0)).all())
        self.assertEqual(int(self.df.isna().sum().sum()), 0)

    def test_02_preprocessing_matches_model_config(self):
        self.assertEqual(list(self.feats.columns), self.pipe.feature_names)
        self.assertTrue(np.isfinite(self.feats.values).all())
        self.assertEqual(set(np.unique(self.feats["proto"])) <= {0.0, 1.0, 6.0, 17.0}, True)

    def test_03_split_reproduces_saved_scaler(self):
        mean_diff, scale_diff = self.E.verify_against_saved_scaler(
            self.X[self.splits["train"]], self.pipe.feature_names, self.pipe.scaler)
        self.assertLess(mean_diff, 1e-7)
        self.assertLess(scale_diff, 1e-7)
        sizes = {k: len(v) for k, v in self.splits.items()}
        self.assertEqual(sizes, {"train": 30000, "val": 26104, "test": 154939})
        self.assertEqual(len(set(self.splits["train"]) & set(self.splits["test"])), 0)
        self.assertEqual(len(set(self.splits["val"]) & set(self.splits["test"])), 0)

    def test_04_threshold_reproduced_from_validation_only(self):
        va = self.splits["val"]
        s = np.array([r["anomaly_score"] for r in self.pipe.predict(self.X[va])])
        y = self.y[va]
        best_t, best_f1 = None, -1
        pos = np.sort(s[y == 1]); neg = np.sort(s[y == 0])
        for t in np.unique(s):
            tp = len(pos) - np.searchsorted(pos, t, side="right")
            fp = len(neg) - np.searchsorted(neg, t, side="right")
            rec = tp / len(pos)
            if rec >= 0.90 and tp:
                prec = tp / (tp + fp)
                f1 = 2 * prec * rec / (prec + rec)
                if f1 > best_f1:
                    best_f1, best_t = f1, float(t)
        self.assertAlmostEqual(best_t, self.pipe.threshold, places=12)

    def test_05_evaluation_file_is_consistent_with_predictions(self):
        path = os.path.join(EVAL_DIR, "ton_iot_evaluation.json")
        pred_path = os.path.join(EVAL_DIR, "ton_iot_test_predictions.csv")
        if not (os.path.exists(path) and os.path.exists(pred_path)):
            self.skipTest("run .\\run_cybersentry.ps1 evaluate <csv> first")
        rep = json.load(open(path, encoding="utf-8"))
        self.assertEqual(rep["status"], "VERIFIED")
        self.assertEqual(rep["dataset"]["sha256"], sha256(CSV))
        pred = pd.read_csv(pred_path)
        self.assertEqual(sorted(pred["row_index"]), sorted(self.splits["test"].tolist()))
        self.assertTrue((pred["label"].values == self.y[pred["row_index"].values]).all())
        cm = rep["results"]["test"]["confusion_matrix"]
        y, p = pred["label"].values, pred["prediction"].values
        self.assertEqual(cm, {"tn": int(((y == 0) & (p == 0)).sum()), "fp": int(((y == 0) & (p == 1)).sum()),
                              "fn": int(((y == 1) & (p == 0)).sum()), "tp": int(((y == 1) & (p == 1)).sum())})
        self.assertTrue(((pred["anomaly_score"] > rep["model"]["threshold"]).astype(int) == pred["prediction"]).all())

    def test_06_replay_uses_test_rows_and_real_model_and_is_reproducible(self):
        import replay_source as RS
        s1 = RS.run_headless(CSV, pipeline=self.pipe, scenario_dir=None)
        s2 = RS.run_headless(CSV, pipeline=self.pipe, scenario_dir=None)
        self.assertEqual(len(s1.records), s1.total)
        self.assertTrue(s1.finished)
        test_rows = set(self.splits["test"].tolist())
        self.assertTrue(all(r.row_index in test_rows for r in s1.records))
        self.assertEqual([(r.row_index, r.prediction) for r in s1.records],
                         [(r.row_index, r.prediction) for r in s2.records])
        # each decision equals a fresh model call on the same CSV row
        for r in s1.records[::23]:
            fresh = self.pipe.predict_single(self.X[r.row_index])
            self.assertEqual(r.prediction == "ANOMALY", bool(fresh["model_is_anomaly"]))
            self.assertAlmostEqual(r.anomaly_score, fresh["anomaly_score"], places=9)
            self.assertEqual(r.ground_truth == "ATTACK", bool(self.y[r.row_index]))
            self.assertEqual(r.true_type, self.atype.values[r.row_index])

    def test_99_csv_not_modified(self):
        self.assertEqual(sha256(CSV), self.sha_before)
        self.assertEqual(self.sha_before, EXPECTED_SHA256)


if __name__ == "__main__":
    unittest.main(verbosity=2)
