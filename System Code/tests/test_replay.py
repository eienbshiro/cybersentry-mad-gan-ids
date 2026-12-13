"""
Unit tests for the labelled TON_IoT replay (backend/replay_source.py) and its
exports. A fake pipeline stands in for the model so these run in seconds;
test_dataset_evaluation.py runs the real model on the real CSV.
"""
import csv
import os
import sys
import tempfile
import unittest
from unittest import mock

SYSTEM_CODE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))

import replay_source as RS  # noqa: E402
import report_export as X  # noqa: E402
from data_manager import CyberSentryDataStore  # noqa: E402

THRESHOLD = -0.1


class FakePipeline:
    """Decides from feature[0] only, so the test controls every prediction."""
    threshold = THRESHOLD

    def __init__(self):
        self.calls = 0
        import numpy as np
        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler
        rng = np.random.default_rng(0)
        err = rng.exponential(0.01, size=(500, 1))
        self.error_scaler = StandardScaler().fit(err)
        self.iso_forest = IsolationForest(n_estimators=50, random_state=0).fit(self.error_scaler.transform(err))

    def predict_single(self, features):
        self.calls += 1
        score = float(features[0])
        return {"model_is_anomaly": score > THRESHOLD, "is_anomaly": score > THRESHOLD,
                "anomaly_score": score, "model_threshold": THRESHOLD,
                "reconstruction_error": abs(score), "dr_score": 0.5}


def scenario(labels_and_scores):
    recs = []
    for i, (label, score, kind) in enumerate(labels_and_scores):
        recs.append(RS.ScenarioRecord(seq=i + 1, segment_index=0, segment=kind, row_index=1000 + i,
                                      true_type=kind, true_label=label, features=[score] + [0.0] * 17))
    meta = {"source": RS.SOURCE_NAME, "dataset_path": "x.csv", "dataset_sha256": "ab" * 32,
            "split": "TEST", "seed": 1, "segments": [{"segment": "s", "type": "t", "count": len(recs)}]}
    return meta, recs


CASES = [(0, -0.5, "normal"), (0, 0.2, "normal"), (1, 0.3, "scanning"), (1, -0.4, "ddos"), (1, 0.1, "ddos")]


class Outcome(unittest.TestCase):

    def test_outcome_table(self):
        self.assertEqual(RS.outcome_of(1, True), "TP")
        self.assertEqual(RS.outcome_of(1, False), "FN")
        self.assertEqual(RS.outcome_of(0, True), "FP")
        self.assertEqual(RS.outcome_of(0, False), "TN")

    def test_prediction_comes_from_model_not_label(self):
        sr = RS.ScenarioRecord(1, 0, "Normal", 7, "normal", 0, [0.0] * 18)
        res = {"model_is_anomaly": True, "anomaly_score": 0.3, "model_threshold": THRESHOLD,
               "reconstruction_error": 0.2, "dr_score": 0.4}
        r = RS.record_from_result(sr, res)
        self.assertEqual((r.ground_truth, r.prediction, r.outcome, r.correct), ("NORMAL", "ANOMALY", "FP", False))
        sr_attack = RS.ScenarioRecord(2, 0, "Scan", 8, "scanning", 1, [0.0] * 18)
        res["model_is_anomaly"] = False
        r = RS.record_from_result(sr_attack, res)
        self.assertEqual((r.ground_truth, r.prediction, r.outcome), ("ATTACK", "NORMAL", "FN"))


class Runner(unittest.TestCase):

    def run_cases(self, store=None):
        meta, recs = scenario(CASES)
        pipe = FakePipeline()
        runner = RS.ReplayRunner(pipe, meta, recs, data_store=store, rate=0)
        runner.run()
        return runner.session, pipe

    def test_every_record_goes_through_the_pipeline_once(self):
        session, pipe = self.run_cases()
        self.assertEqual(pipe.calls, len(CASES))
        self.assertTrue(session.finished)
        self.assertFalse(session.running)
        self.assertIsNone(session.error)

    def test_metrics_are_computed_from_predictions_and_labels(self):
        session, _ = self.run_cases()
        m = session.metrics()
        self.assertEqual(m["confusion_matrix"], {"tn": 1, "fp": 1, "fn": 1, "tp": 2})
        self.assertAlmostEqual(m["accuracy"], 3 / 5)
        self.assertAlmostEqual(m["recall"], 2 / 3)
        self.assertAlmostEqual(m["fpr"], 1 / 2)
        pt = session.per_type()
        self.assertEqual((pt["ddos"]["n"], pt["ddos"]["flagged"]), (2, 1))

    def test_replay_records_are_tagged_and_counted_apart_from_live(self):
        store = CyberSentryDataStore()
        store.add_packet_result("t", "ANOMALY", 0.6, "Flow: live")
        self.run_cases(store)
        self.assertEqual(store.stats["anomaly"], 1)          # live only
        self.assertEqual(store.stats["normal"], 0)
        self.assertEqual(store.stats["replay_anomaly"], 3)
        self.assertEqual(store.stats["replay_normal"], 2)
        sources = {r["source"] for r in X.session_records(store)}
        self.assertEqual(sources, {"LIVE", "REPLAY"})
        self.assertTrue(all(r["classification"].startswith("REPLAY")
                            for r in X.session_records(store) if r["source"] == "REPLAY"))

    def test_stop_and_pause(self):
        meta, recs = scenario(CASES)
        runner = RS.ReplayRunner(FakePipeline(), meta, recs, rate=0)
        runner.stop()
        runner.run()
        self.assertEqual(len(runner.session.records), 0)
        self.assertFalse(runner.session.finished)

    def test_pipeline_error_is_reported_not_hidden(self):
        meta, recs = scenario(CASES)
        pipe = FakePipeline()
        pipe.predict_single = mock.Mock(side_effect=ValueError("boom"))
        runner = RS.ReplayRunner(pipe, meta, recs, rate=0)
        runner.run()
        self.assertIn("boom", runner.session.error)
        self.assertFalse(runner.session.running)


class Exports(unittest.TestCase):

    def setUp(self):
        meta, recs = scenario(CASES)
        runner = RS.ReplayRunner(FakePipeline(), meta, recs, rate=0)
        runner.run()
        self.session = runner.session

    def test_replay_csv_keeps_ground_truth_and_prediction_separate(self):
        with tempfile.TemporaryDirectory() as d:
            p = X.export_replay_csv(os.path.join(d, "r.csv"), self.session)
            with open(p, encoding="utf-8") as f:
                rows = list(csv.reader(f))
        header = rows.index(X.REPLAY_FIELDS)
        body = rows[header + 1:]
        self.assertEqual(len(body), len(CASES))
        gi, pi = X.REPLAY_FIELDS.index("ground_truth"), X.REPLAY_FIELDS.index("prediction")
        self.assertEqual([(r[gi], r[pi]) for r in body],
                         [("NORMAL", "NORMAL"), ("NORMAL", "ANOMALY"), ("ATTACK", "ANOMALY"),
                          ("ATTACK", "NORMAL"), ("ATTACK", "ANOMALY")])
        flat = [" ".join(r) for r in rows]
        self.assertIn("TP 2", flat)
        self.assertIn("Source TON_IoT Replay", flat)

    def test_replay_pdf_and_main_reports_include_replay(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(RS, "_current_session", self.session):
            p = X.export_replay_pdf(os.path.join(d, "r.pdf"), self.session)
            with open(p, "rb") as f:
                self.assertEqual(f.read(5), b"%PDF-")
            p2 = X.export_csv(os.path.join(d, "main.csv"), CyberSentryDataStore())
            with open(p2, encoding="utf-8") as f:
                rows = [" ".join(r) for r in csv.reader(f)]
            offline_at = rows.index("OFFLINE EVALUATION (labelled TON_IoT test split)")
            replay_at = rows.index("LABELLED REPLAY (TON_IoT test records; model predictions vs dataset labels)")
            self.assertGreater(replay_at, offline_at)  # live part never shows replay accuracy
            self.assertFalse(any("Accuracy" in r for r in rows[:offline_at]))
            X.export_pdf(os.path.join(d, "main.pdf"), CyberSentryDataStore())


class Scenario(unittest.TestCase):

    def test_unverified_dataset_is_refused(self):
        """A CSV that is not the training file must not be replayed."""
        import numpy as np
        import pandas as pd
        rng = np.random.default_rng(0)
        n = 400
        df = pd.DataFrame({
            "src_ip": "1.1.1.1", "src_port": rng.integers(1, 65000, n), "dst_ip": "2.2.2.2",
            "dst_port": rng.integers(1, 1000, n), "proto": rng.choice(["tcp", "udp"], n),
            "duration": rng.random(n), "src_bytes": rng.integers(0, 999, n), "dst_bytes": rng.integers(0, 999, n),
            "src_pkts": rng.integers(1, 9, n), "src_ip_bytes": rng.integers(40, 999, n),
            "dst_pkts": rng.integers(0, 9, n), "dst_ip_bytes": rng.integers(0, 999, n),
            "label": rng.integers(0, 2, n), "type": "normal"})
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "not_ton.csv")
            df.to_csv(p, index=False)
            with self.assertRaises(RS.ScenarioError) as cm:
                RS.build_scenario(p)
            self.assertIn("refused", str(cm.exception))

    def test_missing_dataset_is_reported(self):
        with self.assertRaises(RS.ScenarioError):
            RS.build_scenario(os.path.join(tempfile.gettempdir(), "nope_does_not_exist.csv"))

    def test_mse_cutoff_single_crossing(self):
        pipe = FakePipeline()
        pipe.threshold = float(-pipe.iso_forest.decision_function(pipe.error_scaler.transform([[0.05]]))[0])
        cut = RS.mse_cutoff(pipe)
        self.assertTrue(cut is None or cut > 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
