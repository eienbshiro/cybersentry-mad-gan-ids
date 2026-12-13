"""
Tests for report export (backend/report_export.py) and the offline-results
loader (backend/evaluation_results.py). Uses a throw-away data store and
temporary evaluation files; nothing in the project data folder is touched.
"""
import csv
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

SYSTEM_CODE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))

import evaluation_results as R  # noqa: E402
import report_export as X  # noqa: E402
from data_manager import CyberSentryDataStore  # noqa: E402


def store_with_records():
    s = CyberSentryDataStore()
    s.add_packet_result("2026-11-19 10:00:00", "NORMAL", 0.31, "Flow: a <-> b | Model=ANOMALY | Live=NORMAL")
    s.add_packet_result("2026-11-19 10:00:01", "ANOMALY", 0.62, "REPLAY [label=scanning] flow #12")
    s.add_packet_result("2026-11-19 10:00:02", "SIMULATED NORMAL", 0.02, "Simulated test packet")
    return s


def evaluation_file(folder, status):
    test = {"n": 10, "n_normal": 4, "n_anomaly": 6,
            "confusion_matrix": {"tn": 3, "fp": 1, "fn": 2, "tp": 4},
            "accuracy": 0.7, "precision": 0.8, "recall": 4 / 6, "f1": 0.727, "roc_auc": 0.81,
            "fpr": 0.25, "fnr": 1 / 3, "per_type": {"normal": {"n": 4, "flagged_rate": 0.25, "median_score": 0.0}}}
    path = os.path.join(folder, "ton_iot_evaluation.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"status": status, "generated_at": "T", "dataset": {"path": "x.csv", "sha256": "ab" * 32},
                   "model": {"threshold": -0.1}, "results": {"test": test}}, f)
    return path


class Loader(unittest.TestCase):

    def test_missing_file_is_not_available(self):
        test, info = R.load_test_evaluation(os.path.join(tempfile.gettempdir(), "does_not_exist.json"))
        self.assertIsNone(test)
        self.assertIn("Not available", info)
        self.assertEqual(R.confusion_cell_texts(None), ["TN: n/a", "FP: n/a", "FN: n/a", "TP: n/a"])

    def test_unverified_file_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            test, info = R.load_test_evaluation(evaluation_file(d, "UNVERIFIED"))
            self.assertIsNone(test)
            self.assertIn("UNVERIFIED", info)

    def test_verified_file_is_shown(self):
        with tempfile.TemporaryDirectory() as d:
            test, info = R.load_test_evaluation(evaluation_file(d, "VERIFIED"))
            self.assertEqual(R.confusion_cell_texts(test), ["TN: 3", "FP: 1", "FN: 2", "TP: 4"])
            self.assertEqual(R.metric_texts(test)["Accuracy"], "70.00%")
            self.assertIn("VERIFIED", info["source_line"])


class Export(unittest.TestCase):

    def test_csv_separates_sources_and_has_no_live_accuracy(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(X, "load_test_evaluation", return_value=(None, R.NOT_AVAILABLE_TEXT)):
            path = X.export_csv(os.path.join(d, "r.csv"), store_with_records(), interface="Wi-Fi")
            with open(path, encoding="utf-8") as f:
                rows = list(csv.reader(f))
        flat = [" ".join(r) for r in rows]
        self.assertIn("Normal decisions 1", flat)
        self.assertIn("Anomaly decisions 1", flat)
        self.assertTrue(any(r[:1] == ["2026-11-19 10:00:02"] and r[3] == "SIMULATED" for r in rows))
        self.assertTrue(any(r[:1] == ["2026-11-19 10:00:01"] and r[3] == "REPLAY" for r in rows))
        self.assertTrue(any("Not available" in line for line in flat))
        live_part = flat[:flat.index("OFFLINE EVALUATION (labelled TON_IoT test split)")]
        self.assertFalse(any("Accuracy" in line for line in live_part))

    def test_pdf_is_written_with_and_without_offline_results(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(X, "load_test_evaluation", return_value=(None, R.NOT_AVAILABLE_TEXT)):
                p1 = X.export_pdf(os.path.join(d, "a.pdf"), store_with_records())
            verified = R.load_test_evaluation(evaluation_file(d, "VERIFIED"))
            with mock.patch.object(X, "load_test_evaluation", return_value=verified):
                p2 = X.export_pdf(os.path.join(d, "b.pdf"), CyberSentryDataStore())
            for p in (p1, p2):
                with open(p, "rb") as f:
                    self.assertEqual(f.read(5), b"%PDF-")


class SuggestedAction(unittest.TestCase):
    """Text in dashboard.py's 'DR-Score / Action' column (backend/alert_text.py)."""

    def test_live_flow_names_the_endpoints(self):
        from alert_text import suggested_action
        rec = ("t", "ANOMALY", "0.27", "Flow: 127.0.0.1:50921 <-> 127.0.0.1:80 (Proto: 6) | Model=ANOMALY | Live=ANOMALY")
        text = suggested_action(rec)
        self.assertIn("127.0.0.1:50921 <-> 127.0.0.1:80", text)
        self.assertIn("review the session", text)

    def test_never_claims_an_attack_type(self):
        from alert_text import suggested_action
        for rec in [("t", "ANOMALY", "0.9", "Flow: 10.0.0.1:1 <-> 10.0.0.2:2 (Proto: 17)"), ("t", "ANOMALY", "0.9")]:
            text = suggested_action(rec).lower()
            for word in ("ddos", "dos ", "scan", "brute", "backdoor", "injection", "xss", "ransomware"):
                self.assertNotIn(word, text)

    def test_replay_simulated_and_fallback(self):
        from alert_text import DEFAULT_ACTION, suggested_action
        self.assertIn("replay", suggested_action(("t", "REPLAY ANOMALY", "0.3", "REPLAY | ...")).lower())
        self.assertIn("simulated", suggested_action(("t", "SIMULATED ANOMALY (DoS)", "0.9", "x")).lower())
        self.assertEqual(suggested_action(("t", "ANOMALY", "0.5")), DEFAULT_ACTION)


if __name__ == "__main__":
    unittest.main(verbosity=2)
