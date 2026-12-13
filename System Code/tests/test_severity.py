"""Severity of flagged events comes from the anomaly score (the decision score), never from the DR-Score."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
import alert_text as T  # noqa: E402

THR = -0.12579065383829247


class SeverityTests(unittest.TestCase):
    def test_unflagged_has_no_severity(self):
        self.assertIsNone(T.severity_of(THR - 0.01, THR))
        self.assertIsNone(T.severity_of(THR, THR))                 # equal is not above the threshold
        self.assertIsNone(T.severity_of(THR + 0.3, THR, is_anomaly=False))
        self.assertEqual(T.severity_text(THR - 0.01, THR), "-")

    def test_levels_follow_the_margin_above_the_threshold(self):
        self.assertEqual(T.severity_of(THR + 0.10, THR), "Low")
        self.assertEqual(T.severity_of(THR + 0.17, THR), "Medium")
        self.assertEqual(T.severity_of(THR + 0.22, THR), "High")
        self.assertEqual(T.severity_of(THR + 0.30, THR), "Critical")

    def test_every_flagged_event_gets_a_level(self):
        for margin in (1e-6, 0.1547, 0.1907, 0.2511, 5.0):
            self.assertIn(T.severity_of(THR + margin, THR), ("Low", "Medium", "High", "Critical"))

    def test_dr_score_does_not_change_the_severity(self):
        a = T.severity_cell(THR + 0.20, THR, 0.05)
        b = T.severity_cell(THR + 0.20, THR, 0.95)
        self.assertEqual(a.split("\n")[0], b.split("\n")[0])
        self.assertIn("DR-Score 0.05", a)

    def test_log_records(self):
        live = ("t", "ANOMALY", "0.3500", "Flow: a <-> b | v2 S0 | score 0.0950 vs -0.1258 | Model=ANOMALY")
        normal = ("t", "NORMAL", "0.2500", "Flow: a <-> b | v2 SF | score -0.3000 vs -0.1258 | Model=NORMAL")
        replay = ("t", "REPLAY ANOMALY", "0.3", "REPLAY | x | score 0.1300 vs threshold -0.1258 | MSE 1")
        sim = ("t", "SIMULATED ANOMALY", "0.9", "score 0.5 vs -0.1258")
        self.assertEqual(T.severity_from_log(live), "High")        # margin 0.2208
        self.assertIsNone(T.severity_from_log(normal))
        self.assertEqual(T.severity_from_log(replay), "Critical")  # margin 0.2558
        self.assertIsNone(T.severity_from_log(sim))
        self.assertIsNone(T.severity_from_log(("t", "ANOMALY", "0.3", "no score here")))


if __name__ == "__main__":
    unittest.main()
