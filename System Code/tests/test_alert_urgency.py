"""Alert urgency (backend/alert_urgency.py, panel recommendation 2): presentation only."""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
import alert_urgency as U  # noqa: E402
from alert_text import severity_of  # noqa: E402

THR = 0.50


def alert(margin, flows=1, category="Unclassified Anomaly", strength="Insufficient", ts="2026-12-10 10:00:00",
          **extra):
    a = {"id": 1, "timestamp": ts, "anomaly_score": THR + margin, "threshold": THR, "anomalous_flows": flows,
         "anomaly_type": category, "evidence_strength": strength, "dr_score": 0.9}
    a.update(extra)
    return a


class Levels(unittest.TestCase):

    def test_severity_cutoffs_are_the_existing_ones(self):
        # urgency builds on alert_text.severity_of; these margins are its documented cut-offs
        self.assertEqual(severity_of(THR + 0.10, THR), "Low")
        self.assertEqual(severity_of(THR + 0.17, THR), "Medium")
        self.assertEqual(severity_of(THR + 0.22, THR), "High")
        self.assertEqual(severity_of(THR + 0.30, THR), "Critical")

    def test_documented_examples(self):
        # High severity (2) + 20 flows (1) + Possible Port Scanning, moderate (1) = 4 -> High
        self.assertEqual(U.urgency_of(alert(0.22, 20, "Possible Port Scanning", "Moderate"))["level"], "High")
        # Critical severity (3) + 100 flows (2) + Possible DoS, strong (2) = 7 -> Critical
        self.assertEqual(U.urgency_of(alert(0.30, 100, "Possible DoS", "Strong"))["level"], "Critical")
        # Low severity, one flow, unclassified -> Low
        self.assertEqual(U.urgency_of(alert(0.05))["level"], "Low")
        # Medium severity (1) + 20 flows (1) = 2 -> Medium
        self.assertEqual(U.urgency_of(alert(0.17, 20))["level"], "Medium")

    def test_unclassified_alert_is_never_critical(self):
        r = U.urgency_of(alert(0.40, 5000))                  # 3 + 2 = 5 points: the maximum without a pattern
        self.assertEqual((r["score"], r["level"]), (5, "High"))
        # the guard also holds if the cut-offs are tuned lower in config/alert_urgency.json
        rules = U.load_rules(os.path.join(os.path.dirname(__file__), "no_such_file.json"))
        rules["level_cutoffs"] = {"Critical": 5, "High": 4, "Medium": 2}
        capped = U.urgency_of(alert(0.40, 5000), rules)
        self.assertEqual(capped["level"], "High")
        self.assertTrue(any("Capped" in x for x in capped["reasons"]))
        self.assertEqual(U.urgency_of(alert(0.40, 5000, "Possible DoS", "Strong"), rules)["level"], "Critical")

    def test_weak_evidence_category_does_not_count_except_brute_force(self):
        weak_scan = U.urgency_of(alert(0.22, 20, "Possible Port Scanning", "Weak"))
        self.assertEqual((weak_scan["score"], weak_scan["level"]), (3, "Medium"))    # 2 + 1 + 0
        brute = U.urgency_of(alert(0.22, 20, "Possible Brute Force", "Weak"))
        self.assertEqual(brute["score"], 4)

    def test_dr_score_has_no_influence(self):
        self.assertEqual(U.urgency_of(alert(0.22, 20, dr_score=0.01)), U.urgency_of(alert(0.22, 20, dr_score=0.99)))

    def test_missing_data_gives_low_with_reasons(self):
        r = U.urgency_of({})
        self.assertEqual((r["level"], r["score"]), ("Low", 0))
        self.assertTrue(any("unavailable" in x for x in r["reasons"]))
        self.assertEqual(U.urgency_level(None), "Low")
        self.assertEqual(U.urgency_level({"anomaly_score": "n/a", "threshold": None}), "Low")

    def test_reasons_say_suspected_not_confirmed(self):
        text = " ".join(U.urgency_of(alert(0.22, 20, "Possible DDoS", "Strong"))["reasons"])
        self.assertIn("not a confirmed attack", text)


class SortingAndCounts(unittest.TestCase):

    def setUp(self):
        self.alerts = [
            alert(0.05, ts="2026-12-10 10:00:05", id=1),                                   # Low
            alert(0.30, 100, "Possible DoS", "Strong", ts="2026-12-10 10:00:01", id=2),    # Critical
            alert(0.22, 20, "Possible Port Scanning", "Moderate", ts="2026-12-10 10:00:02", id=3),  # High
            alert(0.22, 20, "Possible Port Scanning", "Moderate", ts="2026-12-10 10:00:09", id=4),  # High, newer
            alert(0.17, 20, ts="2026-12-10 10:00:03", id=5),                               # Medium
        ]

    def test_sorted_most_urgent_then_newest(self):
        self.assertEqual([a["id"] for a in U.sort_by_urgency(self.alerts)], [2, 4, 3, 5, 1])

    def test_counts(self):
        self.assertEqual(U.count_by_level(self.alerts),
                         {"Critical": 1, "High": 2, "Medium": 1, "Low": 1, "Total": 5})
        self.assertEqual(U.count_by_level([])["Total"], 0)

    def test_alerts_are_not_modified(self):
        before = copy.deepcopy(self.alerts)
        U.sort_by_urgency(self.alerts)
        U.count_by_level(self.alerts)
        for a in self.alerts:
            U.urgency_of(a)
        self.assertEqual(self.alerts, before)

    def test_every_alert_gets_a_level_nothing_is_dropped(self):
        self.assertEqual(len(U.sort_by_urgency(self.alerts)), len(self.alerts))
        self.assertTrue(all(U.urgency_level(a) in U.LEVELS for a in self.alerts))

    def test_badges_and_colors_for_every_level(self):
        for lv in U.LEVELS:
            self.assertIn(lv.upper(), U.BADGES[lv])
            self.assertTrue(U.COLORS[lv].startswith("#"))


class RulesFile(unittest.TestCase):

    def test_missing_or_bad_override_file_keeps_defaults(self):
        self.assertEqual(U.load_rules(os.path.join(os.path.dirname(__file__), "no_such_file.json")), U.RULES)


if __name__ == "__main__":
    unittest.main()
