"""Stage 1 suspected category (backend/suspected_category.py): evidence-based, post-detection, never a
confirmed attack, never one of the excluded families, never applied to normal flows."""
import inspect
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
import suspected_category as SC  # noqa: E402
from alert_aggregator import AlertAggregator, FlowDecision  # noqa: E402
from alert_text import UNCLASSIFIED_TYPE  # noqa: E402

_cid = [0]


def flow(t, port, src="10.0.0.5", state="SF", proto=6, src_pkts=5, dst_pkts=5, nbytes=2000.0, duration=0.5,
         anomalous=True):
    _cid[0] += 1
    return FlowDecision(t_decided=t, src_ip=src, src_port=40000 + _cid[0] % 20000, dst_ip="10.0.0.9",
                        dst_port=port, proto=proto, conn_state=state, end_reason="fin", src_pkts=src_pkts,
                        dst_pkts=dst_pkts, total_bytes=nbytes, duration=duration, anomaly_score=0.05,
                        reconstruction_error=0.1, dr_score=0.36, threshold=-0.126, model_anomaly=anomalous,
                        conn_id=_cid[0])


def run(flows, agg=None):
    agg = agg or AlertAggregator()
    inc = None
    for f in flows:
        i, _ = agg.add(f)
        inc = i or inc
    return agg, inc


def cat(inc, agg):
    return SC.categorize(inc, list(agg.incidents.values()), agg.window_s)


class SuspectedCategoryTests(unittest.TestCase):
    def test_port_scan(self):
        agg, inc = run([flow(100 + i * 0.1, 1 + i, state="REJ", dst_pkts=1) for i in range(120)])
        c = cat(inc, agg)
        self.assertEqual(c["category"], "Possible Port Scanning")
        self.assertEqual(c["strength"], SC.STRONG)
        self.assertIn("120 different ports", c["explanation"])
        self.assertIn("not a confirmed attack", c["explanation"])

    def test_refused_flood_on_few_ports_is_dos_not_scan(self):
        # 600 refused attempts over 60 s cycling 20 ports (the lab DoS profile's shape)
        agg, inc = run([flow(100 + i * 0.1, 1000 + i % 20, state="REJ", dst_pkts=1) for i in range(600)])
        c = cat(inc, agg)
        self.assertEqual(c["category"], "Possible DoS")
        self.assertEqual(c["strength"], SC.MODERATE)
        self.assertIn("one source", c["explanation"])

    def test_multi_source_flood_is_ddos(self):
        agg = AlertAggregator()
        inc = None
        for i in range(200):
            for s in ("10.0.0.21", "10.0.0.22", "10.0.0.23", "10.0.0.24"):
                inc, _ = agg.add(flow(100 + i * 0.1, 80, src=s))
        c = cat(inc, agg)
        self.assertEqual(c["category"], "Possible DDoS")
        self.assertIn("4 sources", c["explanation"])
        self.assertIn("NAT", c["explanation"])

    def test_minor_participant_is_not_labelled_ddos_from_its_peers(self):
        agg = AlertAggregator()
        for i in range(200):
            for s in ("10.0.0.21", "10.0.0.22", "10.0.0.23", "10.0.0.24"):
                agg.add(flow(100 + i * 0.1, 80, src=s))
        inc = None
        for i in range(3):                                   # a slow source, 3 unanswered attempts
            inc, _ = agg.add(flow(100 + i * 6, 80, src="10.0.0.99", state="S0", dst_pkts=0))
        self.assertTrue(inc.confirmed)
        self.assertNotEqual(cat(inc, agg)["category"], "Possible DDoS")

    def test_two_sources_are_not_ddos(self):
        agg = AlertAggregator()
        inc = None
        for i in range(200):
            for s in ("10.0.0.21", "10.0.0.22"):
                inc, _ = agg.add(flow(100 + i * 0.1, 80, src=s))
        self.assertNotEqual(cat(inc, agg)["category"], "Possible DDoS")

    def test_brute_force_is_weak_and_never_claims_failed_logins(self):
        agg, inc = run([flow(100 + i * 3, 22, duration=1.2) for i in range(15)])
        c = cat(inc, agg)
        self.assertEqual(c["category"], "Possible Brute Force")
        self.assertEqual(c["strength"], SC.WEAK)
        self.assertIn("22/SSH", c["explanation"])
        self.assertIn("Login results are NOT observed", c["explanation"])
        self.assertIn("cannot be confirmed", c["explanation"])

    def test_web_sessions_are_not_brute_force(self):
        agg, inc = run([flow(100 + i * 3, 80, duration=1.2) for i in range(15)])
        self.assertNotEqual(cat(inc, agg)["category"], "Possible Brute Force")

    def test_repeated_refused_to_one_port(self):
        agg, inc = run([flow(100 + i * 2, 8080, state="REJ", dst_pkts=1) for i in range(10)])
        c = cat(inc, agg)
        self.assertEqual(c["category"], "Suspicious Connection Activity")

    def test_large_transfer(self):
        agg, inc = run([flow(100, 443, nbytes=6_000_000)])
        self.assertEqual(cat(inc, agg)["category"], "Unusual Traffic Volume")

    def test_insufficient_evidence_is_unclassified(self):
        agg, inc = run([flow(100 + i * 25, 443) for i in range(3)])
        c = cat(inc, agg)
        self.assertEqual(c["category"], UNCLASSIFIED_TYPE)
        self.assertEqual(c["strength"], SC.NONE)
        self.assertIn("does not meet any category's minimum", c["explanation"])

    def test_normal_flows_never_reach_categorization(self):
        agg, inc = run([flow(100 + i * 0.1, 1 + i, state="REJ", anomalous=False) for i in range(120)])
        self.assertIsNone(inc)

    def test_specific_categories_are_possible_and_have_evidence(self):
        for c in self._all_categories():
            if c["category"] not in (UNCLASSIFIED_TYPE, "Suspicious Connection Activity", "Unusual Traffic Volume"):
                self.assertTrue(c["category"].startswith("Possible "), c["category"])
            self.assertTrue(c["explanation"].startswith(("Observed:", )) or c["category"] == UNCLASSIFIED_TYPE)
            self.assertIn(c["strength"], (SC.STRONG, SC.MODERATE, SC.WEAK, SC.NONE))

    def test_excluded_families_cannot_be_produced(self):
        source = inspect.getsource(SC.categorize)
        for family in SC.NOT_IMPLEMENTED:
            self.assertNotIn(f'"Possible {family}', source)
        for c in self._all_categories():
            for family in SC.NOT_IMPLEMENTED:
                self.assertNotIn(family.lower(), c["category"].lower())

    def test_categorization_does_not_change_detection_state(self):
        agg, inc = run([flow(100 + i * 0.1, 1 + i, state="REJ", dst_pkts=1) for i in range(120)])
        before = (inc.confirmed, inc.total_anomalous, len(inc.flows), dict(agg.stats), len(agg.incidents))
        cat(inc, agg)
        self.assertEqual(before, (inc.confirmed, inc.total_anomalous, len(inc.flows), dict(agg.stats),
                                  len(agg.incidents)))

    def _all_categories(self):
        out = []
        for flows in ([flow(100 + i * 0.1, 1 + i, state="REJ", dst_pkts=1) for i in range(120)],
                      [flow(100 + i * 0.1, 1000 + i % 20, state="REJ", dst_pkts=1) for i in range(600)],
                      [flow(100 + i * 3, 22, duration=1.2) for i in range(15)],
                      [flow(100 + i * 2, 8080, state="REJ", dst_pkts=1) for i in range(10)],
                      [flow(100, 443, nbytes=6_000_000)],
                      [flow(100 + i * 25, 443) for i in range(3)]):
            agg, inc = run(flows)
            out.append(cat(inc, agg))
        return out


if __name__ == "__main__":
    unittest.main()
