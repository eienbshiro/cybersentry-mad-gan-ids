"""Dashboard presentation (2026-12-10): MAC Address column in the existing confirmed-anomaly tables of both
apps, and the summary-first View More Details area. Draws the real table methods on a Tk canvas with a
light stand-in page object (no model, no capture)."""
import os
import sys
import time
import unittest

SYSTEM_CODE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "frontend"))

try:
    import tkinter as tk
    _root = tk.Tk()
    _root.withdraw()
except Exception:                         # pragma: no cover
    _root = None


def texts(canvas):
    return [canvas.itemcget(i, "text") for i in canvas.find_all() if canvas.type(i) == "text"]


def header_x(canvas, title):
    for i in canvas.find_all():
        if canvas.type(i) == "text" and canvas.itemcget(i, "text") == title:
            return canvas.coords(i)[0]
    raise AssertionError(f"header {title!r} not drawn")


def store_alert(i, level_args, mac):
    score, flows, cat, strength = level_args
    return {"id": i, "timestamp": f"2026-12-10 10:00:0{i}", "first_seen": f"2026-12-10 09:59:0{i}",
            "src_ip": f"192.168.0.{i}", "dst_ip": "192.168.0.1", "proto": "TCP", "anomaly_type": cat,
            "evidence_strength": strength, "anomaly_name": f"pattern {i}", "explanation": "e", "cause": "c. d",
            "suggested_action": "s", "dr_score": 0.5, "anomaly_score": score, "threshold": 0.5,
            "anomalous_flows": flows, "src_mac": mac}


HIGH = (0.72, 25, "Possible Port Scanning", "Moderate")
CRIT = (1.0, 150, "Possible DoS", "Strong")
LOW = (0.55, 1, "Unclassified Anomaly", "Insufficient")


@unittest.skipIf(_root is None, "Tk not available")
class DashboardPyTable(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        import dashboard
        cls.D = dashboard

    def page(self, alerts):
        class Store:
            pass
        store = Store()
        store.alerts, store.logs = alerts, []

        class Ids:
            PIPELINE = "v2"
        page = type("P", (), {})()
        page.ids, page.data_store = Ids(), store
        page.TEXT, page.GRID_LINE = "#D6DCE2", "#B8C4CF"
        return page

    def draw(self, alerts, width=1000):
        canvas = tk.Canvas(_root, width=width, height=300)
        self.D.CyberSentryDashboard.draw_anomaly_table(self.page(alerts), canvas, width, 300)
        return canvas

    def test_columns_after_owner_changes(self):
        c = self.draw([])
        order = ["Urgency / DR-Score", "Timestamp", "Anomaly Type", "Anomaly Description", "MAC Address",
                 "IP Address", "Suggested Action"]
        xs = [header_x(c, h) for h in order]
        self.assertEqual(xs, sorted(xs))
        t = texts(c)
        for removed in ("Severity / DR-Score", "Anomaly Name", "Cause"):
            self.assertNotIn(removed, t)
        self.assertIn("No confirmed alerts yet (per-flow decisions are in the tables below).", t)

    def test_values_bound_to_their_rows_and_sorted_by_urgency(self):
        alerts = [store_alert(1, LOW, "Unavailable"), store_alert(2, CRIT, "AA:BB:CC:00:00:02"),
                  store_alert(3, HIGH, None)]
        p = self.page(alerts)
        c = tk.Canvas(_root, width=1000, height=300)
        self.D.CyberSentryDashboard.draw_anomaly_table(p, c, 1000, 300)
        self.assertEqual([a["id"] for a in p._shown_alerts], [2, 3, 1])     # urgency order preserved
        t = texts(c)
        self.assertIn("AA:BB:CC:00:00:02", t)
        self.assertEqual(t.count("Unavailable"), 2)                       # missing MAC never invented
        for ip in ("192.168.0.1", "192.168.0.2", "192.168.0.3"):
            self.assertIn(ip, t)                                          # source IP beside the MAC
        self.assertEqual(t.count("DR-Score 0.50"), 3)                     # DR-Score under the urgency
        self.assertIn("pattern 2", t)                                     # description: name ...
        self.assertIn("c.", t)                                            # ... and its evidence

    def test_details_area_toggles(self):
        from detail_sections import DetailsArea, VIEW_MORE, HIDE
        parent = tk.Frame(_root)
        changes = []
        d = DetailsArea(parent, 4, {"BG": "#000", "PANEL": "#111", "TEXT": "#fff"}, ("Arial", 10),
                        on_change=lambda a: changes.append(a.expanded))
        body = d.add_group("Traffic Analysis")
        tk.Label(body, text="chart").grid(row=0, column=0)
        self.assertFalse(d.expanded)
        self.assertEqual(d.button.cget("text"), VIEW_MORE)
        self.assertEqual(d.container.winfo_manager(), "")                 # hidden, but the panel exists
        d.button.invoke()
        self.assertTrue(d.expanded)
        self.assertEqual(d.button.cget("text"), HIDE)
        self.assertEqual(d.container.winfo_manager(), "grid")
        d.toggle_group("Traffic Analysis")
        self.assertEqual(body.winfo_manager(), "")
        d.toggle_group("Traffic Analysis")
        self.assertEqual(body.winfo_manager(), "grid")
        d.button.invoke()
        self.assertEqual(d.button.cget("text"), VIEW_MORE)
        self.assertTrue(body.winfo_exists())
        self.assertIn(True, changes)
        self.assertIn(False, changes)


@unittest.skipIf(_root is None, "Tk not available")
class SingleAppTable(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        import CyberSentry_single
        cls.C = CyberSentry_single

    def draw(self, records, width=1000):
        canvas = tk.Canvas(_root, width=width, height=260)
        canvas.pack()
        _root.update_idletasks()
        app = type("A", (), {})()
        app.detected_anomalies = records
        page = type("P", (), {})()
        page.app, page.TEXT, page.ANOMALY_COLOR = app, "#D6DCE2", "#FF5555"
        canvas.winfo_width = lambda: width
        canvas.winfo_height = lambda: 260
        self.C.CyberSentryDashboard.draw_anomaly_table(page, canvas)
        return canvas

    def test_columns_in_requested_order(self):
        c = self.draw([])
        order = ["Urgency / DR-Score", "Anomaly Type", "Anomaly Description", "MAC Address", "IP Address",
                 "Suggested Action"]
        xs = [header_x(c, h) for h in order]
        self.assertEqual(xs, sorted(xs))
        t = texts(c)
        for removed in ("Severity", "Anomaly Name", "Cause", "Urgency"):
            self.assertNotIn(removed, t)
        self.assertIn("No confirmed anomalies", t)

    def test_mac_values_follow_their_records_and_old_records_show_unavailable(self):
        records = [("Possible Port Scanning\n(evidence: moderate)", "name-high", "c1. x", "High\n(DR-Score 0.41)",
                    "act", "High", "AA:BB:CC:00:00:07", 0.41, "192.168.0.7"),
                   ("Possible DoS\n(evidence: strong)", "name-crit", "c2. x", "Critical", "act", "Critical",
                    "Unavailable", 0.77, "192.168.0.8"),
                   ("Unclassified", "name-old", "c3. x", "Low\n(DR-Score 0.12)", "act")]   # older 5-field record
        c = self.draw(records)
        t = texts(c)
        self.assertIn("AA:BB:CC:00:00:07", t)
        self.assertIn("192.168.0.7", t)
        self.assertIn("192.168.0.8", t)
        self.assertGreaterEqual(t.count("Unavailable"), 3)        # old record: MAC and IP never invented
        self.assertTrue(any(x.endswith("DR-Score 0.77") for x in t))
        self.assertTrue(any(x.endswith("DR-Score 0.12") for x in t))    # older record: DR from its old cell
        self.assertIn("c2.", t)                                   # description shows the evidence too
        # most urgent first: the Critical row is drawn above the High row
        y = {tx: c.coords(i)[1] for i in c.find_all() if c.type(i) == "text" for tx in [c.itemcget(i, "text")]}
        self.assertLess(y["name-crit"], y["name-high"])

    def test_mac_fits_its_column_at_1100_px_window(self):
        # 1100 px window -> about 790 px table; the MAC column must hold a full MAC on at most two lines
        c = self.draw([("t", "n", "c. x", "s", "a", "High", "AA:BB:CC:DD:EE:FF", 0.5, "192.168.100.200")],
                      width=790)
        item = [i for i in c.find_all() if c.type(i) == "text" and c.itemcget(i, "text") == "AA:BB:CC:DD:EE:FF"][0]
        x1, y1, x2, y2 = c.bbox(item)
        self.assertLessEqual(x2, header_x(c, "IP Address") + 2)              # never overlaps the next column
        self.assertLess(y2 - y1, 40)


if __name__ == "__main__":
    unittest.main()
