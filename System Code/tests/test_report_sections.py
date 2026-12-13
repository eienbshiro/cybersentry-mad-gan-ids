"""Customisable report contents (report_export sections, panel recommendation 5)."""
import csv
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

DEVICE = [("Device name", "TESTPC"), ("Network interface", "Wi-Fi"), ("Local IP address", "192.168.0.103"),
          ("MAC address (this adapter)", "4C:82:A9:01:02:03"), ("Interface status", "Connected"), ("Monitoring status", "Active")]
USER = {"username": "operator", "role": "Administrator"}


def store(with_alert=True):
    s = CyberSentryDataStore()
    s.add_packet_result("2026-12-10 10:00:00", "ANOMALY", 0.71,
                        "Flow: 10.0.0.5 -> 10.0.0.9 | Proto: 6 | Model=ANOMALY")
    s.add_packet_result("2026-12-10 10:00:01", "NORMAL", 0.21, "Flow: 10.0.0.5 -> 10.0.0.1 | Proto: 17")
    if with_alert:
        s.alerts = [{"id": 1, "timestamp": "2026-12-10 10:00:00", "first_seen": "2026-12-10 09:59:58",
                     "src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "proto": "TCP",
                     "anomaly_type": "Possible Port Scanning", "evidence_strength": "Moderate",
                     "anomaly_name": "Port sweep", "explanation": "Many ports in a short time.",
                     "behaviour_type": "scan", "cause": "c", "suggested_action": "s", "dr_score": 0.8,
                     "anomaly_score": 0.75, "threshold": 0.5, "anomalous_flows": 25, "model": "original",
                     "pipeline": "v2"}]
    return s


def read_csv(path):
    with open(path, encoding="utf-8") as f:
        return list(csv.reader(f))


class Availability(unittest.TestCase):

    def test_sections_without_data_are_marked_unavailable(self):
        with mock.patch.object(X, "load_test_evaluation", return_value=(None, R.NOT_AVAILABLE_TEXT)), \
                mock.patch.object(X, "_replay_session", return_value=None):
            opts = {k: (avail, note) for k, _, avail, _, note in X.available_sections(store(False), None)}
        self.assertEqual(set(opts), set(X.SECTION_LABELS))
        self.assertFalse(opts["urgency"][0])
        self.assertFalse(opts["alerts"][0])
        self.assertFalse(opts["device"][0])
        self.assertFalse(opts["offline"][0])
        self.assertFalse(opts["replay"][0])
        self.assertFalse(opts["pipeline"][0])
        self.assertTrue(opts["protocols"][0])
        self.assertTrue(opts["decisions"][0])
        self.assertIn("no confirmed alerts", opts["alerts"][1])

    def test_with_data_everything_except_missing_files_is_available(self):
        s = store()
        s.live_metrics = {"model": "original", "flows_scored": 3}
        with mock.patch.object(X, "load_test_evaluation", return_value=(None, R.NOT_AVAILABLE_TEXT)), \
                mock.patch.object(X, "_replay_session", return_value=None):
            opts = {k: avail for k, _, avail, _, _ in X.available_sections(s, DEVICE)}
        for k in ("header", "device", "session", "urgency", "alerts", "decisions", "protocols", "pipeline"):
            self.assertTrue(opts[k], k)

    def test_protocol_counts_use_live_records_only(self):
        s = store()
        s.add_packet_result("2026-12-10 10:00:02", "ANOMALY", 0.6, "REPLAY [label=scanning] flow #1 | Proto: 6")
        self.assertEqual(X.protocol_counts(s), {"TCP": 1, "UDP": 1})


class CsvSections(unittest.TestCase):

    def export(self, sections, s=None):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(X, "load_test_evaluation", return_value=(None, R.NOT_AVAILABLE_TEXT)), \
                mock.patch.object(X, "_replay_session", return_value=None):
            rows = read_csv(X.export_csv(os.path.join(d, "r.csv"), s or store(), interface="Wi-Fi",
                                         sections=sections, device_rows=DEVICE, user=USER))
        return [" | ".join(r) for r in rows]

    def test_only_selected_sections_are_written(self):
        flat = self.export(["device", "urgency"])
        text = "\n".join(flat)
        self.assertIn("DEVICE AND NETWORK INTERFACE", text)
        self.assertIn("MAC address (this adapter) | 4C:82:A9:01:02:03", text)
        self.assertIn("Signed-in user | operator (Administrator)", text)
        self.assertIn("ALERT SUMMARY BY URGENCY", text)
        self.assertIn("High | 1", text)
        for absent in ("CyberSentry report", "LIVE SESSION", "CONFIRMED ALERTS", "OFFLINE EVALUATION",
                       "timestamp | classification"):
            self.assertNotIn(absent, text)

    def test_all_sections(self):
        s = store()
        s.live_metrics = {"model": "original", "flows_scored": 3}
        text = "\n".join(self.export(list(X.SECTION_LABELS), s))
        for present in ("CyberSentry report", "DEVICE AND NETWORK INTERFACE", "LIVE SESSION",
                        "ALERT SUMMARY BY URGENCY", "CONFIRMED ALERTS", "PROTOCOL DISTRIBUTION",
                        "DETECTION PIPELINE HEALTH", "OFFLINE EVALUATION (labelled TON_IoT test split)"):
            self.assertIn(present, text)
        self.assertIn("High", text.split("CONFIRMED ALERTS")[1])       # urgency column on the alert row

    def test_empty_sections_are_left_out(self):
        text = "\n".join(self.export(["urgency", "pipeline"], store(False)))
        self.assertEqual(text.strip(), "")

    def test_legacy_default_keeps_original_sections(self):
        text = "\n".join(self.export(None))
        for present in ("CyberSentry report", "LIVE SESSION", "CONFIRMED ALERTS",
                        "OFFLINE EVALUATION (labelled TON_IoT test split)"):
            self.assertIn(present, text)
        self.assertNotIn("DEVICE AND NETWORK INTERFACE", text)
        self.assertNotIn("ALERT SUMMARY BY URGENCY", text)


class PdfSections(unittest.TestCase):

    def export(self, sections):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(X, "load_test_evaluation", return_value=(None, R.NOT_AVAILABLE_TEXT)), \
                mock.patch.object(X, "_replay_session", return_value=None):
            path = X.export_pdf(os.path.join(d, "r.pdf"), store(), interface="Wi-Fi", sections=sections,
                                device_rows=DEVICE, user=USER)
            with open(path, "rb") as f:
                data = f.read()
        return data

    def test_pdf_written_for_selected_all_and_default(self):
        for sections in (["device", "urgency", "alerts"], list(X.SECTION_LABELS), None, ["header"]):
            data = self.export(sections)
            self.assertTrue(data.startswith(b"%PDF"), sections)
            self.assertGreater(len(data), 1000)

    def test_section_builders_return_flowables(self):
        self.assertTrue(X.pdf_device_section("1. Device", DEVICE, USER))
        self.assertTrue(X.pdf_urgency_section("2. Urgency", store().alerts))
        self.assertTrue(X.pdf_alert_section("3. Alerts", []))           # empty list -> "No confirmed alerts" row
        self.assertTrue(X.pdf_table_section("4. Pipeline", "note", [("a", "b")]))


class DialogLogic(unittest.TestCase):
    """report_options.ask_sections without a display: Select all / Clear all / Generate / Cancel."""

    def setUp(self):
        try:
            import tkinter as tk
            self.tk = tk
            self.root = tk.Tk()
            self.root.withdraw()
        except Exception as exc:                                  # pragma: no cover - no display
            self.skipTest(f"Tk not available: {exc}")
        sys.path.insert(0, os.path.join(SYSTEM_CODE, "frontend"))
        import report_options
        self.ro = report_options

    def tearDown(self):
        self.root.destroy()

    def run_dialog(self, actions):
        opts = [("a", "A", True, True, ""), ("b", "B", True, False, ""), ("c", "C", False, True, "no data")]

        def drive():
            win = [w for w in self.root.winfo_children() if isinstance(w, self.tk.Toplevel)][-1]
            buttons = {}

            def collect(widget):
                for child in widget.winfo_children():
                    if isinstance(child, self.tk.Button):
                        buttons[child.cget("text")] = child
                    collect(child)
            collect(win)
            for name in actions:
                if name == "check-generate-disabled":
                    self.assertEqual(str(buttons["Generate"].cget("state")), "disabled")
                    continue
                buttons[name].invoke()
        self.root.after(200, drive)
        return self.ro.ask_sections(self.root, "pdf", opts)

    def test_defaults_and_unavailable(self):
        self.assertEqual(self.run_dialog(["Generate"]), ["a"])

    def test_select_all_skips_unavailable(self):
        self.assertEqual(self.run_dialog(["Select all", "Generate"]), ["a", "b"])

    def test_clear_all_disables_generate(self):
        self.assertIsNone(self.run_dialog(["Clear all", "check-generate-disabled", "Cancel"]))

    def test_cancel(self):
        self.assertIsNone(self.run_dialog(["Cancel"]))


if __name__ == "__main__":
    unittest.main()
