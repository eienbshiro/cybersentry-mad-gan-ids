"""Usability helpers (2026-11-23): network header text, tooltip texts, About page wording.
No GUI and no network access: netsh output is given as text."""
import os
import sys
import unittest

SC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(SC, "backend"), os.path.join(SC, "frontend")]
import network_info as N  # noqa: E402
import help_texts as H  # noqa: E402
import about_page as A  # noqa: E402

WLAN_CONNECTED = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Some Wireless Adapter
    State                  : connected
    SSID                   : Home Network
    BSSID                  : aa:bb:cc:dd:ee:ff
    Radio type             : 802.11ac
"""
WLAN_DISCONNECTED = """
    Name                   : Wi-Fi
    State                  : disconnected
"""
IFACES = """
Admin State    State          Type             Interface Name
-------------------------------------------------------------------------
Enabled        Connected      Dedicated        Wi-Fi
Enabled        Disconnected   Dedicated        Ethernet
Enabled        Connected      Dedicated        Ethernet 2
"""


class NetworkHeaderTests(unittest.TestCase):
    def setUp(self):
        self.states = N.parse_interface_states(IFACES)

    def test_wifi_connected_shows_ssid_not_bssid(self):
        wlan = N.parse_wlan_interfaces(WLAN_CONNECTED)
        self.assertEqual(wlan["Wi-Fi"]["ssid"], "Home Network")
        self.assertEqual(N.describe("Wi-Fi", wlan, self.states), "Wi-Fi: Home Network")

    def test_wifi_disconnected(self):
        wlan = N.parse_wlan_interfaces(WLAN_DISCONNECTED)
        self.assertEqual(N.describe("Wi-Fi", wlan, self.states), "Wi-Fi: Disconnected")

    def test_wifi_connected_without_ssid(self):
        wlan = {"Wi-Fi": {"state": "connected", "ssid": ""}}
        self.assertEqual(N.describe("Wi-Fi", wlan, self.states), "Wi-Fi: network name unavailable")

    def test_ethernet(self):
        self.assertEqual(N.describe("Ethernet 2", {}, self.states), "Ethernet 2")
        self.assertEqual(N.describe("Ethernet", {}, self.states), "Ethernet: Disconnected")

    def test_loopback_is_never_shown_as_wifi(self):
        wlan = N.parse_wlan_interfaces(WLAN_CONNECTED)
        self.assertEqual(N.describe("Loopback Pseudo-Interface 1", wlan, self.states), "Loopback (this PC only)")

    def test_unknown_and_empty(self):
        self.assertEqual(N.describe("VPN Adapter", {}, self.states), "VPN Adapter (status unknown)")
        self.assertEqual(N.describe("", {}, {}), "Network: Unknown")

    def test_header_text_keeps_monitoring_state(self):
        self.assertTrue(N.header_text("Loopback Pseudo-Interface 1", "Off").endswith(" - Off"))


class HelpTextTests(unittest.TestCase):
    def test_titles_used_in_the_apps_have_help(self):
        for title in ("Selected interface", "Monitoring status", "Control actions", "Real-time anomaly alert",
                      "Active anomaly alert", "Recent confirmed anomalies", "DR-Score",
                      "DR-Score (diagnostic, not the decision)", "Timestamp", "Live detection results",
                      "Flagged network traffic", "Traffic activity visualization",
                      "Anomaly trend chart (DR-Score per decision)", "DR-Score trend chart",
                      "Live pipeline (capture -> flows -> MAD-GAN -> alerts)", "DR-Score Graph (last 40 decisions)",
                      "Timeline Chart (decisions per minute)", "Live DR-Score Stream", "Live Traffic Timeline",
                      "Live DR-Score Severity Distribution", "Live Protocol Distribution",
                      "Detection Environment", "Heavy Network Environment", "Confusion Matrix - x"):
            self.assertTrue(H.help_for(title), title)

    def test_dr_score_help_does_not_claim_it_decides(self):
        text = H.help_for("DR-Score").lower()
        self.assertIn("isolation forest", text)
        self.assertIn("severity", text)


class AboutTextTests(unittest.TestCase):
    def all_text(self):
        return " ".join(t for _, _, items in A.SECTIONS for _, t in items).lower()

    def test_describes_the_actual_pipeline(self):
        text = self.all_text()
        for phrase in ("isolation forest", "reconstruction error", "trained threshold", "dense",
                       "does not make the decision", "18 flow features", "experimental"):
            self.assertIn(phrase, text)

    def test_no_lstm_claim_for_this_system(self):
        text = self.all_text()
        self.assertIn("this system does not", text)      # LSTM is mentioned only as what the paper uses
        self.assertNotIn("lstm-based generator", text)


if __name__ == "__main__":
    unittest.main()
