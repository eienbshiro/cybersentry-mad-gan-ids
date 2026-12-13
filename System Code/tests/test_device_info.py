"""This-device identification (backend/device_info.py, panel recommendation 4 + MAC addendum)."""
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
import device_info as D  # noqa: E402


class FakeIface:
    def __init__(self, name, mac="4c:82:a9:01:02:03", ips=("192.168.0.103",), flags="UP+RUNNING", desc="Adapter"):
        self.name, self.mac, self.flags, self.description = name, mac, flags, desc
        self.ips = {4: list(ips), 6: []}
        self.ip = ips[0] if ips else None


class Formatting(unittest.TestCase):

    def test_mac_formats_and_fallbacks(self):
        self.assertEqual(D.format_mac("4c-82-a9-01-02-03"), "4C:82:A9:01:02:03")
        self.assertEqual(D.format_mac("4C:82:A9:01:02:03"), "4C:82:A9:01:02:03")
        for bad in ("", None, "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "zz:82:a9:01:02:03", "4c:82:a9"):
            self.assertEqual(D.format_mac(bad), D.UNAVAILABLE)
        self.assertIn("loopback", D.format_mac("00:00:00:00:00:00", is_loopback=True))

    def test_ipv4_choice(self):
        self.assertEqual(D.pick_ipv4(["fe80::1", "192.168.0.5"]), "192.168.0.5")
        self.assertEqual(D.pick_ipv4(["169.254.3.4", "10.0.0.2"]), "10.0.0.2")
        self.assertIn("link-local", D.pick_ipv4(["169.254.3.4"]))
        self.assertEqual(D.pick_ipv4([]), D.UNAVAILABLE)
        self.assertEqual(D.pick_ipv4(["127.0.0.1"]), D.UNAVAILABLE)
        self.assertEqual(D.pick_ipv4(["127.0.0.1"], is_loopback=True), "127.0.0.1")
        self.assertEqual(D.pick_ipv4(["not-an-ip"]), D.UNAVAILABLE)

    def test_status(self):
        self.assertEqual(D.status_from_flags("UP+RUNNING", True), "Connected")
        self.assertEqual(D.status_from_flags("UP+DISCONNECTED", True), "Disconnected")
        self.assertEqual(D.status_from_flags("UP", False), "Disconnected")
        self.assertIn("Loopback", D.status_from_flags("UP+LOOPBACK", True))

    def test_hostname_never_fails(self):
        self.assertTrue(D.local_hostname())
        with mock.patch.object(D.socket, "gethostname", side_effect=OSError):
            self.assertEqual(D.local_hostname(), D.UNAVAILABLE)


class InterfaceLookup(unittest.TestCase):

    def patch_ifaces(self, *ifaces):
        return mock.patch.object(D, "_scapy_interface",
                                 side_effect=lambda n: next((i for i in ifaces if i.name == n), None))

    def test_selected_interface_details(self):
        with self.patch_ifaces(FakeIface("Wi-Fi")):
            info = D.describe_interface("Wi-Fi")
        self.assertEqual((info["ipv4"], info["mac"], info["status"]), ("192.168.0.103", "4C:82:A9:01:02:03",
                                                                       "Connected"))

    def test_loopback_has_no_mac(self):
        with self.patch_ifaces(FakeIface("Loopback Pseudo-Interface 1", mac="", ips=("127.0.0.1",),
                                         flags="UP+LOOPBACK")):
            info = D.describe_interface("Loopback Pseudo-Interface 1")
        self.assertEqual(info["ipv4"], "127.0.0.1")
        self.assertIn("Not applicable", info["mac"])

    def test_missing_interface_is_unavailable_not_invented(self):
        with self.patch_ifaces(FakeIface("Wi-Fi")):
            info = D.describe_interface("Ethernet 9")
        self.assertEqual((info["ipv4"], info["mac"], info["status"]), (D.UNAVAILABLE, D.UNAVAILABLE, "Not found"))

    def test_lookup_error_is_unavailable(self):
        with mock.patch.object(D, "_scapy_interface", side_effect=RuntimeError("no npcap")):
            info = D.describe_interface("Wi-Fi")
        self.assertEqual(info["mac"], D.UNAVAILABLE)


class CacheAndSummary(unittest.TestCase):

    def test_first_call_is_non_blocking_then_filled(self):
        cache = D._DeviceCache()
        gate = threading.Event()

        def slow(name):
            gate.wait(2)
            return {"interface": name, "description": "x", "ipv4": "10.0.0.2", "mac": "AA:BB:CC:DD:EE:FF",
                    "status": "Connected"}
        with mock.patch.object(D, "describe_interface", side_effect=slow), \
                mock.patch.object(D, "_netsh_state", return_value=None):
            t0 = time.time()
            first = cache.get("Wi-Fi")
            self.assertLess(time.time() - t0, 0.5)               # did not wait for the slow lookup
            self.assertEqual(first["mac"], "Checking...")
            gate.set()
            for _ in range(50):
                if cache.get("Wi-Fi")["mac"] != "Checking...":
                    break
                time.sleep(0.05)
        self.assertEqual(cache.get("Wi-Fi")["mac"], "AA:BB:CC:DD:EE:FF")

    def test_switching_interface_never_shows_the_old_interface_values(self):
        cache = D._DeviceCache()
        cache._data["Wi-Fi"] = ({"interface": "Wi-Fi", "description": "", "ipv4": "192.168.0.103",
                                 "mac": "4C:82:A9:01:02:03", "status": "Connected"}, time.time())
        with mock.patch.object(threading.Thread, "start"):
            other = cache.get("Ethernet")
        self.assertEqual(other["mac"], "Checking...")
        self.assertEqual(other["interface"], "Ethernet")

    def test_summary_rows_and_order(self):
        with mock.patch.object(D._cache, "get", return_value={"interface": "Wi-Fi", "description": "",
                                                              "ipv4": "192.168.0.103",
                                                              "mac": "4C:82:A9:01:02:03", "status": "Connected"}):
            rows = D.device_summary("Wi-Fi", "Active")
        self.assertEqual([k for k, _ in rows], ["Device name", "Network interface", "Local IP address",
                                                "MAC address (this adapter)", "Interface status",
                                                "Monitoring status"])
        self.assertEqual(dict(rows)["Monitoring status"], "Active")
        self.assertEqual(dict(rows)["MAC address (this adapter)"], "4C:82:A9:01:02:03")


class ReverseDns(unittest.TestCase):

    def test_lookup_is_background_cached_and_failure_is_reported(self):
        D._dns_cache.clear()
        done = threading.Event()
        got = {}

        def cb(ip, name):
            got[ip] = name
            done.set()
        with mock.patch.object(D.socket, "gethostbyaddr", side_effect=OSError("no PTR")):
            self.assertIsNone(D.resolve_hostname("192.0.2.10", callback=cb))
            self.assertTrue(done.wait(3))
        self.assertEqual(got["192.0.2.10"], "No DNS name")
        self.assertEqual(D.resolve_hostname("192.0.2.10"), "No DNS name")      # cached
        D._dns_cache.clear()


if __name__ == "__main__":
    unittest.main()
