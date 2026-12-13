"""Source-device MAC attribution (backend/device_attribution.py): display only, never guessed."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
import device_attribution as A  # noqa: E402

MAC1, MAC2, GW = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:99"


def attrib(**kw):
    kw.setdefault("arp_reader", lambda: {})
    m = A.MacAttribution(**kw)
    m._arp_stamp = 10 ** 12          # no background ARP refresh unless a test asks for it
    return m


class Normalise(unittest.TestCase):

    def test_valid_and_rejected_macs(self):
        self.assertEqual(A.normalise_mac("aa-bb-cc-00-00-01"), "AA:BB:CC:00:00:01")
        for bad in ("", None, "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "01:00:5e:00:00:01", "zz:bb:cc:00:00:01",
                    "aa:bb:cc"):
            self.assertIsNone(A.normalise_mac(bad), bad)

    def test_local_source_addresses(self):
        for ip in ("192.168.0.10", "10.1.2.3", "172.16.5.4", "169.254.1.1"):
            self.assertTrue(A.is_local_source(ip), ip)
        for ip in ("8.8.8.8", "127.0.0.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "nonsense"):
            self.assertFalse(A.is_local_source(ip), ip)


class Lookup(unittest.TestCase):

    def test_source_mac_from_captured_frames(self):
        m = attrib()
        m.observe("192.168.0.20", MAC1, now=100)
        self.assertEqual(m.describe("192.168.0.20", now=101), "AA:BB:CC:00:00:01")
        self.assertEqual(m.lookup("192.168.0.20", now=101)[1], "capture")

    def test_unknown_ip_is_unavailable(self):
        self.assertEqual(attrib().describe("192.168.0.77", now=1), A.UNAVAILABLE)

    def test_public_source_never_gets_the_routers_mac(self):
        m = attrib()
        m.observe("8.8.8.8", GW, now=1)              # internet frame arrives with the gateway's MAC
        self.assertEqual(m.describe("8.8.8.8", now=2), A.UNAVAILABLE)

    def test_conflicting_macs_are_not_shown(self):
        m = attrib()
        m.observe("192.168.0.20", MAC1, now=100)
        m.observe("192.168.0.20", MAC2, now=110)
        self.assertEqual(m.describe("192.168.0.20", now=111), A.UNAVAILABLE)
        # once the old mapping is stale, the current device is shown again
        self.assertEqual(m.describe("192.168.0.20", now=100 + A.STALE_S + 5), "AA:BB:CC:00:00:02")

    def test_stale_mapping_expires_and_ip_reuse(self):
        m = attrib()
        m.observe("192.168.0.20", MAC1, now=0)
        self.assertEqual(m.describe("192.168.0.20", now=A.STALE_S + 1), A.UNAVAILABLE)
        m.observe("192.168.0.20", MAC2, now=A.STALE_S + 2)    # IP now used by another device
        self.assertEqual(m.describe("192.168.0.20", now=A.STALE_S + 3), "AA:BB:CC:00:00:02")

    def test_forwarding_device_mac_is_not_a_device_identity(self):
        m = attrib()
        for i in range(A.GATEWAY_IP_LIMIT + 1):
            m.observe(f"10.0.0.{i + 1}", GW, now=50)
        self.assertEqual(m.describe("10.0.0.1", now=51), A.UNAVAILABLE)

    def test_local_pc_mac_only_for_its_own_ip_and_labelled(self):
        m = attrib(local_macs={"192.168.0.103": "4c:82:a9:00:00:01"})
        self.assertEqual(m.describe("192.168.0.103", now=1), "4C:82:A9:00:00:01 (this PC)")
        self.assertEqual(m.describe("192.168.0.50", now=1), A.UNAVAILABLE)      # never substituted

    def test_arp_table_as_secondary_source(self):
        m = A.MacAttribution(arp_reader=lambda: {"192.168.0.30": "aa-bb-cc-00-00-30", "8.8.8.8": "aa-bb-cc-00-00-31",
                                                 "192.168.0.31": "ff-ff-ff-ff-ff-ff"})
        m._refresh_arp()
        self.assertEqual(m.describe("192.168.0.30", now=m._clock()), "AA:BB:CC:00:00:30")
        self.assertEqual(m.describe("8.8.8.8", now=m._clock()), A.UNAVAILABLE)
        self.assertEqual(m.describe("192.168.0.31", now=m._clock()), A.UNAVAILABLE)

    def test_arp_proxy_mac_for_many_ips_is_dropped(self):
        table = {f"192.168.1.{i}": "aa-bb-cc-00-00-99" for i in range(1, A.GATEWAY_IP_LIMIT + 3)}
        m = A.MacAttribution(arp_reader=lambda: table)
        m._refresh_arp()
        self.assertEqual(m.describe("192.168.1.1", now=m._clock()), A.UNAVAILABLE)

    def test_arp_failure_is_harmless(self):
        def boom():
            raise OSError("arp missing")
        m = A.MacAttribution(arp_reader=boom)
        m._refresh_arp()
        self.assertEqual(m.describe("192.168.0.30"), A.UNAVAILABLE)

    def test_bad_input_is_ignored(self):
        m = attrib()
        m.observe("192.168.0.20", "not-a-mac", now=1)
        m.observe(None, MAC1, now=1)
        self.assertEqual(m.describe("192.168.0.20", now=2), A.UNAVAILABLE)


class LiveEngineHook(unittest.TestCase):

    def test_live_engine_uses_attribution_for_display_only(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend",
                            "live_engine.py")
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn('mac_attribution.observe(packet["IP"].src, packet["Ether"].src)', src)
        self.assertIn('inc.alert["src_mac"]', src)
        # the decision path does not read the MAC
        decide = src[src.index("def _decide"):src.index("def _categorize")]
        self.assertNotIn("src_mac", decide.split("inc.alert[\"src_mac\"]")[0])


if __name__ == "__main__":
    unittest.main()
