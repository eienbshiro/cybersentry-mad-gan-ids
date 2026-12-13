"""
Unit tests for the CyberSentry Live Simulation (standard library only).
Run from Live_simulation:  python -m unittest discover -s tests -v
Uses loopback only; starts its own lab services on free ports.
"""
import csv
import json
import os
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cybersentry_sim import engine, lab_server, profiles, safety  # noqa: E402

SMALL = {"requests": 3, "queries": 3, "messages": 3, "downloads": 1, "size_kb": 32, "session_s": 5, "echoes": 1,
         "port_start": 61000, "port_end": 61010, "attempts": 10, "ports": 2, "datagrams": 10, "connections": 1,
         "size_mb": 1, "interval_s": 0.1, "sources": 2, "requests_per_source": 5, "duration_s": 30,
         "rate_per_s": 50, "concurrency": 3, "timeout_s": 0.3}


class Safety(unittest.TestCase):

    def test_classification(self):
        self.assertEqual(safety.classify("127.0.0.1"), "loopback")
        self.assertEqual(safety.classify("127.0.0.5"), "loopback")
        self.assertEqual(safety.classify("192.168.0.50"), "private")
        for bad in ("8.8.8.8", "1.1.1.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "0.0.0.0",
                    "example.com", "::1", "192.168.0.255", "10.0.0.0", "not an ip"):
            self.assertTrue(safety.classify(bad).startswith("rejected:"), bad)

    def test_private_needs_allowlist_and_authorization(self):
        with self.assertRaises(safety.TargetRejected):
            safety.validate_target("192.168.0.50", authorized=True, allowlist=[])
        with self.assertRaises(safety.TargetRejected):
            safety.validate_target("192.168.0.50", authorized=False, allowlist=["192.168.0.50"])
        self.assertEqual(safety.validate_target("192.168.0.50", authorized=True, allowlist=["192.168.0.50"]),
                         "192.168.0.50")
        with self.assertRaises(safety.TargetRejected):
            safety.validate_target("8.8.8.8", authorized=True, allowlist=["8.8.8.8"])

    def test_allowlist_rejects_public(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.json")
            self.assertEqual(safety.save_allowlist(["192.168.1.20", "192.168.1.20"], p), ["192.168.1.20"])
            self.assertEqual(safety.load_allowlist(p), ["192.168.1.20"])
            with self.assertRaises(safety.TargetRejected):
                safety.save_allowlist(["8.8.4.4"], p)

    def test_parameters_are_clamped(self):
        prof = profiles.BY_ID["http_request_flood"]
        p = prof.clamp_params({"requests": 10 ** 6, "concurrency": 999, "rate_per_s": 10 ** 4, "duration_s": 10 ** 5})
        self.assertEqual(p["requests"], safety.HARD_LIMITS["requests"])
        self.assertEqual(p["concurrency"], safety.HARD_LIMITS["concurrency"])
        self.assertLessEqual(p["rate_per_s"], safety.HARD_LIMITS["rate_per_s"])
        self.assertLessEqual(p["duration_s"], safety.HARD_LIMITS["duration_s"])
        up = profiles.BY_ID["large_upload"].clamp_params({"size_mb": 10 ** 4})
        self.assertEqual(up["size_mb"], safety.HARD_LIMITS["transfer_mb"])

    def test_every_profile_is_described(self):
        for p in profiles.PROFILES:
            self.assertIn(p.category, profiles.CATEGORIES)
            self.assertIn(p.label, ("normal", "attack-like"))
            self.assertTrue(p.purpose and p.dataset_basis)
        self.assertEqual(set(profiles.NOT_IMPLEMENTED), {"ransomware", "mitm"})
        for legacy, new in profiles.LEGACY.items():
            self.assertIn(new, profiles.BY_ID)


class WithLab(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.lab = lab_server.LabServer("127.0.0.1", log=lambda m: None)
        cls.ports = cls.lab.start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def run_profile(self, pid, params=None, timeout=90):
        eng = engine.SimulationEngine()
        r = eng.start(profiles.BY_ID[pid], "127.0.0.1", dict(SMALL, **(params or {})), lab_ports=self.ports)
        self.assertTrue(eng.wait(timeout), f"{pid} did not finish")
        self.assertEqual(eng.open_sockets(), 0, f"{pid} left sockets open")
        return r

    def test_dns_service_survives_clients_that_do_not_wait(self):
        """Regression: replies to closed client ports used to kill the UDP service on Windows."""
        self.run_profile("udp_dns_flood")
        r = self.run_profile("normal_dns_lookups")
        self.assertEqual(r.stats.datagrams_received, 3, [(f.dst_port, f.outcome) for f in r.flows])

    def test_lab_services_never_authenticate(self):
        s = socket.create_connection(("127.0.0.1", self.ports["ftp"]), timeout=3)
        self.assertTrue(s.recv(256).startswith(b"220"))
        s.sendall(b"USER admin\r\n")
        self.assertTrue(s.recv(256).startswith(b"331"))
        s.sendall(b"PASS admin\r\n")
        self.assertTrue(s.recv(256).startswith(b"530"))
        s.close()
        s = socket.create_connection(("127.0.0.1", self.ports["http"]), timeout=3)
        body = b"username=admin&password=admin"
        s.sendall(b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        self.assertIn(b" 401 ", s.recv(4096))
        s.close()

    def test_all_profiles_complete_and_record_ground_truth(self):
        for p in profiles.PROFILES:
            with self.subTest(profile=p.id):
                r = self.run_profile(p.id)
                self.assertEqual(r.status, "completed", r.error)
                self.assertTrue(r.flows, "no flows recorded")
                self.assertTrue(all(f.label == p.label and f.ton_type == p.ton_type for f in r.flows))

    def test_expected_outcomes(self):
        scan = self.run_profile("tcp_port_scan")
        self.assertEqual(scan.stats.connection_attempts, 11)
        self.assertTrue(all(f.outcome in ("refused", "timeout") for f in scan.flows))
        web = self.run_profile("normal_web_browsing")
        self.assertEqual(web.stats.successful_connections, 3)
        self.assertGreater(web.stats.bytes_received, 3 * 1500)
        dns = self.run_profile("normal_dns_lookups")
        self.assertEqual(dns.stats.datagrams_received, 3, [(f.dst_port, f.outcome) for f in dns.flows])
        multi = self.run_profile("ddos_multi_source")
        self.assertEqual({f.src_ip for f in multi.flows}, {"127.0.0.2", "127.0.0.3"})

    def test_only_one_run_at_a_time_and_stop_is_immediate(self):
        eng = engine.SimulationEngine()
        prof = profiles.BY_ID["normal_web_browsing"]
        r = eng.start(prof, "127.0.0.1", {"requests": 100, "interval_s": 1}, lab_ports=self.ports)
        with self.assertRaises(RuntimeError):
            eng.start(prof, "127.0.0.1", {}, lab_ports=self.ports)
        time.sleep(0.5)
        t0 = time.monotonic()
        eng.stop()
        self.assertTrue(eng.wait(3))
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertEqual(r.status, "stopped")
        self.assertEqual(eng.open_sockets(), 0)
        r2 = eng.start(prof, "127.0.0.1", {"requests": 1}, lab_ports=self.ports)   # repeat after stop works
        self.assertTrue(eng.wait(10))
        self.assertEqual(r2.status, "completed")

    def test_duration_limit(self):
        r = self.run_profile("normal_web_browsing", {"requests": 200, "interval_s": 1, "duration_s": 5}, timeout=20)
        self.assertEqual(r.status, "limit-reached")

    def test_public_target_never_starts(self):
        eng = engine.SimulationEngine()
        with self.assertRaises(safety.TargetRejected):
            eng.start(profiles.BY_ID["tcp_port_scan"], "93.184.216.34", {}, lab_ports=self.ports)
        self.assertFalse(eng.running)

    def test_missing_lab_service_is_reported(self):
        eng = engine.SimulationEngine()
        r = eng.start(profiles.BY_ID["normal_web_browsing"], "127.0.0.1", {}, lab_ports={})
        eng.wait(10)
        self.assertEqual(r.status, "error")
        self.assertIn("lab services not running", r.error)

    def test_mixed_scenario_runs_normal_and_suspicious_tracks(self):
        from cybersentry_sim import scenarios
        runner = scenarios.ScenarioRunner()
        r = runner.start("127.0.0.1", intensity="Custom", duration_s=30, lab_ports=self.ports,
                         background_scale=1.0, event_scale=0.25)
        self.assertTrue(runner.wait(150))
        self.assertEqual(r.status, "completed")
        labels = {f.label for f in r.flows}
        self.assertEqual(labels, {"normal", "attack-like"})
        tl = r.params["timeline"]
        self.assertGreaterEqual(len(tl), 2)
        # suspicious events come from the separate loopback "attacker" address, normal traffic does not
        attack_src = {f.src_ip for f in r.flows if f.label == "attack-like" and f.proto == "tcp"}
        normal_src = {f.src_ip for f in r.flows if f.label == "normal" and f.proto == "tcp"}
        self.assertEqual(attack_src, {scenarios.LOOPBACK_SUSPICIOUS_SOURCE})
        self.assertNotIn(scenarios.LOOPBACK_SUSPICIOUS_SOURCE, normal_src)
        self.assertTrue(all(e["label"] == "attack-like" and e["start"] < e["end"] for e in tl))
        self.assertEqual(runner.open_sockets(), 0)

    def test_mixed_scenario_stop_and_budget(self):
        from cybersentry_sim import scenarios
        with self.assertRaises(ValueError):
            scenarios.plan("Custom", background_scale=6, event_scale=3)
        for name in ("Low", "Medium", "High"):
            p = scenarios.plan(name)
            self.assertLessEqual(p["planned_peak_rate_per_s"], safety.HARD_LIMITS["rate_per_s"])
        runner = scenarios.ScenarioRunner()
        r = runner.start("127.0.0.1", intensity="Low", duration_s=120, lab_ports=self.ports)
        time.sleep(3)
        t0 = time.monotonic()
        runner.stop()
        self.assertTrue(runner.wait(20))
        self.assertLess(time.monotonic() - t0, 15)
        self.assertEqual(r.status, "stopped")
        self.assertEqual(runner.open_sockets(), 0)
        with self.assertRaises(safety.TargetRejected):
            scenarios.ScenarioRunner().start("8.8.8.8", intensity="Low", lab_ports=self.ports)

    def test_export(self):
        r = self.run_profile("backdoor_callback")
        with tempfile.TemporaryDirectory() as d:
            j, c = engine.export_run(r, d)
            doc = json.load(open(j, encoding="utf-8"))
            self.assertEqual(doc["profile_id"], "backdoor_callback")
            self.assertEqual(doc["ground_truth_label"], "attack-like")
            with open(c, encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), len(r.flows))
            self.assertEqual(rows[0]["ton_type"], "backdoor")


if __name__ == "__main__":
    unittest.main(verbosity=2)
