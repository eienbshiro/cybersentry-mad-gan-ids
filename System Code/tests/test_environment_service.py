"""Heavy Network Environment service (backend/environment_service.py).

A fake process is used, so these tests generate no network traffic."""
import io
import json
import os
import re
import sys
import threading
import time
import unittest

SYSTEM_CODE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(SYSTEM_CODE, "backend"))
import environment_service as E  # noqa: E402


class FakeProc:
    """Pretends to be the runner: emits status lines until it reads "stop", then a final line."""
    def __init__(self, cmd, exit_on_start=None, ignore_stop=False, **kw):
        self.cmd, self.kw = cmd, kw
        self.pid = 4242
        self.returncode = exit_on_start
        self._r, self._w = os.pipe()
        self.stdout = os.fdopen(self._r, "r", encoding="utf-8")
        self._out = os.fdopen(self._w, "w", encoding="utf-8")
        self._stopped = threading.Event()
        self.ignore_stop = ignore_stop
        self.killed = False
        self.stdin = self
        if exit_on_start is None:
            threading.Thread(target=self._run, daemon=True).start()
        else:
            self._out.close()

    # stdin side
    def write(self, s):
        if s.strip() == "stop" and not self.ignore_stop:
            self._stopped.set()

    def flush(self):
        pass

    def close(self):
        pass

    def _emit(self, obj):
        try:
            self._out.write(json.dumps(obj) + "\n"); self._out.flush()
        except Exception:
            pass

    def _run(self):
        while not self._stopped.wait(0.05):
            self._emit({"type": "status", "elapsed_s": 1.0, "duration_s": 180,
                        "stats": {"connection_attempts": 3}, "events_done": 0, "events_planned": 5, "flows": 2})
        if not self.killed:
            self._emit({"type": "final", "status": "stopped", "elapsed_s": 1.2, "duration_s": 180,
                        "stats": {"connection_attempts": 3}, "events_done": 0, "events_planned": 5, "flows": 2,
                        "log": "x.json", "ground_truth": "x_flows.csv"})
        self.returncode = 0
        try:
            self._out.close()
        except Exception:
            pass

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        end = time.time() + (timeout or 0)
        while self.returncode is None and time.time() < end:
            time.sleep(0.02)
        return self.returncode

    def kill(self):
        self.killed = True
        self._stopped.set()
        time.sleep(0.1)
        self.returncode = -9


def wait_for(fn, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.02)
    return False


class EnvironmentServiceTests(unittest.TestCase):
    def make(self, **kw):
        self.started = []

        def popen(cmd, **pkw):
            p = FakeProc(cmd, **kw, **pkw)
            self.started.append(p)
            return p
        return E.HeavyEnvironmentService(python_exe="python", runner_path=E.RUNNER_PATH,
                                         stop_timeout_s=0.5, popen=popen)

    def test_disabled_at_creation(self):
        s = self.make()
        self.assertEqual(s.state()["state"], E.DISABLED)
        self.assertEqual(self.started, [])

    def test_enable_runs_one_process_with_fixed_target_and_valid_intensity(self):
        s = self.make()
        ok, _ = s.enable("Low")
        self.assertTrue(ok)
        self.assertTrue(wait_for(lambda: s.state()["state"] == E.RUNNING))
        ok2, msg = s.enable("High")
        self.assertFalse(ok2)
        self.assertIn("already running", msg)
        self.assertEqual(len(self.started), 1)
        cmd = self.started[0].cmd
        self.assertEqual(cmd[-2:], ["--intensity", "Low"])
        self.assertNotIn("--target", cmd)            # target is fixed inside the runner
        self.assertEqual(s.state()["target"], "127.0.0.1")
        s.disable()

    def test_rejects_unknown_intensity(self):
        s = self.make()
        self.assertFalse(s.enable("Extreme")[0])
        self.assertEqual(self.started, [])

    def test_state_comes_from_process_and_disable_stops_it(self):
        s = self.make()
        s.enable("Medium")
        self.assertTrue(wait_for(lambda: s.state()["state"] == E.RUNNING))
        self.assertEqual(s.state()["stats"]["connection_attempts"], 3)
        s.disable()
        self.assertTrue(wait_for(lambda: not s.state()["running"]))
        self.assertEqual(s.state()["state"], E.DISABLED)

    def test_finished_on_its_own_then_disable_clears(self):
        s = self.make()
        s.enable("Low")
        self.assertTrue(wait_for(lambda: s.state()["state"] == E.RUNNING))
        self.started[0]._stopped.set()               # generator ends by itself (duration over)
        self.assertTrue(wait_for(lambda: s.state()["state"] == E.FINISHED))
        self.assertEqual(s.state()["ground_truth"], "x_flows.csv")
        s.disable()
        self.assertEqual(s.state()["state"], E.DISABLED)

    def test_crash_is_reported_as_failed(self):
        s = self.make(exit_on_start=1)
        s.enable("Low")
        self.assertTrue(wait_for(lambda: s.state()["state"] == E.FAILED))
        self.assertIn("exited with code 1", s.state()["error"])

    def test_unresponsive_generator_is_killed(self):
        s = self.make(ignore_stop=True)
        s.enable("Low")
        self.assertTrue(wait_for(lambda: s.state()["state"] == E.RUNNING))
        s.disable()
        self.assertTrue(wait_for(lambda: self.started[0].killed, timeout=3))

    def test_shutdown_leaves_no_child(self):
        s = self.make()
        s.enable("High")
        self.assertTrue(wait_for(lambda: s.state()["running"]))
        s.shutdown(wait_s=2)
        self.assertIsNotNone(self.started[0].poll())

    def test_service_imports_no_detection_code(self):
        with open(os.path.join(SYSTEM_CODE, "backend", "environment_service.py"), encoding="utf-8") as f:
            src = f.read()
        imports = set(re.findall(r"^\s*(?:from|import)\s+([\w\.]+)", src, re.M))
        forbidden = {"inference_pipeline", "live_engine", "flow_tracker", "alert_aggregator", "live_ids_factory",
                     "log_store", "data_manager", "madgan_manager", "replay_source", "tensorflow", "scapy"}
        self.assertEqual(imports & forbidden, set())

    def test_runner_has_fixed_loopback_target(self):
        path = E.RUNNER_PATH
        with open(path, encoding="utf-8") as f:
            src = f.read()
        self.assertIn('TARGET = "127.0.0.1"', src)
        self.assertNotIn("--target", src)
        self.assertNotIn("System Code", src)         # imports no CyberSentry code


if __name__ == "__main__":
    unittest.main()
