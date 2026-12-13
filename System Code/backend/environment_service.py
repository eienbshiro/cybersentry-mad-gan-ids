"""
environment_service.py
----------------------
Controls the optional "Heavy Network Environment" for the Detection Environment tab
(dashboard.py and CyberSentry_single.py, each with its own tab page).

What it does:
  * starts the existing Live Simulation mixed scenario as a SEPARATE PROCESS
    (Live_simulation/environment_runner.py, target fixed to 127.0.0.1);
  * reports the generator's real state from that process (not from a UI button);
  * stops it on request (it then writes its own run log and ground truth) and when the app exits.

What it never does:
  * it imports no detection, model or alert code and never touches the live pipeline,
    the threshold or any result: CyberSentry sees the generated traffic only by capturing
    it (Loopback interface), like any other traffic;
  * it never passes ground truth to the detector (that stays in Live_simulation/logs).

Disabled at every start-up; nothing starts unless enable() is called.
"""
import atexit
import json
import os
import subprocess
import sys
import threading
import time

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(os.path.dirname(BACKEND_DIR))
LIVE_SIM_DIR = os.path.join(PROJECT_ROOT, "Live_simulation")
RUNNER_PATH = os.path.join(LIVE_SIM_DIR, "environment_runner.py")

INTENSITIES = ("Low", "Medium", "High")
TARGET = "127.0.0.1"

DISABLED, STARTING, RUNNING, STOPPING, FINISHED, FAILED = (
    "DISABLED", "STARTING", "RUNNING", "STOPPING", "FINISHED", "FAILED")


class HeavyEnvironmentService:
    """One instance per app. Thread-safe; all methods return immediately."""

    def __init__(self, python_exe=None, runner_path=RUNNER_PATH, stop_timeout_s=25.0, popen=subprocess.Popen):
        self.python_exe = python_exe or sys.executable
        self.runner_path = runner_path
        self.stop_timeout_s = stop_timeout_s
        self._popen = popen
        self._lock = threading.Lock()
        self._proc = None
        self._status = {}
        self._final = None
        self._error = None
        self._intensity = None
        self._started = None
        self._stop_requested = False
        self._acknowledged = True     # FINISHED/FAILED shown until the operator clicks Disable
        atexit.register(self.shutdown)

    # ------------------------------------------------------------------ control
    def enable(self, intensity):
        """Start the generator. Returns (ok, message)."""
        if intensity not in INTENSITIES:
            return False, f"Unknown intensity '{intensity}'."
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return False, "The heavy network environment is already running."
            if not os.path.exists(self.runner_path):
                self._error = f"Simulator runner not found: {self.runner_path}"
                self._acknowledged = False
                return False, self._error
            self._status, self._final, self._error = {}, None, None
            self._intensity, self._started, self._stop_requested = intensity, time.time(), False
            self._acknowledged = False
            try:
                self._proc = self._popen(
                    [self.python_exe, "-u", self.runner_path, "--intensity", intensity],
                    cwd=os.path.dirname(self.runner_path), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, text=True, encoding="utf-8", bufsize=1,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except Exception as exc:
                self._proc = None
                self._error = f"Could not start the simulator: {exc}"
                return False, self._error
            proc = self._proc
        threading.Thread(target=self._read_output, args=(proc,), daemon=True).start()
        return True, f"Heavy network environment starting ({intensity}, target {TARGET})."

    def disable(self):
        """Stop a running generator (graceful, then forced), or clear a finished/failed state."""
        with self._lock:
            proc = self._proc
            if proc is None or proc.poll() is not None:
                self._acknowledged = True
                return True, "Heavy network environment disabled."
            self._stop_requested = True
            self._acknowledged = True     # operator asked for Disable: show DISABLED once it has stopped
        self._send_stop(proc)
        threading.Thread(target=self._force_stop_later, args=(proc,), daemon=True).start()
        return True, "Stopping the heavy network environment..."

    def shutdown(self, wait_s=5.0):
        """App exit: stop the generator and make sure no child process is left behind."""
        with self._lock:
            proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        self._send_stop(proc)
        try:
            proc.wait(wait_s)
        except Exception:
            pass
        if proc.poll() is None:
            proc.kill()

    # ------------------------------------------------------------------ state
    def state(self):
        """Snapshot for the UI, derived from the real process."""
        with self._lock:
            proc = self._proc
            running = proc is not None and proc.poll() is None
            if running:
                state = STOPPING if self._stop_requested else (RUNNING if self._status else STARTING)
            elif proc is None and self._error is None:
                state = DISABLED
            elif self._acknowledged:
                state = DISABLED
            elif self._error or (self._final is None and proc is not None and proc.returncode not in (0, None)):
                state = FAILED
            else:
                state = FINISHED
            src = self._final or self._status
            snapshot = {
                "state": state,
                "running": running,
                "pid": proc.pid if running else None,
                "intensity": self._intensity,
                "target": TARGET,
                "elapsed_s": src.get("elapsed_s", round(time.time() - self._started, 1) if running and self._started else 0),
                "duration_s": src.get("duration_s"),
                "stats": dict(src.get("stats", {})),
                "events_done": src.get("events_done"),
                "events_planned": src.get("events_planned"),
                "flows": src.get("flows"),
                "result_status": (self._final or {}).get("status"),
                "log": (self._final or {}).get("log"),
                "ground_truth": (self._final or {}).get("ground_truth"),
                "error": self._error or (f"Simulator exited with code {proc.returncode}"
                                         if state == FAILED and proc is not None and not self._error else None),
            }
        return snapshot

    # ------------------------------------------------------------------ internals
    def _read_output(self, proc):
        try:
            for line in proc.stdout:
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                with self._lock:
                    if proc is not self._proc:
                        return
                    kind = msg.get("type")
                    if kind == "status":
                        self._status = msg
                    elif kind == "final":
                        self._final = msg
                    elif kind == "error":
                        self._error = msg.get("message", "Simulator error")
        except Exception:
            pass

    @staticmethod
    def _send_stop(proc):
        try:
            proc.stdin.write("stop\n")
            proc.stdin.flush()
            proc.stdin.close()
        except Exception:
            pass

    def _force_stop_later(self, proc):
        try:
            proc.wait(self.stop_timeout_s)
        except Exception:
            pass
        if proc.poll() is None:
            proc.kill()


def format_stats(snapshot):
    """One readable line of generator statistics for the tab."""
    s = snapshot.get("stats") or {}
    if not s:
        return "No traffic generated in this session."
    mb = (s.get("bytes_sent", 0) + s.get("bytes_received", 0)) / 1_000_000
    ev = snapshot.get("events_done")
    evp = snapshot.get("events_planned")
    return (f"connections {s.get('connection_attempts', 0)} (ok {s.get('successful_connections', 0)}, "
            f"failed {s.get('failed_connections', 0)})  |  requests {s.get('requests', 0)}  |  "
            f"UDP sent {s.get('datagrams_sent', 0)}  |  data {mb:.1f} MB  |  "
            f"suspicious events {ev if ev is not None else 0}/{evp if evp is not None else '?'}  |  "
            f"flows {snapshot.get('flows') or 0}")
