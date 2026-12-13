"""
scenarios.py - mixed-traffic demonstration mode.

Normal background traffic runs for the whole scenario while suspicious patterns are injected
on a fixed timeline, one at a time, with normal-only periods in between. Every track is an
ordinary profile run (same safety rules and caps); the scenario adds:

  * intensity presets (Low / Medium / High / Custom) with documented limits,
  * a scenario-level duration cap (HARD_LIMITS["scenario_duration_s"]),
  * a check that the summed planned rate of concurrent tracks stays within HARD_LIMITS["rate_per_s"],
  * one combined ground-truth record (every flow + the timeline of injected events), kept by the
    simulator only - nothing is ever sent to CyberSentry.
"""
import copy
import datetime
import threading
import time

from . import safety
from .engine import RunResult, SimulationEngine, Stats
from .profiles import BY_ID

safety.HARD_LIMITS.setdefault("scenario_duration_s", 600)

# On one PC every flow is 127.0.0.1 -> 127.0.0.1, so normal and suspicious activity to the same
# service would be indistinguishable for anything that groups by host. Suspicious events therefore
# come from a separate loopback address standing in for a second (attacker) machine; normal
# background traffic stays on 127.0.0.1. In a two-machine lab the attacker is a real separate host.
# (CyberSentry's model never sees IP addresses; only its alert grouping does.)
LOOPBACK_SUSPICIOUS_SOURCE = "127.0.0.66"

# Background tracks: (profile, params per run). Runs are repeated until the scenario ends.
# Suspicious events: (start offset s, profile, params). Offsets are fractions of the duration so
# that every preset keeps normal-only gaps between events.
INTENSITY = {
    "Low": {
        "duration_s": 180,
        "background": [
            ("normal_web_browsing", {"requests": 40, "interval_s": 3.0, "rate_per_s": 2}),
            ("normal_dns_lookups", {"queries": 60, "interval_s": 2.0, "rate_per_s": 2}),
            ("normal_iot_telemetry", {"messages": 120, "interval_s": 1.0, "rate_per_s": 2}),
            ("normal_file_transfer", {"downloads": 4, "size_kb": 256, "interval_s": 30, "rate_per_s": 1}),
        ],
        "events": [
            (0.10, "tcp_port_scan", {"port_start": 1, "port_end": 30, "concurrency": 2, "rate_per_s": 10}),
            (0.27, "dos_refused_flood", {"attempts": 20, "ports": 5, "concurrency": 2, "rate_per_s": 5}),
            (0.44, "password_guessing", {"attempts": 10, "service": "http", "rate_per_s": 2}),
            (0.61, "backdoor_callback", {"attempts": 10, "interval_s": 1.0, "rate_per_s": 2}),
            (0.78, "injection_pattern", {"requests": 10, "interval_s": 0.5, "rate_per_s": 3}),
        ],
    },
    "Medium": {
        "duration_s": 240,
        "background": [
            ("normal_web_browsing", {"requests": 120, "interval_s": 1.5, "rate_per_s": 3}),
            ("normal_dns_lookups", {"queries": 120, "interval_s": 1.0, "rate_per_s": 3}),
            ("normal_iot_telemetry", {"messages": 240, "interval_s": 0.5, "rate_per_s": 3}),
            ("normal_file_transfer", {"downloads": 6, "size_kb": 1024, "interval_s": 20, "rate_per_s": 1}),
        ],
        "events": [
            (0.08, "tcp_port_scan", {"port_start": 1, "port_end": 100, "concurrency": 4, "rate_per_s": 20}),
            (0.22, "dos_refused_flood", {"attempts": 60, "ports": 20, "concurrency": 4, "rate_per_s": 15}),
            (0.36, "password_guessing", {"attempts": 30, "service": "http", "rate_per_s": 5}),
            (0.50, "http_request_flood", {"requests": 60, "concurrency": 6, "rate_per_s": 20}),
            (0.64, "backdoor_callback", {"attempts": 20, "interval_s": 0.5, "rate_per_s": 3}),
            (0.78, "injection_pattern", {"requests": 30, "interval_s": 0.3, "rate_per_s": 5}),
        ],
    },
    "High": {
        "duration_s": 300,
        "background": [
            ("normal_web_browsing", {"requests": 400, "interval_s": 0.7, "rate_per_s": 3}),
            ("normal_dns_lookups", {"queries": 600, "interval_s": 0.5, "rate_per_s": 3}),
            ("normal_iot_telemetry", {"messages": 1200, "interval_s": 0.25, "rate_per_s": 5}),
            ("normal_file_transfer", {"downloads": 20, "size_kb": 5120, "interval_s": 15, "rate_per_s": 1}),
        ],
        "events": [
            (0.06, "tcp_port_scan", {"port_start": 1, "port_end": 300, "concurrency": 6, "rate_per_s": 40}),
            (0.18, "dos_refused_flood", {"attempts": 200, "ports": 40, "concurrency": 6, "rate_per_s": 30}),
            (0.30, "password_guessing", {"attempts": 80, "service": "http", "rate_per_s": 10}),
            (0.42, "http_request_flood", {"requests": 200, "concurrency": 8, "rate_per_s": 40}),
            (0.54, "udp_dns_flood", {"datagrams": 300, "rate_per_s": 45}),
            (0.66, "backdoor_callback", {"attempts": 40, "interval_s": 0.25, "rate_per_s": 4}),
            (0.78, "injection_pattern", {"requests": 60, "interval_s": 0.1, "rate_per_s": 10}),
        ],
    },
}
INTENSITY["Custom"] = copy.deepcopy(INTENSITY["Medium"])


def plan(intensity, duration_s=None, background_scale=1.0, event_scale=1.0):
    """Resolve a preset into concrete, clamped tracks; raises ValueError if the rate budget is exceeded."""
    p = copy.deepcopy(INTENSITY[intensity])
    dur = float(duration_s or p["duration_s"])
    dur = max(30.0, min(dur, safety.HARD_LIMITS["scenario_duration_s"]))
    bg, ev = [], []
    for pid, prm in p["background"]:
        prm = dict(prm)
        if background_scale != 1.0:
            prm["interval_s"] = prm["interval_s"] / max(background_scale, 0.1)
            prm["rate_per_s"] = prm["rate_per_s"] * background_scale
        bg.append((pid, BY_ID[pid].clamp_params(dict(prm, duration_s=safety.HARD_LIMITS["duration_s"]))))
    for frac, pid, prm in p["events"]:
        prm = dict(prm)
        if event_scale != 1.0:
            for k in ("attempts", "requests", "datagrams", "port_end"):
                if k in prm and k != "port_end":
                    prm[k] = prm[k] * event_scale
            if "port_end" in prm:
                prm["port_end"] = prm["port_start"] + (prm["port_end"] - prm["port_start"]) * event_scale
            prm["rate_per_s"] = prm["rate_per_s"] * event_scale
        ev.append((round(frac * dur, 1), pid, BY_ID[pid].clamp_params(dict(prm, duration_s=60))))
    bg_rate = sum(prm["rate_per_s"] for _, prm in bg)
    peak = bg_rate + max((prm["rate_per_s"] for _, _, prm in ev), default=0)
    if peak > safety.HARD_LIMITS["rate_per_s"]:
        raise ValueError(f"planned peak rate {peak:.0f}/s exceeds the {safety.HARD_LIMITS['rate_per_s']:.0f}/s limit")
    return {"intensity": intensity, "duration_s": dur, "background": bg, "events": ev,
            "planned_background_rate_per_s": round(bg_rate, 1), "planned_peak_rate_per_s": round(peak, 1)}


def describe_limits():
    """Rows for the README / GUI: intensity -> documented limits."""
    rows = []
    for name in ("Low", "Medium", "High"):
        p = plan(name)
        bg = {pid: prm for pid, prm in p["background"]}
        rows.append({
            "intensity": name, "duration_s": p["duration_s"],
            "background_rate_per_s": p["planned_background_rate_per_s"],
            "peak_rate_per_s": p["planned_peak_rate_per_s"],
            "max_concurrency": max([prm.get("concurrency", 1) for _, _, prm in p["events"]] + [1]),
            "web_request_every_s": bg["normal_web_browsing"]["interval_s"],
            "download_size_kb": bg["normal_file_transfer"]["size_kb"],
            "suspicious_events": [pid for _, pid, _ in p["events"]],
        })
    return rows


class ScenarioRunner:
    """Runs a mixed scenario; same control surface as SimulationEngine (start/stop/running/current)."""

    def __init__(self, on_log=None):
        self.on_log = on_log
        self._stop = threading.Event()
        self._thread = None
        self.engines = []
        self.current = None
        self.history = []
        self.timeline = []

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def _log(self, msg):
        line = f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}"
        if self.current is not None:
            self.current.log.append(line)
        if self.on_log:
            self.on_log(line)

    def open_sockets(self):
        return sum(e.open_sockets() for e in self.engines)

    def start(self, target, intensity="Medium", duration_s=None, lab_ports=None, authorized=False,
              background_scale=1.0, event_scale=1.0):
        if self.running:
            raise RuntimeError("a scenario is already running; stop it first")
        target = safety.validate_target(target, authorized=authorized)
        p = plan(intensity, duration_s, background_scale, event_scale)
        self._stop.clear()
        self.engines, self.timeline = [], []
        res = RunResult(run_id=datetime.datetime.now().strftime("%Y%m%d_%H%M%S_") + f"mixed_{intensity.lower()}",
                        profile_id="mixed_demo", profile_name=f"Mixed-traffic demonstration ({intensity})",
                        category="Mixed-Traffic Demonstration", ground_truth_label="mixed", ton_type="mixed",
                        target=target, params={"intensity": intensity, "duration_s": p["duration_s"],
                                               "planned_peak_rate_per_s": p["planned_peak_rate_per_s"],
                                               "background": [b[0] for b in p["background"]],
                                               "suspicious_source": (LOOPBACK_SUSPICIOUS_SOURCE
                                                                     if target.startswith("127.") else "this machine"),
                                               "events": [(t, pid) for t, pid, _ in p["events"]]},
                        limits=dict(safety.HARD_LIMITS))
        self.current = res
        t0 = time.monotonic()

        def background_track(pid, prm):
            eng = SimulationEngine(on_log=None)
            self.engines.append(eng)
            while not self._stop.is_set() and time.monotonic() - t0 < p["duration_s"]:
                left = p["duration_s"] - (time.monotonic() - t0)
                run = eng.start(BY_ID[pid], target, dict(prm, duration_s=max(5, min(prm["duration_s"], left))),
                                lab_ports=lab_ports, authorized=authorized)
                while not eng.wait(0.3):
                    if self._stop.is_set():
                        eng.stop()
                self._merge(run)

        def body():
            res.started = datetime.datetime.now().isoformat(timespec="seconds")
            res.status = "running"
            self._log(f"START mixed demo ({intensity}, {p['duration_s']:.0f} s, peak plan "
                      f"{p['planned_peak_rate_per_s']}/s) -> {target}")
            threads = [threading.Thread(target=background_track, args=b, daemon=True) for b in p["background"]]
            for t in threads:
                t.start()
            ev_engine = SimulationEngine(on_log=None)
            self.engines.append(ev_engine)
            for offset, pid, prm in p["events"]:
                while not self._stop.is_set() and time.monotonic() - t0 < offset:
                    self._stop.wait(0.2)
                if self._stop.is_set() or time.monotonic() - t0 >= p["duration_s"]:
                    break
                start_wall = datetime.datetime.now().isoformat(timespec="milliseconds")
                src = LOOPBACK_SUSPICIOUS_SOURCE if target.startswith("127.") else None
                self._log(f"  inject {pid}" + (f" from {src}" if src else ""))
                run = ev_engine.start(BY_ID[pid], target, prm, lab_ports=lab_ports, authorized=authorized,
                                      source_ip=src)
                while not ev_engine.wait(0.3):
                    if self._stop.is_set():
                        ev_engine.stop()
                self._merge(run)
                self.timeline.append({"profile": pid, "ton_type": BY_ID[pid].ton_type, "label": BY_ID[pid].label,
                                      "start": start_wall, "end": datetime.datetime.now().isoformat(timespec="milliseconds"),
                                      "status": run.status, "flows": len(run.flows)})
            while not self._stop.is_set() and time.monotonic() - t0 < p["duration_s"]:
                self._stop.wait(0.3)
            self._stop.set()
            for e in self.engines:
                e.stop()
            for t in threads:
                t.join(10)
            res.params["timeline"] = self.timeline
            res.status = "completed" if res.status == "running" else res.status
            res.ended = datetime.datetime.now().isoformat(timespec="seconds")
            s = res.stats
            self._log(f"END {res.status}: flows {len(res.flows)}, attempts {s.connection_attempts}, "
                      f"requests {s.requests}, datagrams {s.datagrams_sent}, events {len(self.timeline)}")
            self.history.append(res)

        self._thread = threading.Thread(target=body, daemon=True, name="sim-mixed")
        self._thread.start()
        return res

    def _merge(self, run):
        res = self.current
        for k in Stats.__dataclass_fields__:
            setattr(res.stats, k, getattr(res.stats, k) + getattr(run.stats, k))
        res.flows.extend(run.flows)
        if run.error:
            self._log(f"  {run.profile_id}: {run.error}")

    def live_stats(self):
        """Current totals including runs still in progress (for the GUI tiles)."""
        total = Stats()
        for k in Stats.__dataclass_fields__:
            setattr(total, k, getattr(self.current.stats, k) if self.current else 0)
        for e in self.engines:
            r = e.current
            if r is not None and r.status == "running":
                for k in Stats.__dataclass_fields__:
                    setattr(total, k, getattr(total, k) + getattr(r.stats, k))
        return total

    def stop(self):
        if self.current is not None and self.current.status == "running":
            self.current.status = "stopped"
        self._stop.set()
        for e in self.engines:
            e.stop()

    def wait(self, timeout=None):
        if self._thread:
            self._thread.join(timeout)
        return not self.running
