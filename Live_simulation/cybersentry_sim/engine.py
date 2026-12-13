"""
engine.py - runs one simulation profile at a time, safely.

  * one run at a time (a second start is refused while one is active)
  * all parameters clamped to safety.HARD_LIMITS; duration hard-capped
  * shared rate limiter across all workers
  * every socket is tracked, so STOP closes them immediately
  * live counters for the GUI
  * ground truth kept separately: every connection/datagram flow the run
    creates is recorded with the profile's intended class, so CyberSentry's
    own decisions can be compared afterwards. Nothing is sent to CyberSentry.
"""
import csv
import datetime
import json
import os
import socket
import threading
import time
from dataclasses import asdict, dataclass, field

from . import safety
from .paths import LOG_DIR


class SimulationStopped(Exception):
    pass


@dataclass
class Stats:
    connection_attempts: int = 0
    successful_connections: int = 0
    failed_connections: int = 0
    refused_connections: int = 0
    timeouts: int = 0
    requests: int = 0
    datagrams_sent: int = 0
    datagrams_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    icmp_echoes: int = 0


@dataclass
class FlowRecord:
    time: str
    proto: str           # tcp / udp / icmp
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    outcome: str         # connected / refused / timeout / sent / replied ...
    label: str           # ground truth for evaluation only: "normal" or "attack-like"
    ton_type: str        # TON_IoT category the shape is modelled on


@dataclass
class RunResult:
    run_id: str
    profile_id: str
    profile_name: str
    category: str
    ground_truth_label: str
    ton_type: str
    target: str
    params: dict
    limits: dict
    started: str = ""
    ended: str = ""
    status: str = "pending"      # running / completed / stopped / limit-reached / error
    stats: Stats = field(default_factory=Stats)
    flows: list = field(default_factory=list)
    log: list = field(default_factory=list)
    error: str = ""


class RunContext:
    """Handed to a profile's run(); every network action goes through it."""

    def __init__(self, engine, result, target, lab_ports, params, profile, source_ip=None):
        self.engine = engine
        self.source_ip = source_ip       # default local address for this run's sockets (None = system choice)
        self.result = result
        self.target = target
        self.lab_ports = dict(lab_ports or {})
        self.params = params
        self.profile = profile
        self.stop_event = engine._stop
        self.t0 = time.monotonic()
        self.duration_cap = min(float(params.get("duration_s", safety.HARD_LIMITS["duration_s"])),
                                safety.HARD_LIMITS["duration_s"])
        rate = min(float(params.get("rate_per_s", safety.HARD_LIMITS["rate_per_s"])), safety.HARD_LIMITS["rate_per_s"])
        self._interval = 1.0 / rate if rate > 0 else 0.0
        self._next = time.monotonic()
        self._rate_lock = threading.Lock()
        self._lock = threading.Lock()
        self._bytes_total = 0

    # ---- control -------------------------------------------------------
    def elapsed(self):
        return time.monotonic() - self.t0

    def check(self):
        if self.stop_event.is_set():
            raise SimulationStopped("stopped by operator")
        if self.elapsed() > self.duration_cap:
            self.result.status = "limit-reached"
            raise SimulationStopped(f"duration limit {self.duration_cap:.0f} s reached")

    def sleep(self, seconds):
        end = time.monotonic() + max(0.0, seconds)
        while True:
            self.check()
            left = end - time.monotonic()
            if left <= 0:
                return
            self.stop_event.wait(min(left, 0.1))

    def pace(self):
        """Global rate limit: at most rate_per_s actions per second over all workers."""
        if not self._interval:
            self.check()
            return
        with self._rate_lock:
            now = time.monotonic()
            wait = self._next - now
            self._next = max(now, self._next) + self._interval
        if wait > 0:
            self.sleep(wait)
        self.check()

    def log(self, msg):
        self.engine._log(msg)

    # ---- counters / ground truth --------------------------------------
    def count(self, **inc):
        with self._lock:
            for k, v in inc.items():
                setattr(self.result.stats, k, getattr(self.result.stats, k) + v)
                if k in ("bytes_sent", "bytes_received"):
                    self._bytes_total += v
        if self._bytes_total > safety.HARD_LIMITS["total_transfer_mb"] * 1024 * 1024:
            self.result.status = "limit-reached"
            raise SimulationStopped("total transfer limit reached")

    def record(self, proto, src_ip, src_port, dst_ip, dst_port, outcome):
        rec = FlowRecord(datetime.datetime.now().isoformat(timespec="milliseconds"), proto, src_ip, int(src_port),
                         dst_ip, int(dst_port), outcome, self.profile.label, self.profile.ton_type)
        with self._lock:
            if len(self.result.flows) < 20000:
                self.result.flows.append(rec)

    # ---- sockets ----------------------------------------------------------
    def tcp_connect(self, port, timeout=1.0, src_ip=None, dst_ip=None):
        """Connect (counted, recorded). Returns a connected socket or None."""
        dst = dst_ip or self.target
        self.pace()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.engine._track(s)
        s.settimeout(timeout)
        try:
            s.bind((src_ip or self.source_ip or ("127.0.0.1" if dst.startswith("127.") else ""), 0))
            lip, sport = s.getsockname()
        except OSError:
            lip, sport = src_ip or "", 0
        self.count(connection_attempts=1)
        try:
            s.connect((dst, port))
        except ConnectionRefusedError:
            self.count(failed_connections=1, refused_connections=1)
            self.record("tcp", lip, sport, dst, port, "refused")
            self.close(s)
            return None
        except (socket.timeout, TimeoutError):
            self.count(failed_connections=1, timeouts=1)
            self.record("tcp", lip, sport, dst, port, "timeout")
            self.close(s)
            return None
        except OSError as exc:
            if self.stop_event.is_set():
                self.close(s)
                raise SimulationStopped("stopped by operator")
            self.count(failed_connections=1)
            refused = getattr(exc, "winerror", None) in (10061,)
            if refused:
                self.count(refused_connections=1)
            self.record("tcp", lip, sport, dst, port, "refused" if refused else f"error {exc.errno}")
            self.close(s)
            return None
        self.count(successful_connections=1)
        self.record("tcp", s.getsockname()[0], sport, dst, port, "connected")
        return s

    def send(self, s, data):
        s.sendall(data)
        self.count(bytes_sent=len(data))

    def recv_all(self, s, limit=64 * 1024 * 1024):
        got = 0
        while got < limit:
            self.check()
            try:
                chunk = s.recv(65536)
            except (socket.timeout, TimeoutError):
                break
            except OSError:
                break
            if not chunk:
                break
            got += len(chunk)
            self.count(bytes_received=len(chunk))
        return got

    def udp_socket(self, src_ip=None, timeout=0.5):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.engine._track(s)
        s.settimeout(timeout)
        s.bind((src_ip or self.source_ip or ("127.0.0.1" if self.target.startswith("127.") else ""), 0))
        return s

    def close(self, s):
        try:
            s.close()
        except OSError:
            pass
        self.engine._untrack(s)


class SimulationEngine:
    def __init__(self, on_log=None):
        self.on_log = on_log
        self._stop = threading.Event()
        self._thread = None
        self._sockets = set()
        self._sock_lock = threading.Lock()
        self.current = None
        self.history = []

    # ---------------------------------------------------------------- state
    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def _log(self, msg):
        line = f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}"
        if self.current is not None:
            self.current.log.append(line)
        if self.on_log:
            try:
                self.on_log(line)
            except Exception:
                pass

    def _track(self, s):
        with self._sock_lock:
            self._sockets.add(s)

    def _untrack(self, s):
        with self._sock_lock:
            self._sockets.discard(s)

    def open_sockets(self):
        with self._sock_lock:
            return len(self._sockets)

    # -------------------------------------------------------------- control
    def start(self, profile, target, params, lab_ports=None, authorized=False, allowlist=None, source_ip=None):
        if self.running:
            raise RuntimeError("a simulation is already running; stop it first")
        target = safety.validate_target(target, authorized=authorized, allowlist=allowlist)
        if source_ip is not None and not (target.startswith("127.") and source_ip.startswith("127.")):
            raise safety.TargetRejected("a custom source address is only allowed for loopback targets (127.x)")
        clean = profile.clamp_params(params)
        self._stop.clear()
        result = RunResult(
            run_id=datetime.datetime.now().strftime("%Y%m%d_%H%M%S_") + profile.id,
            profile_id=profile.id, profile_name=profile.name, category=profile.category,
            ground_truth_label=profile.label, ton_type=profile.ton_type, target=target,
            params=clean, limits=dict(safety.HARD_LIMITS))
        self.current = result
        ctx = RunContext(self, result, target, lab_ports, clean, profile, source_ip=source_ip)

        def body():
            result.started = datetime.datetime.now().isoformat(timespec="seconds")
            result.status = "running"
            self._log(f"START {profile.name} -> {target}  params={clean}")
            try:
                profile.run(ctx)
                if result.status == "running":
                    result.status = "completed"
            except SimulationStopped as exc:
                if result.status == "running":
                    result.status = "stopped"
                self._log(f"halted: {exc}")
            except Exception as exc:  # reported, never hidden
                result.status = "error"
                result.error = f"{type(exc).__name__}: {exc}"
                self._log(f"ERROR {result.error}")
            finally:
                self._close_all()
                result.ended = datetime.datetime.now().isoformat(timespec="seconds")
                s = result.stats
                self._log(f"END {result.status}: attempts={s.connection_attempts} ok={s.successful_connections} "
                          f"failed={s.failed_connections} requests={s.requests} datagrams={s.datagrams_sent} "
                          f"sent={s.bytes_sent}B received={s.bytes_received}B")
                self.history.append(result)

        self._thread = threading.Thread(target=body, daemon=True, name=f"sim-{profile.id}")
        self._thread.start()
        return result

    def stop(self):
        self._stop.set()
        self._close_all()

    def _close_all(self):
        with self._sock_lock:
            socks = list(self._sockets)
            self._sockets.clear()
        for s in socks:
            try:
                s.close()
            except OSError:
                pass

    def wait(self, timeout=None):
        if self._thread:
            self._thread.join(timeout)
        return not self.running


# ------------------------------------------------------------------ export
def export_run(result, folder=LOG_DIR):
    """Write <run_id>.json (everything) and <run_id>_flows.csv (ground truth)."""
    os.makedirs(folder, exist_ok=True)
    base = os.path.join(folder, result.run_id)
    doc = asdict(result)
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1)
    with open(base + "_flows.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(list(FlowRecord.__dataclass_fields__))
        for fr in result.flows:
            w.writerow(list(asdict(fr).values()))
    return base + ".json", base + "_flows.csv"
