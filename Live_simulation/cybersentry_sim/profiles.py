"""
profiles.py - simulation profiles.

Each profile reproduces the FLOW SHAPE of a TON_IoT category, measured in
analysis/dataset_attack_profiles.json (protocol, destination port, packets,
bytes, connection outcome). CyberSentry's MAD-GAN sees only these flow
statistics, never payload content, so payloads here are inert markers.

Ground truth ("normal" / "attack-like") is stored by the simulator only.
"""
import random
import socket
import struct
import subprocess
import threading
from dataclasses import dataclass, field

from . import safety
from .engine import SimulationStopped
from .lab_server import port_is_closed

CATEGORIES = ("Normal Traffic", "Reconnaissance", "Connection-Based Attacks",
              "Traffic-Volume Attacks", "Data-Transfer Patterns", "Web-Application Attack Patterns")


@dataclass
class Param:
    name: str
    label: str
    default: float
    low: float
    high: float
    kind: str = "int"      # int / float / choice
    choices: tuple = ()
    limit_key: str = ""    # safety.HARD_LIMITS key that also caps it


@dataclass
class Profile:
    id: str
    name: str
    category: str
    label: str                  # ground truth: "normal" / "attack-like"
    ton_type: str               # TON_IoT `type` the shape is modelled on ("-" if none)
    purpose: str
    dataset_basis: str
    needs: tuple                # lab services it talks to
    params: list = field(default_factory=list)
    run_fn: object = None
    loopback_only: bool = False

    def clamp_params(self, values):
        out = {}
        for p in self.params + COMMON:
            v = values.get(p.name, p.default)
            if p.kind == "choice":
                out[p.name] = v if v in p.choices else p.default
                continue
            v = float(v)
            hi = p.high
            if p.limit_key:
                hi = min(hi, safety.HARD_LIMITS[p.limit_key])
            v = max(p.low, min(v, hi))
            out[p.name] = int(round(v)) if p.kind == "int" else round(v, 3)
        return out

    def run(self, ctx):
        if self.loopback_only and not ctx.target.startswith("127."):
            raise ValueError(f"{self.name} needs a loopback target (it uses several 127.0.0.x source addresses)")
        missing = [n for n in self.needs if n not in ctx.lab_ports]
        if missing:
            raise ValueError(f"lab services not running: {', '.join(missing)} (start the lab target first)")
        self.run_fn(ctx, ctx.params)


COMMON = [
    Param("duration_s", "Max duration (s)", 60, 5, 120, "int", limit_key="duration_s"),
    Param("rate_per_s", "Max rate (actions/s)", 20, 1, 60, "float", limit_key="rate_per_s"),
]


# ---------------------------------------------------------------- helpers
def _workers(ctx, n, tasks, fn):
    """Run fn(task) over tasks with n bounded worker threads; stop-aware."""
    it = iter(tasks)
    lock = threading.Lock()
    errors = []

    def worker():
        while not ctx.stop_event.is_set():
            with lock:
                try:
                    task = next(it)
                except StopIteration:
                    return
            try:
                fn(task)
            except SimulationStopped:
                return
            except Exception as exc:  # keep going, but report
                errors.append(exc)
                ctx.log(f"  worker error: {exc}")

    n = max(1, min(int(n), safety.HARD_LIMITS["concurrency"]))
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        while t.is_alive():
            t.join(0.2)
    ctx.check()


def _http(ctx, method, path, body=b"", src_ip=None, timeout=3.0):
    port = ctx.lab_ports["http"]
    s = ctx.tcp_connect(port, timeout=timeout, src_ip=src_ip)
    if s is None:
        return None
    try:
        head = (f"{method} {path} HTTP/1.1\r\nHost: lab-target\r\nUser-Agent: CyberSentrySim/1.0\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
        ctx.send(s, head)
        if body:
            for i in range(0, len(body), 1 << 20):
                ctx.check()
                ctx.send(s, body[i:i + (1 << 20)])
        ctx.count(requests=1)
        return ctx.recv_all(s)
    except OSError as exc:
        if ctx.stop_event.is_set():
            raise SimulationStopped("stopped by operator")
        ctx.log(f"  http error: {exc}")
        return None
    finally:
        ctx.close(s)


def _dns_query(name, qid):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(">HH", 1, 1)


def _udp_exchange(ctx, port, payload, wait_reply=True, src_ip=None, sock=None, reply_timeout=2.0):
    own = sock is None
    s = sock or ctx.udp_socket(src_ip=src_ip, timeout=reply_timeout)
    try:
        ctx.pace()
        s.sendto(payload, (ctx.target, port))
        ctx.count(datagrams_sent=1, bytes_sent=len(payload))
        outcome = "sent"
        if wait_reply:
            try:
                data, _ = s.recvfrom(65535)
                ctx.count(datagrams_received=1, bytes_received=len(data))
                outcome = "replied"
            except (socket.timeout, TimeoutError):
                outcome = "no-reply"
            except ConnectionResetError:          # ICMP port unreachable on Windows
                outcome = "port-unreachable"
        lip, lport = s.getsockname()
        ctx.record("udp", lip, lport, ctx.target, port, outcome)
        return outcome
    finally:
        if own:
            ctx.close(s)


def _closed_ports(ctx, preferred, count=1, start=60000):
    found = []
    for p in list(preferred) + list(range(start, start + 400)):
        if p in ctx.lab_ports.values():
            continue
        if port_is_closed(ctx.target, p):
            found.append(p)
            if len(found) >= count:
                break
    if not found:
        raise ValueError("no closed TCP port found on the target")
    return found


# ------------------------------------------------------------ NORMAL
def run_web_browsing(ctx, p):
    for i in range(p["requests"]):
        path = "/" if i % 3 else f"/search?q=lab+page+{i}"
        _http(ctx, "GET", path)
        ctx.log(f"  page {i + 1}/{p['requests']}")
        ctx.sleep(p["interval_s"] * random.uniform(0.7, 1.3))


def run_dns_lookups(ctx, p):
    for i in range(p["queries"]):
        _udp_exchange(ctx, ctx.lab_ports["dns"], _dns_query(f"sensor-{i % 12}.lab.local", random.randint(1, 65000)))
        ctx.count(requests=1)
        ctx.sleep(p["interval_s"] * random.uniform(0.7, 1.3))
    ctx.log(f"  {p['queries']} DNS-style lookups done")


def run_iot_telemetry(ctx, p):
    for i in range(p["messages"]):
        msg = f"temp={20 + random.random() * 5:.2f};hum={40 + random.random() * 10:.1f};seq={i}".encode()
        _udp_exchange(ctx, ctx.lab_ports["sink"], msg, wait_reply=False)
        ctx.sleep(p["interval_s"])
    ctx.log(f"  {p['messages']} one-way telemetry datagrams sent")


def run_file_transfer(ctx, p):
    for i in range(p["downloads"]):
        got = _http(ctx, "GET", f"/file?size={int(p['size_kb'] * 1024)}")
        ctx.log(f"  download {i + 1}/{p['downloads']}: {got or 0} bytes")
        ctx.sleep(p["interval_s"])


def run_long_session(ctx, p):
    s = ctx.tcp_connect(ctx.lab_ports["tcp"], timeout=5.0)
    if s is None:
        return
    try:
        end = ctx.elapsed() + p["session_s"]
        n = 0
        while ctx.elapsed() < end:
            n += 1
            ctx.send(s, f"status sensor=lab seq={n}\r\n".encode())
            ctx.count(requests=1)
            try:
                data = s.recv(64)
                ctx.count(bytes_received=len(data))
            except (socket.timeout, TimeoutError):
                pass
            ctx.sleep(p["interval_s"])
        ctx.log(f"  session closed after {n} messages")
    finally:
        ctx.close(s)


def run_ping(ctx, p):
    n = min(int(p["echoes"]), safety.HARD_LIMITS["icmp_echoes"])
    for i in range(n):
        ctx.pace()
        src = ["-S", ctx.source_ip] if getattr(ctx, "source_ip", None) else []
        r = subprocess.run(["ping", "-n", "1", "-w", "1000"] + src + [ctx.target], capture_output=True, text=True,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        ok = "TTL=" in r.stdout.upper()
        ctx.count(icmp_echoes=1, requests=1)
        ctx.record("icmp", "", 8, ctx.target, 0, "replied" if ok else "no-reply")
        ctx.sleep(p["interval_s"])
    ctx.log(f"  {n} ICMP echo requests sent")


# ------------------------------------------------------------ RECON
def run_tcp_scan(ctx, p):
    lo, hi = int(p["port_start"]), int(p["port_end"])
    if hi < lo:
        lo, hi = hi, lo
    hi = min(hi, lo + safety.HARD_LIMITS["ports"] - 1)
    open_ports = []

    def probe(port):
        s = ctx.tcp_connect(port, timeout=p["timeout_s"])
        if s is not None:
            open_ports.append(port)
            ctx.close(s)
    _workers(ctx, p["concurrency"], range(lo, hi + 1), probe)
    ctx.log(f"  scanned {lo}-{hi}: open {sorted(open_ports) or 'none'}")


def run_udp_probe(ctx, p):
    lo, hi = int(p["port_start"]), int(p["port_end"])
    if hi < lo:
        lo, hi = hi, lo
    hi = min(hi, lo + safety.HARD_LIMITS["ports"] - 1)
    for port in range(lo, hi + 1):
        _udp_exchange(ctx, port, b"", wait_reply=True, reply_timeout=0.5)
    ctx.log(f"  probed UDP {lo}-{hi}")


# ------------------------------------------------------------ CONNECTION
def run_refused_flood(ctx, p):
    ports = _closed_ports(ctx, [], count=int(p["ports"]))
    seq = [ports[i % len(ports)] for i in range(int(p["attempts"]))]
    _workers(ctx, p["concurrency"], seq, lambda port: ctx.tcp_connect(port, timeout=1.0))
    ctx.log(f"  {len(seq)} attempts against {len(ports)} closed ports ({ports[0]}..)")


def run_backdoor_callback(ctx, p):
    port = _closed_ports(ctx, [8080, 4444], count=1)[0]
    ctx.log(f"  callback port {port} (closed on target, as in TON backdoor records)")
    for i in range(int(p["attempts"])):
        s = ctx.tcp_connect(port, timeout=1.0)
        if s is not None:
            ctx.close(s)
        ctx.sleep(p["interval_s"])


def run_password_guessing(ctx, p):
    service = p["service"]
    for i in range(int(p["attempts"])):
        guess = f"wrong-guess-{i:04d}"  # dummy value; the lab service has no accounts at all
        if service == "ftp":
            s = ctx.tcp_connect(ctx.lab_ports["ftp"], timeout=3.0)
            if s is None:
                continue
            try:
                ctx.recv_line = s.recv(256)
                for line in (b"USER labuser\r\n", f"PASS {guess}\r\n".encode(), b"QUIT\r\n"):
                    ctx.send(s, line)
                    ctx.count(bytes_received=len(s.recv(256)))
                ctx.count(requests=1)
            except OSError:
                pass
            finally:
                ctx.close(s)
        else:
            _http(ctx, "POST", "/login", f"username=labuser&password={guess}".encode())
    ctx.log(f"  {int(p['attempts'])} failed login attempts against the lab {service} service")


# ------------------------------------------------------------ VOLUME
def run_http_flood(ctx, p):
    _workers(ctx, p["concurrency"], range(int(p["requests"])), lambda i: _http(ctx, "GET", "/", timeout=2.0))
    ctx.log(f"  {int(p['requests'])} HTTP requests")


def run_ddos_multi(ctx, p):
    sources = [f"127.0.0.{2 + i}" for i in range(int(p["sources"]))]
    tasks = [(src, j) for j in range(int(p["requests_per_source"])) for src in sources]

    def one(task):
        src, j = task
        if j % 4 == 3:   # about a quarter DNS-style UDP, like TON ddos (26% udp/53)
            _udp_exchange(ctx, ctx.lab_ports["dns"], _dns_query(f"target{j}.lab.local", j + 1), src_ip=src)
            ctx.count(requests=1)
        else:
            _http(ctx, "GET", "/", src_ip=src, timeout=2.0)
    _workers(ctx, p["concurrency"], tasks, one)
    ctx.log(f"  {len(tasks)} requests from {len(sources)} loopback sources ({sources[0]}..{sources[-1]})")


def run_udp_flood(ctx, p):
    for i in range(int(p["datagrams"])):
        _udp_exchange(ctx, ctx.lab_ports["dns"], _dns_query(f"q{i}.lab.local", (i % 65000) + 1), wait_reply=False)
    ctx.log(f"  {int(p['datagrams'])} DNS-style datagrams")


# ------------------------------------------------------------ TRANSFER
def run_large_upload(ctx, p):
    size = int(p["size_mb"] * 1024 * 1024)
    body = b"A" * size
    for i in range(int(p["connections"])):
        _http(ctx, "POST", "/upload", body, timeout=10.0)
        ctx.log(f"  upload {i + 1}/{int(p['connections'])}: {p['size_mb']} MB")


# ------------------------------------------------------------ WEB APP
def run_injection(ctx, p):
    for i in range(int(p["requests"])):
        marker = f"CSIM-INJECTION-TEST-{i:04d}-" + "x" * random.randint(60, 220)  # inert test marker
        _http(ctx, "GET", f"/search?q={marker}")
        ctx.sleep(p["interval_s"])
    ctx.log(f"  {int(p['requests'])} requests with inert injection-test markers")


def run_xss(ctx, p):
    for i in range(int(p["requests"])):
        if i % 2:   # TON xss: over half are bare connection openings with no request
            s = ctx.tcp_connect(ctx.lab_ports["http"], timeout=1.0)
            if s is not None:
                ctx.close(s)
        else:
            marker = f"CSIM-XSS-TEST-{i:04d}-" + "y" * random.randint(400, 1200)  # inert test marker
            _http(ctx, "GET", f"/search?q={marker}")
        ctx.sleep(p["interval_s"])
    ctx.log(f"  {int(p['requests'])} XSS-pattern requests (inert markers)")


PROFILES = [
    # --- Normal Traffic -------------------------------------------------------
    Profile("normal_web_browsing", "Web browsing (periodic HTTP)", "Normal Traffic", "normal", "normal",
            "Ordinary page requests at human-like intervals.",
            "Benign HTTP; refines the original 'baseline' pattern. TON normal has 1.5% HTTP.",
            ("http",), [Param("requests", "Page requests", 20, 1, 200, limit_key="requests"),
                        Param("interval_s", "Interval (s)", 2.0, 0.5, 30, "float")], run_web_browsing),
    Profile("normal_dns_lookups", "DNS-style lookups (UDP)", "Normal Traffic", "normal", "normal",
            "Name lookups answered by the lab resolver.",
            "TON normal is 58% DNS, 63% UDP, median 2 packets.",
            ("dns",), [Param("queries", "Lookups", 30, 1, 300, limit_key="requests"),
                       Param("interval_s", "Interval (s)", 1.0, 0.2, 30, "float")], run_dns_lookups),
    Profile("normal_iot_telemetry", "IoT telemetry (one-way UDP)", "Normal Traffic", "normal", "normal",
            "Small sensor readings sent without replies, the closest match to TON normal records.",
            "TON normal: 77% of flows have no reply, median 0 payload bytes, mostly UDP.",
            ("sink",), [Param("messages", "Messages", 60, 1, 600, limit_key="datagrams"),
                        Param("interval_s", "Interval (s)", 1.0, 0.2, 30, "float")], run_iot_telemetry),
    Profile("normal_file_transfer", "Ordinary file downloads", "Normal Traffic", "normal", "normal",
            "Small and larger everyday downloads over HTTP.",
            "Benign transfers of different sizes; TON normal p90 dst_bytes is 212 B, so large ones are rare there.",
            ("http",), [Param("downloads", "Downloads", 3, 1, 50, limit_key="requests"),
                        Param("size_kb", "Size per download (KB)", 512, 16, 51200, "int"),
                        Param("interval_s", "Interval (s)", 2.0, 0.5, 30, "float")], run_file_transfer),
    Profile("normal_long_session", "Long-lived session", "Normal Traffic", "normal", "normal",
            "One TCP session sending small status messages, like an IoT controller link.",
            "Varies connection duration (TON normal p90 duration 0.35 s; long sessions exist in the tail).",
            ("tcp",), [Param("session_s", "Session length (s)", 30, 5, 110, "int"),
                       Param("interval_s", "Message interval (s)", 2.0, 0.5, 20, "float")], run_long_session),
    Profile("normal_ping", "ICMP echo (ping)", "Normal Traffic", "normal", "normal",
            "Reachability check with the system ping tool.",
            "TON normal contains ICMP (0.2%); the deployed model flags all ICMP records in the test split.",
            (), [Param("echoes", "Echo requests", 4, 1, 20, limit_key="icmp_echoes"),
                 Param("interval_s", "Interval (s)", 1.0, 0.5, 10, "float")], run_ping),
    # --- Reconnaissance -----------------------------------------------------
    Profile("tcp_port_scan", "TCP port scan", "Reconnaissance", "attack-like", "scanning",
            "Connection probes across a port range; refines the original 'port_scan'.",
            "TON scanning: 97% TCP, 999 distinct ports, 77% single-packet probes (S0), 20% refused (REJ).",
            (), [Param("port_start", "First port", 1, 1, 65535), Param("port_end", "Last port", 200, 1, 65535),
                 Param("concurrency", "Parallel probes", 4, 1, 10, limit_key="concurrency"),
                 Param("timeout_s", "Probe timeout (s)", 0.5, 0.2, 3, "float")], run_tcp_scan),
    Profile("udp_port_probe", "UDP port probe", "Reconnaissance", "attack-like", "scanning",
            "Empty datagrams to a port range; closed ports answer with ICMP unreachable.",
            "TON scanning includes 2.9% UDP probes.",
            (), [Param("port_start", "First port", 20, 1, 65535), Param("port_end", "Last port", 120, 1, 65535)],
            run_udp_probe),
    # --- Connection-based ----------------------------------------------------
    Profile("dos_refused_flood", "Refused-connection flood (DoS-like)", "Connection-Based Attacks", "attack-like",
            "dos", "Rapid connection attempts to closed ports, rate-limited.",
            "TON dos: 93% TCP, 83% refused (REJ), 90 target ports, median 1 packet each way.",
            (), [Param("attempts", "Attempts", 200, 10, 600, limit_key="connections"),
                 Param("ports", "Closed ports used", 20, 1, 90),
                 Param("concurrency", "Parallel workers", 5, 1, 10, limit_key="concurrency")], run_refused_flood),
    Profile("backdoor_callback", "Backdoor-style callback attempts", "Connection-Based Attacks", "attack-like",
            "backdoor", "Repeated beacon-like connection attempts to a closed service port.",
            "TON backdoor: 99% refused TCP to 8080/80, 1 packet each way, from 3 sources.",
            (), [Param("attempts", "Attempts", 60, 5, 600, limit_key="connections"),
                 Param("interval_s", "Interval (s)", 0.5, 0.1, 10, "float")], run_backdoor_callback),
    Profile("password_guessing", "Repeated login failures (password-guessing pattern)", "Connection-Based Attacks",
            "attack-like", "password",
            "Many failed logins with dummy values against the lab service, which has no accounts.",
            "TON password: HTTP 69% / FTP 5%, ports 80/21, median 5 packets each way, 155 B up / 651 B down.",
            ("http", "ftp"), [Param("attempts", "Login attempts", 40, 5, 600, limit_key="requests"),
                              Param("service", "Service", "http", 0, 0, "choice", ("http", "ftp"))],
            run_password_guessing),
    # --- Traffic volume ------------------------------------------------------
    Profile("http_request_flood", "HTTP request flood", "Traffic-Volume Attacks", "attack-like", "ddos",
            "High-frequency short HTTP requests; refines the original 'burst'.",
            "TON ddos: 74% TCP to 80/443, median 2 packets, short connections.",
            ("http",), [Param("requests", "Requests", 300, 10, 600, limit_key="requests"),
                        Param("concurrency", "Parallel workers", 8, 1, 10, limit_key="concurrency")],
            run_http_flood),
    Profile("ddos_multi_source", "Multi-source flood (lab DDoS)", "Traffic-Volume Attacks", "attack-like", "ddos",
            "HTTP and DNS-style requests from several loopback source addresses on this PC only.",
            "TON ddos: 4 source IPs, 74% TCP/80-443, 26% UDP/53 DNS.",
            ("http", "dns"), [Param("sources", "Source addresses", 4, 2, 8, limit_key="sources"),
                              Param("requests_per_source", "Requests per source", 60, 5, 150),
                              Param("concurrency", "Parallel workers", 8, 1, 10, limit_key="concurrency")],
            run_ddos_multi, loopback_only=True),
    Profile("udp_dns_flood", "DNS-style UDP flood", "Traffic-Volume Attacks", "attack-like", "ddos",
            "Burst of DNS-format queries, each from a new port, without waiting for replies.",
            "TON ddos/dos UDP part: DNS to port 53 (26% of ddos, 7% of dos).",
            ("dns",), [Param("datagrams", "Datagrams", 500, 10, 2000, limit_key="datagrams")], run_udp_flood),
    # --- Data transfer -------------------------------------------------------
    Profile("large_upload", "Large outbound transfer", "Data-Transfer Patterns", "attack-like", "-",
            "Bulk upload (exfiltration-like volume); refines the original 'bigxfer'.",
            "No TON category: tests volume anomalies (TON normal p90 src_bytes is 130 B).",
            ("http",), [Param("connections", "Connections", 2, 1, 5),
                        Param("size_mb", "Size per connection (MB)", 10, 1, 50, "int", limit_key="transfer_mb")],
            run_large_upload),
    # --- Web application -----------------------------------------------------
    Profile("injection_pattern", "Injection-pattern web requests", "Web-Application Attack Patterns",
            "attack-like", "injection",
            "Requests carrying inert test markers in parameters, with page-sized responses.",
            "TON injection: 96% HTTP/80, median 5 pkts up / 6 down, 256 B up / 2.1 KB down.",
            ("http",), [Param("requests", "Requests", 40, 5, 600, limit_key="requests"),
                        Param("interval_s", "Interval (s)", 0.3, 0.05, 10, "float")], run_injection),
    Profile("xss_pattern", "XSS-pattern web requests", "Web-Application Attack Patterns", "attack-like", "xss",
            "Long-parameter requests with inert markers, alternating with bare connection openings.",
            "TON xss: 93% to port 80, 56% single-packet openings, long requests in the tail.",
            ("http",), [Param("requests", "Requests", 40, 5, 600, limit_key="requests"),
                        Param("interval_s", "Interval (s)", 0.3, 0.05, 10, "float")], run_xss),
]

BY_ID = {p.id: p for p in PROFILES}

# Original script pattern names -> refined profiles
LEGACY = {"port_scan": "tcp_port_scan", "burst": "http_request_flood",
          "bigxfer": "large_upload", "baseline": "normal_web_browsing"}

NOT_IMPLEMENTED = {
    "ransomware": "TON records are single mid-session SMB (port 445) packets; the attack itself is file "
                  "encryption on the victim host. Reproducing it means talking to the Windows SMB service or "
                  "touching files, and a 1-packet SMB fragment cannot be generated with ordinary sockets.",
    "mitm": "Requires ARP/DNS spoofing to intercept other hosts' traffic. That attacks the network itself, needs "
            "a second victim host and raw-packet tools, and cannot be done safely on a shared network.",
}
