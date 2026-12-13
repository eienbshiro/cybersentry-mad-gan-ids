"""
lab_server.py - local lab target services for the simulator.

Run on the machine being "attacked" (by default this PC, on 127.0.0.1).
Every service is inert: nothing is executed, stored or authenticated.

  http   web site: GET /          ~2 KB page
                   GET /search?q= ~2 KB result page (query is never interpreted)
                   GET /file?size=N  N bytes of filler (capped)
                   POST /login    always 401 (no account exists)
                   POST /upload   body read and discarded
  ftp    FTP-style login dialogue: USER -> 331, PASS -> 530 (always fails)
  dns    UDP: answers DNS-format queries with NXDOMAIN, other datagrams with a short echo
  sink   UDP: absorbs datagrams silently (one-way telemetry)
  tcp    TCP session sink: reads lines, answers "ACK <n>"

Preferred ports are the TON_IoT ones (80, 21, 53) because port numbers are
model features; if one is in use the next fallback is used and reported.
"""
import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_BODY_BYTES = 60 * 1024 * 1024

PORT_PLAN = {
    "http": (80, 18080, 28080),
    "ftp": (21, 18021, 28021),
    "dns": (53, 18053, 28053),
    "sink": (18054, 28054),
    "tcp": (18090, 28090),
}
PAGE = (b"<html><head><title>CyberSentry lab target</title></head><body>"
        + b"<p>Lab page used for controlled CyberSentry tests.</p>" * 34 + b"</body></html>")


class _Http(BaseHTTPRequestHandler):
    server_version = "CyberSentryLab/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # quiet
        pass

    def _send(self, code, body, ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/file":
            try:
                size = int(parse_qs(u.query).get("size", ["262144"])[0])
            except ValueError:
                size = 262144
            size = max(0, min(size, MAX_FILE_BYTES))
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Connection", "close")
            self.end_headers()
            chunk = b"\0" * 65536
            left = size
            while left > 0:
                n = min(left, len(chunk))
                self.wfile.write(chunk[:n])
                left -= n
            self.close_connection = True
        elif u.path == "/search":
            self._send(200, PAGE)
        else:
            self._send(200, PAGE)

    def do_POST(self):
        length = min(int(self.headers.get("Content-Length", "0") or 0), MAX_BODY_BYTES)
        left = length
        while left > 0:
            got = self.rfile.read(min(left, 65536))
            if not got:
                break
            left -= len(got)
        if self.path.startswith("/login"):
            self._send(401, b"<html><body><h1>401</h1><p>Login failed: no such lab account.</p>"
                            + b"<p>CyberSentry lab target.</p>" * 14 + b"</body></html>")
        else:
            self._send(200, b"<html><body>stored: nothing (lab sink)</body></html>")


class _Ftp(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        try:
            self._dialogue()
        except OSError:   # client closed or aborted the session
            return

    def _dialogue(self):
        self.wfile.write(b"220 CyberSentry lab FTP-style service (no files, no accounts)\r\n")
        for _ in range(20):
            line = self.rfile.readline(512)
            if not line:
                return
            cmd = line.strip().split(b" ")[0].upper()
            if cmd == b"USER":
                self.wfile.write(b"331 Password required\r\n")
            elif cmd == b"PASS":
                self.wfile.write(b"530 Login incorrect\r\n")
            elif cmd == b"QUIT":
                self.wfile.write(b"221 Goodbye\r\n")
                return
            else:
                self.wfile.write(b"502 Command not implemented\r\n")


class _TcpSink(socketserver.StreamRequestHandler):
    timeout = 130

    def handle(self):
        n = 0
        try:
            while True:
                line = self.rfile.readline(4096)
                if not line:
                    return
                n += 1
                self.wfile.write(b"ACK %d\r\n" % n)
        except OSError:   # client closed or aborted the session
            return


class _ThreadingTCP(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False  # on Windows SO_REUSEADDR could bind on top of another program's port


class _HttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def _dns_reply(data):
    """Minimal NXDOMAIN response echoing the question, or None if not DNS-shaped."""
    if len(data) < 12:
        return None
    flags = int.from_bytes(data[2:4], "big")
    if flags & 0x8000:  # already a response
        return None
    qd = int.from_bytes(data[4:6], "big")
    if qd != 1:
        return None
    header = data[0:2] + b"\x81\x83" + b"\x00\x01\x00\x00\x00\x00\x00\x00"
    return header + data[12:]


class _UdpLoop(threading.Thread):
    def __init__(self, sock, respond):
        super().__init__(daemon=True)
        self.sock, self.respond, self.stop_ev = sock, respond, threading.Event()
        self.sock.settimeout(0.5)
        # Windows reports an ICMP "port unreachable" for an earlier reply as an error on the NEXT
        # recvfrom; that must not stop the service (clients that don't wait for replies cause it).
        if hasattr(socket, "SIO_UDP_CONNRESET"):
            try:
                self.sock.ioctl(socket.SIO_UDP_CONNRESET, False)
            except OSError:
                pass

    def run(self):
        while not self.stop_ev.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue
            except OSError:
                if self.stop_ev.is_set():
                    return
                continue
            if self.respond:
                reply = _dns_reply(data) or (b"lab-echo " + data[:32])
                try:
                    self.sock.sendto(reply, addr)
                except OSError:
                    pass


class LabServer:
    def __init__(self, bind_ip="127.0.0.1", log=print):
        self.bind_ip = bind_ip
        self.log = log
        self.ports = {}
        self._servers = []
        self._udp = []

    def _first_free(self, name, make):
        last = None
        for port in PORT_PLAN[name]:
            try:
                obj = make(port)
                if port != PORT_PLAN[name][0]:
                    self.log(f"[lab] {name}: preferred port {PORT_PLAN[name][0]} unavailable, using {port}")
                self.ports[name] = port
                return obj
            except OSError as exc:
                last = exc
        raise OSError(f"no free port for {name}: {last}")

    def start(self):
        if self._servers:
            return self.ports
        http = self._first_free("http", lambda p: _HttpServer((self.bind_ip, p), _Http))
        ftp = self._first_free("ftp", lambda p: _ThreadingTCP((self.bind_ip, p), _Ftp))
        tcp = self._first_free("tcp", lambda p: _ThreadingTCP((self.bind_ip, p), _TcpSink))
        for srv in (http, ftp, tcp):
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.3}, daemon=True).start()
            self._servers.append(srv)

        def udp(p):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind((self.bind_ip, p))
            except OSError:
                s.close()
                raise
            return s
        for name, respond in (("dns", True), ("sink", False)):
            loop = _UdpLoop(self._first_free(name, udp), respond)
            loop.start()
            self._udp.append(loop)
        self.log(f"[lab] services on {self.bind_ip}: " + ", ".join(f"{k}={v}" for k, v in self.ports.items()))
        return dict(self.ports)

    def stop(self):
        for srv in self._servers:
            srv.shutdown()
            srv.server_close()
        for loop in self._udp:
            loop.stop_ev.set()
            loop.sock.close()
        self._servers, self._udp = [], []
        if self.ports:
            self.log("[lab] services stopped")
        self.ports = {}

    @property
    def running(self):
        return bool(self._servers)


def port_is_closed(ip, port, timeout=0.5):
    """True if a TCP connection to ip:port is refused (used by 'refused' profiles)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) != 0
    finally:
        s.close()
