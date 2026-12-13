import argparse
import socket
import time
import threading
import sys

def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

def port_scan(target, port_start, port_end, timeout, delay):
    log(f"Starting port scan on {target}:{port_start}-{port_end} "
        f"(timeout={timeout}s, delay={delay}s)")
    open_ports = []
    for port in range(port_start, port_end + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            result = s.connect_ex((target, port))
            if result == 0:
                open_ports.append(port)
                log(f"  port {port}: OPEN")
        except OSError:
            pass
        finally:
            s.close()
        if delay:
            time.sleep(delay)
    log(f"Scan complete. Open ports found: {open_ports or 'none'}")


def _one_burst_request(target, port, timeout):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((target, port))
        s.sendall(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        try:
            s.recv(512)
        except socket.timeout:
            pass
        s.close()
    except OSError:
        pass


def burst(target, port, count, concurrency, timeout):
    log(f"Starting burst: {count} requests to {target}:{port} "
        f"(concurrency={concurrency})")
    sent = 0
    threads = []

    def worker():
        _one_burst_request(target, port, timeout)

    while sent < count:
        threads = [threading.Thread(target=worker) for _ in range(min(concurrency, count - sent))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        sent += len(threads)
        if sent % 50 == 0 or sent == count:
            log(f"  sent {sent}/{count}")
    log("Burst complete.")

def bigxfer(target, port, connections, size_mb, timeout):
    payload = b"A" * (1024 * 1024)  # 1MB chunk, reused
    total_chunks = max(1, size_mb)
    log(f"Starting big-transfer pattern: {connections} connection(s), "
        f"~{size_mb}MB each, to {target}:{port}")

    for i in range(connections):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((target, port))
            header = (
                f"POST / HTTP/1.1\r\nHost: test\r\n"
                f"Content-Length: {total_chunks * len(payload)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode()
            s.sendall(header)
            for _ in range(total_chunks):
                s.sendall(payload)
            try:
                s.recv(512)
            except socket.timeout:
                pass
            s.close()
            log(f"  connection {i + 1}/{connections} sent ~{size_mb}MB")
        except OSError as e:
            log(f"  connection {i + 1}/{connections} failed: {e}")

def baseline(target, port, count, interval, timeout):
    log(f"Starting baseline traffic: {count} requests to {target}:{port}, "
        f"{interval}s apart")
    for i in range(count):
        _one_burst_request(target, port, timeout)
        log(f"  request {i + 1}/{count} sent")
        if i < count - 1:
            time.sleep(interval)
    log("Baseline traffic complete.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", required=True, help="Target IP (your own test host)")
    parser.add_argument("--pattern", required=True,
                         choices=["port_scan", "burst", "bigxfer", "baseline"])
    parser.add_argument("--port", type=int, default=49152, help="Target port for burst/bigxfer/baseline")
    parser.add_argument("--port-start", type=int, default=1, help="port_scan: start port")
    parser.add_argument("--port-end", type=int, default=1024, help="port_scan: end port")
    parser.add_argument("--count", type=int, default=200, help="burst/baseline: number of requests")
    parser.add_argument("--concurrency", type=int, default=20, help="burst: parallel requests per wave")
    parser.add_argument("--connections", type=int, default=3, help="bigxfer: number of connections")
    parser.add_argument("--size-mb", type=int, default=20, help="bigxfer: payload size per connection (MB)")
    parser.add_argument("--interval", type=float, default=2.0, help="baseline: seconds between requests")
    parser.add_argument("--timeout", type=float, default=1.0, help="socket timeout (seconds)")
    parser.add_argument("--delay", type=float, default=0.0, help="port_scan: delay between attempts (seconds)")
    args = parser.parse_args()

    log(f"Target: {args.target} | Pattern: {args.pattern}")
    log("Make sure this target is a host you own/are authorized to test.")

    if args.pattern == "port_scan":
        port_scan(args.target, args.port_start, args.port_end, args.timeout, args.delay)
    elif args.pattern == "burst":
        burst(args.target, args.port, args.count, args.concurrency, args.timeout)
    elif args.pattern == "bigxfer":
        bigxfer(args.target, args.port, args.connections, args.size_mb, args.timeout)
    elif args.pattern == "baseline":
        baseline(args.target, args.port, args.count, args.interval, args.timeout)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("Interrupted.")
        sys.exit(1)