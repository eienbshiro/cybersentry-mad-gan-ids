"""
safety.py - target validation and hard execution limits.

Rules (cannot be relaxed from the GUI or CLI):
  * Only IPv4 literals are accepted (no host names, so nothing is resolved).
  * Loopback (127.0.0.0/8) is always allowed: traffic never leaves this PC.
  * Private lab addresses (10/8, 172.16/12, 192.168/16) are allowed only if
      - the address is on the allowlist (config/allowlist.json), and
      - the operator ticks "I am authorized to test this host" for the run.
  * Everything else (public, link-local, multicast, broadcast, reserved,
    unspecified) is rejected. There is no override.
  * Every numeric parameter is clamped to the hard limits below.
"""
import ipaddress
import json
import os

# Hard ceilings for any single run (all profiles).
HARD_LIMITS = {
    "duration_s": 120,          # wall-clock cap per run
    "connections": 600,         # TCP connection attempts per run
    "requests": 600,            # application requests per run
    "datagrams": 2000,          # UDP datagrams per run
    "rate_per_s": 60.0,         # attempts per second (all workers together)
    "concurrency": 10,          # parallel workers
    "ports": 1024,              # ports touched by one scan
    "transfer_mb": 50,          # per connection
    "total_transfer_mb": 200,   # per run
    "sources": 8,               # loopback source addresses for multi-source patterns
    "icmp_echoes": 20,
}

PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
LOOPBACK_NET = ipaddress.ip_network("127.0.0.0/8")

from .paths import ALLOWLIST_PATH as DEFAULT_ALLOWLIST_PATH  # noqa: E402


class TargetRejected(ValueError):
    pass


def load_allowlist(path=DEFAULT_ALLOWLIST_PATH):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return [str(a) for a in data.get("allowed_private_targets", [])]
    except (OSError, ValueError):
        return []


def save_allowlist(addresses, path=DEFAULT_ALLOWLIST_PATH):
    cleaned = []
    for a in addresses:
        ip = ipaddress.ip_address(a)  # raises on junk
        if not any(ip in n for n in PRIVATE_NETS):
            raise TargetRejected(f"{a} is not a private lab address; only 10/8, 172.16/12 and 192.168/16 can be allowlisted")
        if str(ip) not in cleaned:
            cleaned.append(str(ip))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"comment": "Private lab hosts you own or are authorized to test. Loopback needs no entry.",
                   "allowed_private_targets": cleaned}, f, indent=2)
    return cleaned


def classify(address):
    """'loopback' | 'private' | 'rejected:<reason>'"""
    try:
        ip = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return "rejected:not an IPv4 address (host names are not accepted)"
    if ip.version != 4:
        return "rejected:only IPv4 targets are supported"
    if ip in LOOPBACK_NET:
        return "loopback"
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved or str(ip) == "255.255.255.255":
        return "rejected:unspecified, multicast, broadcast, link-local or reserved address"
    if any(ip in n for n in PRIVATE_NETS):
        if str(ip).endswith(".0") or str(ip).endswith(".255"):
            return "rejected:network or broadcast address"
        return "private"
    return "rejected:public address (traffic to the internet is never allowed)"


def validate_target(address, authorized=False, allowlist=None):
    """Return the normalised address or raise TargetRejected with the reason."""
    kind = classify(address)
    if kind.startswith("rejected:"):
        raise TargetRejected(kind.split(":", 1)[1])
    ip = str(ipaddress.ip_address(str(address).strip()))
    if kind == "private":
        allow = load_allowlist() if allowlist is None else allowlist
        if ip not in allow:
            raise TargetRejected(f"{ip} is a private address but not on the allowlist (config/allowlist.json)")
        if not authorized:
            raise TargetRejected("tick 'I am authorized to test this host' to use a private lab target")
    return ip


def validate_port(port):
    p = int(port)
    if not 1 <= p <= 65535:
        raise ValueError(f"port {port} out of range 1-65535")
    return p


def clamp(name, value, low=0):
    """Clamp a parameter to [low, HARD_LIMITS[name]]."""
    hi = HARD_LIMITS[name]
    v = type(hi)(value)
    return max(type(hi)(low), min(v, hi))
