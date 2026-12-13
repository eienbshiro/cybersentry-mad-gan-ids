"""
device_info.py - identification of THIS computer and its SELECTED capture interface
(panel recommendation 4, 2026-12-10).

What it reports, all from this PC only:
  * device name: the local host name (socket.gethostname())
  * for the selected interface: description, IPv4 address, MAC address and connection state, read from
    scapy's interface table (the same table CyberSentry uses to list capture interfaces; no extra
    dependency, no network request)

What it does NOT do: it does not discover or name other devices on the network. CyberSentry monitors
the selected interface of this computer; on a switched or routed network other devices' MAC addresses
are usually not visible at all, and remote traffic arrives with the router's MAC. Network-wide device
inventory would need gateway, router or managed-switch access (future work).

Optional reverse-DNS names for remote IP addresses (resolve_hostname) are looked up only when the user
asks, on a background thread, cached, and always labelled "DNS name (unverified)": a DNS name is not a
verified device identity.

All functions are non-blocking for the UI: interface details are refreshed on a background thread at
most every REFRESH_S seconds and callers read the cached result.
"""
import ipaddress
import socket
import threading
import time

REFRESH_S = 30.0
UNAVAILABLE = "Unavailable"


def local_hostname():
    try:
        name = socket.gethostname()
        return name or UNAVAILABLE
    except OSError:
        return UNAVAILABLE


def format_mac(mac, is_loopback=False):
    """'AA:BB:CC:DD:EE:FF', or a clear fallback. Never invents a value."""
    if is_loopback:
        return "Not applicable (loopback adapter)"
    raw = str(mac or "").strip().replace("-", ":").lower()
    parts = raw.split(":")
    if len(parts) != 6 or not all(len(p) == 2 and all(c in "0123456789abcdef" for c in p) for p in parts):
        return UNAVAILABLE
    if raw in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return UNAVAILABLE
    return raw.upper()


def pick_ipv4(addresses, is_loopback=False):
    """Best IPv4 for display; link-local (169.254.x.x, no network address assigned) is labelled as such."""
    usable, link_local = [], []
    for a in addresses or []:
        try:
            ip = ipaddress.ip_address(str(a))
        except ValueError:
            continue
        if ip.version != 4:
            continue
        if ip.is_link_local:
            link_local.append(str(ip))
        elif ip.is_loopback and not is_loopback:
            continue
        else:
            usable.append(str(ip))
    if usable:
        return usable[0]
    if link_local:
        return f"{link_local[0]} (link-local: no network address assigned)"
    return UNAVAILABLE


def status_from_flags(flags, has_usable_ip):
    text = str(flags or "").upper()
    if "LOOPBACK" in text:
        return "Loopback (this PC only)"
    if "DISCONNECTED" in text or not has_usable_ip:
        return "Disconnected"
    if "UP" in text or "RUNNING" in text or "OK" in text:
        return "Connected"
    return "Unknown"


def _scapy_interface(name):
    from scapy.all import conf                       # already loaded by the apps' interface list
    for iface in conf.ifaces.values():
        if getattr(iface, "name", None) == name:
            return iface
    return None


def describe_interface(name):
    """Pure-ish lookup (may take a few ms): details of the interface with this exact name."""
    info = {"interface": str(name or UNAVAILABLE), "description": UNAVAILABLE, "ipv4": UNAVAILABLE,
            "mac": UNAVAILABLE, "status": "Unknown"}
    try:
        iface = _scapy_interface(name)
    except Exception:
        iface = None
    if iface is None:
        info["status"] = "Not found"
        return info
    flags = str(getattr(iface, "flags", ""))
    is_loop = "loopback" in flags.lower() or "loopback" in str(name).lower()
    ips = (getattr(iface, "ips", {}) or {}).get(4, []) or ([iface.ip] if getattr(iface, "ip", None) else [])
    ipv4 = pick_ipv4(ips, is_loop)
    info.update({"description": str(getattr(iface, "description", "") or UNAVAILABLE),
                 "ipv4": ipv4, "mac": format_mac(getattr(iface, "mac", ""), is_loop),
                 "status": status_from_flags(flags, ipv4 != UNAVAILABLE and "link-local" not in ipv4)})
    return info


def _netsh_state(name):
    """'Connected' / 'Disconnected' from network_info's cached Windows query, or None if unknown."""
    try:
        from network_info import _cache as net_cache
        wlan, states, stamp = net_cache.snapshot()
    except Exception:
        return None
    if not stamp:
        return None
    if name in wlan:
        return "Connected" if wlan[name].get("state") == "connected" else "Disconnected"
    state = states.get(name)
    if state == "connected":
        return "Connected"
    if state in ("disconnected", "disabled"):
        return "Disconnected"
    return None


class _DeviceCache:
    def __init__(self):
        self._lock = threading.Lock()
        self._data = {}            # interface name -> (info, stamp)
        self._busy = set()

    def _refresh(self, name):
        # scapy's interface table is NOT reloaded here (a reload could race with a running capture);
        # the connected/disconnected state comes from network_info's cached netsh query instead.
        try:
            info = describe_interface(name)
            live = _netsh_state(name)
            if live and "loopback" not in info["status"].lower():
                info["status"] = live
        except Exception:
            info = {"interface": name, "description": UNAVAILABLE, "ipv4": UNAVAILABLE, "mac": UNAVAILABLE,
                    "status": "Unknown"}
        with self._lock:
            self._data[name] = (info, time.time())
            self._busy.discard(name)

    def get(self, name, force=False):
        """Cached details for this interface; a refresh runs in the background when stale. Before the
        first lookup for a newly selected interface, values say 'Checking...' (never an old interface's)."""
        with self._lock:
            info, stamp = self._data.get(name, (None, 0.0))
            if (force or info is None or time.time() - stamp > REFRESH_S) and name not in self._busy:
                self._busy.add(name)
                threading.Thread(target=self._refresh, args=(name,), daemon=True, name="cs-device-info").start()
        if info is None:
            return {"interface": str(name), "description": "Checking...", "ipv4": "Checking...",
                    "mac": "Checking...", "status": "Checking..."}
        return dict(info)


_cache = _DeviceCache()


def device_summary(interface, monitoring_state, force=False):
    """Ordered [(label, value)] for the dashboard panel and the reports."""
    i = _cache.get(interface, force=force)
    return [("Device name", local_hostname()),
            ("Network interface", f"{i['interface']}"),
            ("Local IP address", i["ipv4"]),
            ("MAC address (this adapter)", i["mac"]),
            ("Interface status", i["status"]),
            ("Monitoring status", str(monitoring_state))]


# ---------------------------------------------------------------- optional reverse DNS (on request only)
_dns_lock = threading.Lock()
_dns_cache = {}


def resolve_hostname(ip, callback=None, timeout_s=3.0):
    """Cached reverse-DNS name for an IP, or None while unknown. Starts a lookup in the background on the
    first call and calls callback(ip, name_or_message) when done. Private/loopback addresses are looked
    up too (often answered locally); failures return 'No DNS name'."""
    with _dns_lock:
        if ip in _dns_cache:
            return _dns_cache[ip]
        _dns_cache[ip] = None

    def work():
        result = {"name": "No DNS name"}

        def lookup():
            try:
                result["name"] = socket.gethostbyaddr(str(ip))[0]
            except (OSError, UnicodeError):
                result["name"] = "No DNS name"
        t = threading.Thread(target=lookup, daemon=True)
        t.start()
        t.join(timeout_s)
        name = result["name"] if not t.is_alive() else "No DNS name (lookup timed out)"
        with _dns_lock:
            _dns_cache[ip] = name
        if callback is not None:
            try:
                callback(ip, name)
            except Exception:
                pass
    threading.Thread(target=work, daemon=True, name="cs-reverse-dns").start()
    return None
