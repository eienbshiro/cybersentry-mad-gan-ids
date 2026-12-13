"""
device_attribution.py - source-device MAC address for an alert's source IP (2026-12-10, freeze round).

Device attribution only: it never influences a detection decision, an alert, a score or the urgency.

Where the MAC comes from
  1. Captured frames. For every captured Ethernet frame the live engine passes (source IP, source MAC)
     to observe(). A frame's source MAC identifies the device that put the frame on this network
     segment. That is the source device ONLY when the source IP is on the local network: a frame
     from an internet address arrives with the router's MAC, so public source IPs are never mapped.
  2. The Windows neighbour (ARP) table, read with "arp -a" on a background thread, as a secondary
     source for local (private) IPs that have not sent a frame we captured.

Reliability rules (anything that fails them is reported as "Unavailable", never guessed)
  * only private, non-loopback IPv4 sources are mapped (RFC 1918 and link-local);
  * broadcast, multicast and all-zero MACs are ignored;
  * an IP seen with two different MACs within STALE_S is a conflict (e.g. a changed or spoofed
    device) and is not shown until one MAC is seen alone again;
  * a MAC seen for more than GATEWAY_IP_LIMIT different source IPs is a forwarding device (router,
    gateway, bridge); its mappings are not used as device identities;
  * entries older than STALE_S are dropped (devices change IP addresses);
  * loopback capture has no Ethernet header, so loopback traffic is always "Unavailable".
  * the local adapter's own MAC is shown only for this PC's own IP addresses, labelled "(this PC)".
"""
import ipaddress
import re
import subprocess
import threading
import time

UNAVAILABLE = "Unavailable"
STALE_S = 600.0                 # a mapping older than 10 minutes is no longer trusted
GATEWAY_IP_LIMIT = 4            # one MAC for more source IPs than this = forwarding device
ARP_REFRESH_S = 60.0
_MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)


def normalise_mac(mac):
    """'AA:BB:CC:DD:EE:FF' or None for anything that cannot identify a single device."""
    m = str(mac or "").strip()
    if not _MAC_RE.match(m):
        return None
    m = m.replace("-", ":").upper()
    first = int(m[:2], 16)
    if m in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") or first & 1:      # zero, broadcast, multicast
        return None
    return m


def is_local_source(ip):
    """True for addresses whose frames carry the sending device's own MAC (private LAN, link-local)."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return a.version == 4 and (a.is_private or a.is_link_local) and not a.is_loopback and not a.is_multicast \
        and not a.is_unspecified and str(a) != "255.255.255.255"


class MacAttribution:
    def __init__(self, stale_s=STALE_S, gateway_ip_limit=GATEWAY_IP_LIMIT, clock=time.time,
                 arp_reader=None, local_macs=None):
        self.stale_s = stale_s
        self.gateway_ip_limit = gateway_ip_limit
        self._clock = clock
        self._lock = threading.Lock()
        self._ip = {}                # ip -> {mac: last_seen}
        self._mac_ips = {}           # mac -> {ip: last_seen}
        self._arp = {}               # ip -> mac (from the neighbour table)
        self._arp_stamp = 0.0
        self._arp_busy = False
        self._arp_reader = arp_reader if arp_reader is not None else read_arp_table
        self._local = {}                          # this PC's own ip -> mac
        self.set_local(local_macs or {})

    # ------------------------------------------------------------------ input
    def observe(self, src_ip, src_mac, now=None):
        """One captured frame. Cheap; safe to call from the capture thread."""
        mac = normalise_mac(src_mac)
        if mac is None or not is_local_source(src_ip):
            return
        now = self._clock() if now is None else now
        with self._lock:
            self._ip.setdefault(src_ip, {})[mac] = now
            self._mac_ips.setdefault(mac, {})[src_ip] = now

    def set_local(self, ip_to_mac):
        with self._lock:
            self._local = {ip: normalise_mac(m) for ip, m in (ip_to_mac or {}).items() if normalise_mac(m)}

    # ------------------------------------------------------------------ output
    def lookup(self, ip, now=None):
        """(mac or None, source, note). source: 'capture', 'arp', 'local' or None."""
        now = self._clock() if now is None else now
        with self._lock:
            if ip in self._local:
                return self._local[ip], "local", "this PC"
            if not is_local_source(ip):
                return None, None, "not a local-network address (a frame from it carries the router's MAC)"
            seen = {m: t for m, t in self._ip.get(ip, {}).items() if now - t <= self.stale_s}
            self._ip[ip] = seen
            if len(seen) > 1:
                return None, None, "conflicting MAC addresses seen for this IP"
            if len(seen) == 1:
                mac = next(iter(seen))
                if self._forwarding(mac, now):
                    return None, None, "MAC is shared by many IP addresses (router or gateway)"
                return mac, "capture", "seen in captured frames"
            arp = self._arp.get(ip)
        self._maybe_refresh_arp(now)
        if arp and not self._forwarding(arp, now):
            return arp, "arp", "from this PC's neighbour (ARP) table"
        return None, None, "no frame from this device was captured on the selected interface"

    def describe(self, ip, now=None):
        """Text for tables and reports: the MAC, 'MAC (this PC)', or 'Unavailable'."""
        mac, source, _ = self.lookup(ip, now)
        if mac is None:
            return UNAVAILABLE
        return f"{mac} (this PC)" if source == "local" else mac

    def _forwarding(self, mac, now):
        with_ips = [i for i, t in self._mac_ips.get(mac, {}).items() if now - t <= self.stale_s]
        return len(with_ips) > self.gateway_ip_limit

    # ------------------------------------------------------------------ ARP (background, cached)
    def _maybe_refresh_arp(self, now):
        with self._lock:
            if self._arp_busy or now - self._arp_stamp < ARP_REFRESH_S:
                return
            self._arp_busy = True
        threading.Thread(target=self._refresh_arp, daemon=True, name="cs-arp").start()

    def _refresh_arp(self):
        try:
            table = self._arp_reader() or {}
        except Exception:
            table = {}
        clean = {ip: normalise_mac(m) for ip, m in table.items() if is_local_source(ip) and normalise_mac(m)}
        # one MAC answering for many IPs in the ARP table is a forwarding device / proxy ARP: not used
        counts = {}
        for m in clean.values():
            counts[m] = counts.get(m, 0) + 1
        clean = {ip: m for ip, m in clean.items() if counts[m] <= self.gateway_ip_limit}
        with self._lock:
            self._arp = clean
            self._arp_stamp = self._clock()
            self._arp_busy = False


def read_arp_table(timeout_s=3.0):
    """{ip: mac} from 'arp -a' (Windows; local command, no network request). Dynamic entries only."""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=timeout_s,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    table = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2].lower() == "dynamic":
            table[parts[0]] = parts[1]
    return table


def local_ip_macs():
    """This PC's own {ipv4: mac} from scapy's interface table (no reload, no network request)."""
    try:
        from scapy.all import conf
        result = {}
        for iface in conf.ifaces.values():
            mac = normalise_mac(getattr(iface, "mac", ""))
            for ip in (getattr(iface, "ips", {}) or {}).get(4, []):
                if mac:
                    result[str(ip)] = mac
        return result
    except Exception:
        return {}


attribution = MacAttribution()
