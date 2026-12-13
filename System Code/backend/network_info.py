"""
network_info.py - describes the CAPTURE interface for the app headers, e.g.
"Wi-Fi: <network name>", "Ethernet", "Loopback (this PC only)", "Wi-Fi: Disconnected".

Uses only local Windows commands (netsh); no network or external API. The commands take
about 0.3-0.5 s, so they run on a background thread at most every REFRESH_S seconds and the
UI only reads the cached result (describe_interface() never blocks).

The text always describes the interface CyberSentry captures from, never just "the PC's
Wi-Fi": with Loopback selected the header says Loopback even if Wi-Fi is connected.
"""
import os
import subprocess
import threading
import time

REFRESH_S = 15.0
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _run(args):
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=5, creationflags=_NO_WINDOW,
                             encoding="utf-8", errors="replace")
        return out.stdout if out.returncode == 0 else ""
    except Exception:
        return ""


def parse_wlan_interfaces(text):
    """netsh wlan show interfaces -> {interface name: {"state": ..., "ssid": ...}}."""
    result, current = {}, None
    for raw in text.splitlines():
        if ":" not in raw:
            continue
        key, _, value = raw.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "name":
            current = value
            result[current] = {"state": "", "ssid": ""}
        elif current is not None and key == "state":
            result[current]["state"] = value.lower()
        elif current is not None and key == "ssid":       # not "BSSID"
            result[current]["ssid"] = value
    return result


def parse_interface_states(text):
    """netsh interface show interface -> {interface name: "connected"|"disconnected"|...}."""
    result = {}
    for raw in text.splitlines():
        parts = raw.split(None, 3)
        if len(parts) == 4 and parts[0].lower() in ("enabled", "disabled") and parts[1] != "-":
            result[parts[3].strip()] = parts[1].lower()
    return result


def describe(interface, wlan, states):
    """Pure function (tested): header text for the selected capture interface."""
    name = str(interface or "").strip()
    low = name.lower()
    if not name:
        return "Network: Unknown"
    if "loopback" in low:
        return "Loopback (this PC only)"
    if name in wlan:
        info = wlan[name]
        if info.get("state") == "connected":
            return f"Wi-Fi: {info['ssid']}" if info.get("ssid") else "Wi-Fi: network name unavailable"
        return "Wi-Fi: Disconnected"
    state = states.get(name)
    if state == "connected":
        return name                      # e.g. "Ethernet"
    if state in ("disconnected", "disabled"):
        return f"{name}: Disconnected"
    return f"{name} (status unknown)" if name else "Network: Unknown"


class _Cache:
    def __init__(self):
        self._lock = threading.Lock()
        self._wlan, self._states = {}, {}
        self._stamp = 0.0
        self._busy = False
        self.available = os.name == "nt"

    def _refresh(self):
        wlan = parse_wlan_interfaces(_run(["netsh", "wlan", "show", "interfaces"]))
        states = parse_interface_states(_run(["netsh", "interface", "show", "interface"]))
        with self._lock:
            self._wlan, self._states, self._stamp, self._busy = wlan, states, time.time(), False

    def snapshot(self, force=False):
        with self._lock:
            stale = force or time.time() - self._stamp > REFRESH_S
            if stale and not self._busy and self.available:
                self._busy = True
                threading.Thread(target=self._refresh, daemon=True).start()
            return self._wlan, self._states, self._stamp


_cache = _Cache()


def describe_interface(interface, force_refresh=False):
    """Non-blocking. Before the first background query completes, Wi-Fi details are unknown."""
    wlan, states, stamp = _cache.snapshot(force=force_refresh)
    if not stamp and "loopback" not in str(interface or "").lower():
        return f"{interface} (checking...)" if interface else "Network: Unknown"
    return describe(interface, wlan, states)


def header_text(interface, control_state):
    """Header line used by both apps: what is captured, and whether monitoring is on."""
    return f"{describe_interface(interface)} - {control_state}"
