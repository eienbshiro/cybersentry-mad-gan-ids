"""
alert_sound.py - short audible notification for new confirmed anomaly alerts.

Shared by dashboard.py and CyberSentry_single.py (each app keeps its own entry point and calls
notifier.notify(...) from its existing alert flow). Notification only: it reads alert events and
never changes detection, decisions, scores or what is shown or logged.

  * Sound: sounds/anomaly_alert.wav (local, synthesised for this project; 0.36 s two-tone chime).
  * Playback: Windows' built-in winsound (standard library), asynchronous, started from a short
    daemon thread so the Tkinter main thread, capture and inference are never waited on.
  * One sound per alert: every alert key is remembered, so the same incident never sounds twice,
    and sounds closer together than MIN_INTERVAL_S are merged into one (a burst of alerts gives
    one chime instead of overlapping ones).
  * Any playback problem (no audio device, missing file, non-Windows) is caught and printed once;
    detection carries on unaffected.
  * Setting: "alert_sound" in System Code/config/ui_settings.json (default: enabled), toggled with
    the "Alert sound" checkbox in each app's header Control box and kept across restarts.
"""
import json
import os
import threading
import time
import tkinter as tk

try:
    import winsound
except ImportError:          # not Windows: notifications become silent no-ops
    winsound = None

FRONTEND_DIR = os.path.dirname(os.path.abspath(__file__))
SOUND_PATH = os.path.join(FRONTEND_DIR, "sounds", "anomaly_alert.wav")
SETTINGS_PATH = os.path.join(os.path.dirname(FRONTEND_DIR), "config", "ui_settings.json")
SETTING_KEY = "alert_sound"
MIN_INTERVAL_S = 2.0
MAX_REMEMBERED = 5000


def _winsound_play(path):
    if winsound is None:
        raise RuntimeError("winsound is not available on this platform")
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    # SND_ASYNC returns at once; SND_NODEFAULT avoids the system "ding" if the file can't play.
    winsound.PlaySound(path, winsound.SND_FILENAME | winsound.SND_ASYNC | winsound.SND_NODEFAULT)


class AlertSound:
    def __init__(self, settings_path=SETTINGS_PATH, sound_path=SOUND_PATH, player=_winsound_play,
                 min_interval_s=MIN_INTERVAL_S):
        self.settings_path = settings_path
        self.sound_path = sound_path
        self._player = player
        self.min_interval_s = min_interval_s
        self._lock = threading.Lock()
        self._seen = {}              # alert key -> None (insertion-ordered, bounded)
        self._last_play = None
        self._warned = False
        self.requested = 0           # notifications that started playback (for verification)
        self.failures = 0
        self.enabled = self._load()

    # -- setting -------------------------------------------------------------------------------
    def _read(self):
        try:
            with open(self.settings_path, encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _load(self):
        return bool(self._read().get(SETTING_KEY, True))

    def set_enabled(self, value):
        self.enabled = bool(value)
        data = self._read()
        data[SETTING_KEY] = self.enabled
        try:
            os.makedirs(os.path.dirname(self.settings_path), exist_ok=True)
            with open(self.settings_path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
        except OSError as exc:
            print(f"[!] Alert sound setting not saved: {exc}")

    # -- events --------------------------------------------------------------------------------
    def _remember(self, key):
        """True if key is new (and remembers it)."""
        if key in self._seen:
            return False
        self._seen[key] = None
        if len(self._seen) > MAX_REMEMBERED:
            self._seen.pop(next(iter(self._seen)))
        return True

    def mark_seen(self, key):
        """Record an alert that already existed (no sound), e.g. when a page starts polling."""
        with self._lock:
            self._remember(key)

    def notify(self, key=None):
        """A new confirmed anomaly alert. key identifies the alert (None: no identity, e.g. the
        v1 pipeline). Returns True if a sound was started."""
        with self._lock:
            if key is not None and not self._remember(key):
                return False                 # this alert already notified (or pre-existing)
            if not self.enabled:
                return False
            now = time.monotonic()
            if self._last_play is not None and now - self._last_play < self.min_interval_s:
                return False                 # merged with the chime that is still playing
            self._last_play = now
            self.requested += 1
        try:
            threading.Thread(target=self._play_safely, name="alert-sound", daemon=True).start()
        except RuntimeError as exc:          # e.g. interpreter shutting down
            self._report(exc)
        return True

    def _play_safely(self):
        try:
            self._player(self.sound_path)
        except Exception as exc:             # never let a sound problem reach detection or the UI
            self._report(exc)

    def _report(self, exc):
        self.failures += 1
        if not self._warned:
            self._warned = True
            print(f"[!] Alert sound could not be played ({exc}); monitoring continues without sound.")


notifier = AlertSound()


def add_sound_toggle(box, bg, fg, select_bg, font):
    """'Alert sound' checkbox in the top-right corner of a header box (beside its title)."""
    var = tk.BooleanVar(master=box, value=notifier.enabled)
    check = tk.Checkbutton(box, text="Alert sound", variable=var, onvalue=True, offvalue=False,
                           command=lambda: notifier.set_enabled(var.get()),
                           bg=bg, fg=fg, activebackground=bg, activeforeground=fg, selectcolor=select_bg,
                           font=font, bd=0, highlightthickness=0, padx=0, pady=0, cursor="hand2")
    check.var = var
    check.place(relx=1.0, y=0, anchor="ne")
    return check
