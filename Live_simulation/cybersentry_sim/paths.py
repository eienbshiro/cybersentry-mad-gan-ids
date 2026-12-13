"""Writable locations, both when run from source and as the packaged .exe."""
import os
import sys


def app_dir():
    if getattr(sys, "frozen", False):          # PyInstaller .exe: folder of the executable
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # Live_simulation/


def resource_dir():
    """Read-only bundled files (icon)."""
    return getattr(sys, "_MEIPASS", app_dir())


APP_DIR = app_dir()
CONFIG_DIR = os.path.join(APP_DIR, "config")
LOG_DIR = os.path.join(APP_DIR, "logs")
ALLOWLIST_PATH = os.path.join(CONFIG_DIR, "allowlist.json")
SETTINGS_PATH = os.path.join(CONFIG_DIR, "settings.json")
ICON_PATH = os.path.join(resource_dir(), "assets", "cybersentry_sim.ico")
