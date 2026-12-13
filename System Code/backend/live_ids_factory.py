"""
live_ids_factory.py - chooses the live pipeline and the model for both apps.

Settings: System Code/config/live_settings.json, overridable with environment variables
  CYBERSENTRY_LIVE_PIPELINE = v2 (redesigned, default) | v1 (original, kept for comparison)
  CYBERSENTRY_MODEL         = original (default) | experimental | any key in "models"

The original model directory (System Code/model) is never modified; experimental models live in
their own directories and are only used when selected.
"""
import json
import os

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
SYSTEM_CODE = os.path.dirname(BACKEND_DIR)
SETTINGS_PATH = os.path.join(SYSTEM_CODE, "config", "live_settings.json")
DEFAULTS = {
    "pipeline": "v2",
    "model": "original",
    "models": {"original": "model", "experimental": "model_experimental/laptop_v3",
               "laptop_v1": "model_experimental/laptop_v1", "laptop_v2": "model_experimental/laptop_v2",
               "laptop_v3": "model_experimental/laptop_v3"},
    "v2": {},
}


def load_settings(path=SETTINGS_PATH):
    s = json.loads(json.dumps(DEFAULTS))
    try:
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
        s.update({k: v for k, v in user.items() if k != "models"})
        s["models"].update(user.get("models", {}))
    except (OSError, ValueError):
        pass
    s["pipeline"] = os.environ.get("CYBERSENTRY_LIVE_PIPELINE", s["pipeline"]).lower()
    s["model"] = os.environ.get("CYBERSENTRY_MODEL", s["model"])
    return s


def resolve_model(settings):
    """(label, absolute model directory). Falls back to the original model if the selection is missing."""
    label = settings["model"]
    rel = settings["models"].get(label)
    path = os.path.join(SYSTEM_CODE, rel) if rel else None
    if not path or not os.path.exists(os.path.join(path, "config.json")):
        if label != "original":
            print(f"[WARNING] model '{label}' not found ({path}); using the original model")
        label = "original"
        path = os.path.join(SYSTEM_CODE, settings["models"]["original"])
    return label, os.path.abspath(path)


def create_live_ids(interface=None, ui_callback=None, controller=None, v1_class=None, settings=None):
    """
    Build the live IDS the settings ask for.
      controller  the calling app's SnifferController (On/Pause/Off), used by v2
      v1_class    the LiveNetworkIDS class the app imported (v1 uses its own module's controller)
    """
    s = settings or load_settings()
    label, model_dir = resolve_model(s)
    if s["pipeline"] == "v1":
        if v1_class is None:
            from live_sniffer_ids import LiveNetworkIDS as v1_class
        ids = v1_class(interface=interface, ui_callback=ui_callback, model_dir=model_dir)
        ids.PIPELINE, ids.model_label = "v1", label
        return ids
    from live_engine import LiveNetworkIDSv2
    return LiveNetworkIDSv2(interface=interface, ui_callback=ui_callback, model_dir=model_dir,
                            controller=controller, settings=s.get("v2"), model_label=label)
