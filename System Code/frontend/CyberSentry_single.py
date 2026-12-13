import os
import re
import sys
import queue
import datetime
import threading
from collections import deque
from xml.sax.saxutils import escape

import tkinter as tk
from tkinter import font, filedialog, messagebox
from pathlib import Path

from PIL import Image, ImageTk

try:
    from scapy.all import (
        sniff,
        IP,
        TCP,
        UDP,
        get_if_list,
        get_working_if,
        conf
    )

    SCAPY_AVAILABLE = True

except ImportError:

    SCAPY_AVAILABLE = False

    print(
        "[!] Warning: Scapy is not installed. "
        "Run 'pip install scapy' to enable live capture."
    )

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import (
        SimpleDocTemplate,
        Paragraph,
        Spacer
    )
    from reportlab.lib.styles import (
        getSampleStyleSheet,
        ParagraphStyle
    )

    REPORTLAB_AVAILABLE = True

except ImportError:

    REPORTLAB_AVAILABLE = False

    print(
        "[!] Warning: ReportLab is not installed. "
        "PDF export will be unavailable."
    )

def _first_result_value(result, keys):

    if not isinstance(result, dict):
        return None

    for key in keys:

        value = result.get(key)

        if value is not None and str(value).strip():
            return str(value).strip()

    return None


def build_anomaly_details(result, pkt_entry=None, dr_score=None):

    anomaly_name = _first_result_value(
        result,
        (
            "anomaly_name",
            "attack_type",
            "attack_name",
            "anomaly_type",
            "label",
            "class_name",
            "prediction_label"
        )
    )

    cause = _first_result_value(
        result,
        (
            "cause",
            "anomaly_cause",
            "reason",
            "explanation",
            "detection_reason"
        )
    )

    suggested_action = _first_result_value(
        result,
        (
            "suggested_action",
            "recommended_action",
            "recommendation",
            "action",
            "mitigation"
        )
    )

    if not anomaly_name:
        anomaly_name = "Confirmed Network Anomaly"

    if not cause:
        cause = (
            "Live IDS decision gate confirmed anomalous network behavior."
        )

    if not suggested_action:
        suggested_action = (
            "Inspect the source/destination IPs and review the associated"
            " traffic/session before taking containment action."
        )

    return (
        anomaly_name,
        cause,
        suggested_action
    )


def build_anomaly_type(result):
    """(anomaly_type, explanation) for the Anomaly Type column: the
    confirmed alert's evidence-based values (backend/alert_aggregator.py),
    or "Unclassified Anomaly" when the result carries none
    (v1 pipeline, or a single model decision that is not a confirmed alert).
    Never inferred from the anomaly decision alone."""

    if isinstance(result, dict) and result.get("anomaly_type"):
        return (
            str(result["anomaly_type"]),
            str(result.get("explanation") or "")
        )

    return (
        UNCLASSIFIED_TYPE,
        UNCLASSIFIED_FLOW_EXPLANATION
    )


def evidence_strength_of(record):
    """Evidence strength of the suspected category ("Insufficient" when
    the record carries no category)."""

    if isinstance(record, dict) and record.get("anomaly_type"):
        return str(record.get("evidence_strength") or UNCLASSIFIED_STRENGTH)

    return UNCLASSIFIED_STRENGTH

FRONTEND_DIR = Path(
    __file__
).resolve().parent

PROJECT_ROOT = FRONTEND_DIR.parent

BASE_DIR = os.path.dirname(
    os.path.abspath(__file__)
)

MODEL_DIR = os.path.abspath(
    os.path.join(
        BASE_DIR,
        "..",
        "model"
    )
)

BACKEND_DIR = PROJECT_ROOT / "backend"


for path in (
    str(PROJECT_ROOT),
    str(FRONTEND_DIR),
    str(BACKEND_DIR),
    str(MODEL_DIR)
):

    if path not in sys.path:

        sys.path.insert(
            0,
            path
        )

try:

    from responsive_layout import (
        create_scrollable_page,
        make_responsive,
        set_scroll_limit
    )

except ImportError:

    def create_scrollable_page(parent, bg, design_height=1024):

        frame = tk.Frame(
            parent,
            bg=bg
        )

        frame.pack(
            fill="both",
            expand=True
        )

        return frame

    def make_responsive(root, design_width=1440, design_height=1024):
        return None

    def set_scroll_limit(page, height=None):
        return None


# Dashboard page: 1024 design height + room for the live-pipeline status row.
DASHBOARD_DESIGN_HEIGHT = 1485   # + urgency/device row, details groups (2026-12-10)

# Summary-first dashboard: secondary panels behind View More Details.
try:
    from detail_sections import DetailsArea
except ImportError:
    DetailsArea = None
ACCOUNTS_DESIGN_HEIGHT = 1024    # Accounts page fits one screen


# =============================================================
# SHARED WINDOW / SIDEBAR HELPERS
# =============================================================

SIDEBAR_PAGES = ("Dashboard", "Reports", "Visualization", "Detection Environment", "Accounts", "About")
SIDEBAR_BG = "#164979"
SIDEBAR_ACTIVE_BG = "#2385C6"
SIDEBAR_HOVER_BG = "#1D5B92"
SIDEBAR_TEXT = "#D6DCE2"
SIDEBAR_ACTIVE_TEXT = "#061425"


def center_window(window, width, height):
    """Size the window (never larger than the screen) and center it."""

    window.update_idletasks()

    screen_w = window.winfo_screenwidth()
    screen_h = window.winfo_screenheight()

    # Leave room for the title bar and the Windows taskbar.
    width = min(width, screen_w - 80)
    height = min(height, screen_h - 120)

    x = max((screen_w - width) // 2, 0)
    y = max((screen_h - height) // 2 - 20, 0)

    window.geometry(f"{width}x{height}+{x}+{y}")


def fit_sidebar_label(event):
    """Keep the original one-line label when it fits; on narrow windows use
    less inner padding and wrap between words (never mid-word)."""

    w = event.widget
    text_w = int(w.tk.call("font", "measure", w.cget("font"), w.cget("text")))

    if text_w + 60 <= event.width:
        w.configure(padx=30, wraplength=0)
    else:
        w.configure(padx=12, wraplength=max(event.width - 28, 40))


def build_sidebar(page, app, active_page, text_font):
    """Identical sidebar for every page, so switching tabs never shifts it."""

    sidebar = tk.Frame(page, bg=SIDEBAR_BG)
    sidebar.place(x=20, y=110, width=265, height=875)

    buttons = {}

    for index, name in enumerate(SIDEBAR_PAGES):

        is_active = name == active_page

        button = tk.Label(
            sidebar,
            text=name,
            font=text_font,
            bg=SIDEBAR_ACTIVE_BG if is_active else SIDEBAR_BG,
            fg=SIDEBAR_ACTIVE_TEXT if is_active else SIDEBAR_TEXT,
            anchor="w",
            padx=30,
            cursor="arrow" if is_active else "hand2"
        )

        button.place(x=22, y=22 + index * 90, width=225, height=75)

        # Wrap only when the scaled button is too narrow for the text (e.g.
        # "Detection Environment" at about 1100 px); full size stays one line.
        button.configure(justify="left")
        button.bind(
            "<Configure>",
            fit_sidebar_label,
            add="+"
        )

        if not is_active:

            button.bind(
                "<Button-1>",
                lambda event, target=name: app.show_page(target.lower())
            )
            button.bind(
                "<Enter>",
                lambda event: event.widget.configure(bg=SIDEBAR_HOVER_BG)
            )
            button.bind(
                "<Leave>",
                lambda event: event.widget.configure(bg=SIDEBAR_BG)
            )

        buttons[name] = button

    # Signed-in account (panel recommendation 1); kept current by app.refresh_user_labels().
    user_label = tk.Label(sidebar, text="", bg=SIDEBAR_BG, fg="#AFC3D6", font=("Roboto Condensed", 10),
                          justify="left", anchor="w")
    user_label.place(x=24, y=22 + len(SIDEBAR_PAGES) * 90 + 10, width=220, height=60)
    app.__dict__.setdefault("user_labels", []).append(user_label)
    set_user_label(user_label, getattr(app, "current_user", None))

    # Emergency notification settings (sound / flash / spoken warning / volume / cooldown)
    if open_notification_settings is not None:
        link = tk.Label(sidebar, text="⚙ Notification settings", bg=SIDEBAR_BG, fg="#7FC4F0", cursor="hand2",
                        font=("Roboto Condensed", 10, "underline"), anchor="w")
        link.place(x=24, y=22 + len(SIDEBAR_PAGES) * 90 + 75, width=220, height=24)
        link.bind("<Button-1>", lambda e: open_notification_settings(page))

    return sidebar, buttons


def set_user_label(label, user):
    try:
        label.config(text=f"Signed in:\n{user.get('username', '')}\n{user.get('role', '')}" if user else "")
    except tk.TclError:
        pass


try:

    from model import predict

except ImportError:

    predict = None

sniffer_controller = None
LiveNetworkIDS = None

LIVE_IDS_IMPORT_ERROR = None


try:

    from backend.live_sniffer_ids import (
        controller as sniffer_controller,
        LiveNetworkIDS
    )

except Exception as backend_error:

    try:

        from live_sniffer_ids import (
            controller as sniffer_controller,
            LiveNetworkIDS
        )

    except Exception as direct_error:

        LIVE_IDS_IMPORT_ERROR = (
            f"backend.live_sniffer_ids: {backend_error}; "
            f"live_sniffer_ids: {direct_error}"
        )

        print(
            "[WARNING] Live IDS backend unavailable: "
            f"{LIVE_IDS_IMPORT_ERROR}"
        )

TrafficWorker = None
MADGANManager = None
CSVFeatureSource = None


try:

    from traffic_worker import TrafficWorker

except ImportError:

    pass


try:

    from madgan_manager import MADGANManager

except ImportError:

    pass


try:

    from feature_pipeline import CSVFeatureSource

except ImportError:

    pass


# Offline (labelled) evaluation results for the Reports page. Only a
# VERIFIED data/evaluation/ton_iot_evaluation.json is ever displayed.
try:

    from evaluation_results import (
        load_test_evaluation,
        confusion_cell_texts,
        metric_texts as offline_metric_texts
    )

except ImportError:

    def load_test_evaluation():
        return None, "Not available: backend/evaluation_results.py not found."

    def confusion_cell_texts(test):
        return ["TN: n/a", "FP: n/a", "FN: n/a", "TP: n/a"]

    def offline_metric_texts(test):
        return {}


# Local login check (salted hash in config/auth.json). If the module is
# missing, login is refused rather than falling back to a built-in password.
try:

    # Local accounts with roles (salted hashes in config/accounts.json; the
    # single auth.json account is migrated as the first Administrator).
    from account_store import authenticate

except ImportError:

    def authenticate(username, password):
        return False, "Login unavailable: backend/account_store.py not found.", None


# Panel recommendations (2026-12-10): alert urgency, this-device panel,
# Alert Center, Accounts page and report-content selection. All display only.
try:

    from alert_urgency import (
        BADGES as URGENCY_BADGES,
        COLORS as URGENCY_COLORS,
        sort_by_urgency,
        urgency_level
    )
    from alert_center import (
        build_alert_summary,
        build_device_panel,
        explain as explain_alert,
        open_alert_center
    )
    from account_page import build_account_panel
    from report_options import ask_sections
    import device_info
    import report_export

    PANEL_FEATURES_ERROR = None

except ImportError as _panel_exc:

    PANEL_FEATURES_ERROR = str(_panel_exc)
    print(f"[WARNING] Panel-recommendation features unavailable: {_panel_exc}")


# Audible notification for new confirmed alerts (shared with dashboard.py;
# notification only). Without the module the app simply stays silent.
try:

    from alert_sound import add_sound_toggle, notifier as alert_notifier

except ImportError as _sound_exc:

    print(f"[!] Alert sound unavailable: {_sound_exc}")
    alert_notifier = None

    def add_sound_toggle(box, bg, fg, select_bg, font):
        return None


# Login screen: Forgot Password? / Create New Account (dialogs only).
try:

    from login_options import add_login_links

except ImportError as _login_options_exc:

    print(f"[!] Login options unavailable: {_login_options_exc}")
    add_login_links = None


# Emergency audio-visual notifications by urgency (notification layer only).
try:

    from emergency_alerts import (
        notifier as emergency_notifier,
        open_notification_settings
    )

except ImportError as _emergency_exc:

    print(f"[!] Emergency notifications unavailable: {_emergency_exc}")
    emergency_notifier = None
    open_notification_settings = None


# Usability helpers: "(?)" tooltips, chart legends, the About page text and
# the header's network description. Drawing/OS helpers only; with safe
# fallbacks so a missing module never stops the app.
try:

    from ui_help import help_icon, place_help, titled_row
    from help_texts import help_for
    from chart_labels import chart_caption
    from about_page import ABOUT_DESIGN_HEIGHT, bind_mousewheel, build_about_panel
    from network_info import header_text

except ImportError as _help_exc:

    print(f"[!] Usability helpers unavailable: {_help_exc}")

    def help_for(title):
        return None

    def titled_row(parent, title, help_text, bg, fg, font):
        row = tk.Frame(parent, bg=bg)
        tk.Label(row, text=title, bg=bg, fg=fg, font=font, anchor="w").pack(side="left")
        return row

    def place_help(parent, text, x, y, bg, size=11):
        return None

    def help_icon(parent, text, bg, size=11):
        return tk.Label(parent, text="", bg=bg)

    def chart_caption(parent, bg, fg, legend=(), x_axis=None, y_axis=None, note=None, wrap=470):
        return tk.Frame(parent, bg=bg)

    def header_text(interface, control_state):
        return f"{interface} - {control_state}"

    ABOUT_DESIGN_HEIGHT = 1900
    build_about_panel = None

    def bind_mousewheel(widget, canvas):
        return None


# Optional heavy network environment (Detection Environment tab). If the
# modules are missing the tab says so; nothing else is affected.
ENVIRONMENT_IMPORT_ERROR = None

try:

    from environment_service import HeavyEnvironmentService
    from environment_tab import build_environment_panel

except ImportError as _env_exc:

    HeavyEnvironmentService = None
    build_environment_panel = None
    ENVIRONMENT_IMPORT_ERROR = str(_env_exc)


def data_store_for_status():
    """The shared data store the live pipeline writes its metrics to (None-safe)."""
    try:
        from backend.data_manager import data_store as _ds
    except ImportError:
        try:
            from data_manager import data_store as _ds
        except ImportError:
            return None
    return _ds


# Live pipeline selection (v2 redesigned / v1 original) and shared alert texts.
try:

    from live_ids_factory import create_live_ids

except ImportError:

    create_live_ids = None

try:

    from alert_text import dr_label, pipeline_status_text
    from alert_text import UNCLASSIFIED_TYPE, UNCLASSIFIED_FLOW_EXPLANATION
    from alert_text import UNCLASSIFIED_STRENGTH, category_cell
    from alert_text import SEVERITY_LEVELS, severity_cell, severity_of, severity_text

except ImportError:

    SEVERITY_LEVELS = (("Low", 0.1547, "#4CAF50"), ("Medium", 0.1907, "#FFC107"),
                       ("High", 0.2511, "#FF9800"), ("Critical", float("inf"), "#F44336"))

    def severity_of(anomaly_score, threshold, is_anomaly=True):
        try:
            margin = float(anomaly_score) - float(threshold)
        except (TypeError, ValueError):
            return None
        if not is_anomaly or margin <= 0:
            return None
        return next(n for n, u, _ in SEVERITY_LEVELS if margin < u)

    def severity_text(anomaly_score, threshold, is_anomaly=True):
        return severity_of(anomaly_score, threshold, is_anomaly) or "-"

    def severity_cell(anomaly_score, threshold, dr_score, is_anomaly=True):
        try:
            dr = f"{float(dr_score):.2f}"
        except (TypeError, ValueError):
            dr = "n/a"
        return f"{severity_text(anomaly_score, threshold, is_anomaly)}\n(DR-Score {dr})"

    UNCLASSIFIED_TYPE = "Unclassified Anomaly"
    UNCLASSIFIED_STRENGTH = "Insufficient"
    UNCLASSIFIED_FLOW_EXPLANATION = (
        "This connection's traffic features deviated from the patterns MAD-GAN learned as normal.")

    def category_cell(record):
        record = record or {}
        return (f"{record.get('anomaly_type') or UNCLASSIFIED_TYPE}\n"
                f"(evidence: {(record.get('evidence_strength') or UNCLASSIFIED_STRENGTH).lower()})")

    def dr_label(dr_score, bands):
        try:
            return f"{float(dr_score):.2f}"
        except (TypeError, ValueError):
            return "n/a"

    def pipeline_status_text(ids, metrics):
        return "Live pipeline status unavailable (backend/alert_text.py not found)."


class CyberSentryLogin:

    def __init__(
        self,
        parent,
        app
    ):

        self.app = app

        self.root = tk.Frame(
            parent,
            bg="#f1f1f3"
        )

        self.root.place(
            x=0,
            y=0,
            relwidth=1,
            relheight=1
        )

        logo_path = os.path.join(
            BASE_DIR,
            "Cybersentry.png"
        )

        self.logo_image = None
        self.original_logo = None

        try:

            self.original_logo = Image.open(
                logo_path
            ).convert("RGBA")

        except Exception as exc:

            print(
                f"[!] Logo load error: {exc}"
            )

        self.main = tk.Frame(
            self.root,
            bg="#f1f1f3"
        )

        self.main.pack(
            fill="both",
            expand=True
        )

        self.create_left_panel()
        self.create_right_panel()

        self.root.bind(
            "<Return>",
            lambda event: self.login()
        )

    def create_left_panel(self):

        self.left_canvas = tk.Canvas(
            self.main,
            highlightthickness=0,
            bd=0
        )

        self.left_canvas.place(
            x=0,
            y=0,
            relwidth=0.56,
            relheight=1
        )

        self.left_canvas.bind(
            "<Configure>",
            self.redraw_left_panel
        )

    def redraw_left_panel(
        self,
        event
    ):

        canvas = self.left_canvas

        width = event.width
        height = event.height

        canvas.delete("all")

        dark = (36, 36, 36)
        blue = (27, 73, 110)

        glow_width = max(
            int(width * 0.30),
            1
        )

        for x in range(width):

            if x < glow_width:

                ratio = x / glow_width

                fade = (
                    1 - ratio
                ) ** 2.8

                r = int(
                    dark[0]
                    +
                    (
                        blue[0]
                        -
                        dark[0]
                    )
                    * fade
                )

                g = int(
                    dark[1]
                    +
                    (
                        blue[1]
                        -
                        dark[1]
                    )
                    * fade
                )

                b = int(
                    dark[2]
                    +
                    (
                        blue[2]
                        -
                        dark[2]
                    )
                    * fade
                )

            else:

                r, g, b = dark

            color = (
                f"#{r:02x}{g:02x}{b:02x}"
            )

            canvas.create_line(
                x,
                0,
                x,
                height,
                fill=color
            )

        self.draw_png_logo(
            canvas,
            width,
            height
        )

    def draw_png_logo(
        self,
        canvas,
        canvas_width,
        canvas_height
    ):

        if self.original_logo is None:
            return

        original_width, original_height = (
            self.original_logo.size
        )

        if original_width <= 0:
            return

        logo_width = max(
            int(canvas_width * 0.88),
            1
        )

        aspect_ratio = (
            original_height /
            original_width
        )

        logo_height = max(
            int(
                logo_width *
                aspect_ratio
            ),
            1
        )

        resized_logo = (
            self.original_logo.resize(
                (
                    logo_width,
                    logo_height
                ),
                Image.Resampling.LANCZOS
            )
        )

        self.logo_image = (
            ImageTk.PhotoImage(
                resized_logo
            )
        )

        canvas.create_image(
            canvas_width // 2,
            canvas_height // 2,
            image=self.logo_image,
            anchor="center"
        )

    # =========================================================
    # RIGHT PANEL
    # =========================================================

    def create_right_panel(self):

        self.right_panel = tk.Frame(
            self.main,
            bg="#f1f1f3"
        )

        self.right_panel.place(
            relx=0.56,
            y=0,
            relwidth=0.44,
            relheight=1
        )

        self.login_frame = tk.Frame(
            self.right_panel,
            bg="#f1f1f3"
        )

        self.login_frame.place(
            relx=0.5,
            rely=0.52,
            anchor="center"
        )

        welcome = tk.Label(
            self.login_frame,
            text="Welcome!",
            font=(
                "Oswald",
                44,
                "bold"
            ),
            fg="#294a6a",
            bg="#f1f1f3"
        )

        welcome.pack(
            anchor="w",
            pady=(0, 40)
        )

        username_label = tk.Label(
            self.login_frame,
            text="Username",
            font=(
                "Oswald",
                20
            ),
            fg="#363b47",
            bg="#f1f1f3"
        )

        username_label.pack(
            anchor="w",
            pady=(0, 8)
        )

        self.username_entry = (
            self.create_rounded_entry(
                self.login_frame
            )
        )

        self.username_entry["frame"].pack(
            pady=(0, 30)
        )

        password_label = tk.Label(
            self.login_frame,
            text="Password",
            font=(
                "Oswald",
                20
            ),
            fg="#363b47",
            bg="#f1f1f3"
        )

        password_label.pack(
            anchor="w",
            pady=(0, 8)
        )

        self.password_entry = (
            self.create_rounded_entry(
                self.login_frame,
                show="*"
            )
        )

        self.password_entry["frame"].pack(
            pady=(0, 36)
        )

        self.create_submit_button()

        # Forgot Password? / Create New Account (login_options.py;
        # every account rule is in backend/account_store.py).
        self.login_message = tk.Label(
            self.login_frame,
            text="",
            font=("Roboto Condensed", 11),
            fg="#1B7F3B",
            bg="#f1f1f3",
            wraplength=330,
            justify="center"
        )

        if add_login_links is not None:
            add_login_links(
                self.login_frame,
                on_message=lambda t: self.login_message.config(text=t)
            ).pack(pady=(18, 4))

        self.login_message.pack()

    def create_rounded_entry(
        self,
        parent,
        show=None
    ):

        width = 330
        height = 52
        radius = 20

        background = "#f1f1f3"
        border = "#4a5260"

        frame = tk.Frame(
            parent,
            bg=background,
            width=width,
            height=height
        )

        frame.pack_propagate(False)

        canvas = tk.Canvas(
            frame,
            width=width,
            height=height,
            bg=background,
            highlightthickness=0,
            bd=0
        )

        canvas.place(
            x=0,
            y=0
        )

        self.rounded_rectangle(
            canvas,
            2,
            2,
            width - 2,
            height - 2,
            radius,
            fill=background,
            outline=border,
            outline_width=2
        )

        entry = tk.Entry(
            frame,
            font=(
                "Arial",
                16
            ),
            bg=background,
            fg="#222222",
            relief="flat",
            bd=0,
            highlightthickness=0,
            insertbackground="#222222"
        )

        if show:

            entry.configure(
                show=show
            )

        entry.place(
            x=22,
            y=10,
            width=width - 44,
            height=height - 20
        )

        return {
            "frame": frame,
            "entry": entry
        }

    def rounded_rectangle(
        self,
        canvas,
        x1,
        y1,
        x2,
        y2,
        radius,
        fill,
        outline,
        outline_width=1
    ):

        canvas.create_rectangle(
            x1 + radius,
            y1,
            x2 - radius,
            y2,
            fill=fill,
            outline=""
        )

        canvas.create_rectangle(
            x1,
            y1 + radius,
            x2,
            y2 - radius,
            fill=fill,
            outline=""
        )

        canvas.create_oval(
            x1,
            y1,
            x1 + radius * 2,
            y1 + radius * 2,
            fill=fill,
            outline=""
        )

        canvas.create_oval(
            x2 - radius * 2,
            y1,
            x2,
            y1 + radius * 2,
            fill=fill,
            outline=""
        )

        canvas.create_oval(
            x1,
            y2 - radius * 2,
            x1 + radius * 2,
            y2,
            fill=fill,
            outline=""
        )

        canvas.create_oval(
            x2 - radius * 2,
            y2 - radius * 2,
            x2,
            y2,
            fill=fill,
            outline=""
        )

        canvas.create_line(
            x1 + radius,
            y1,
            x2 - radius,
            y1,
            fill=outline,
            width=outline_width
        )

        canvas.create_line(
            x1 + radius,
            y2,
            x2 - radius,
            y2,
            fill=outline,
            width=outline_width
        )

        canvas.create_line(
            x1,
            y1 + radius,
            x1,
            y2 - radius,
            fill=outline,
            width=outline_width
        )

        canvas.create_line(
            x2,
            y1 + radius,
            x2,
            y2 - radius,
            fill=outline,
            width=outline_width
        )

        canvas.create_arc(
            x1,
            y1,
            x1 + radius * 2,
            y1 + radius * 2,
            start=90,
            extent=90,
            style="arc",
            outline=outline,
            width=outline_width
        )

        canvas.create_arc(
            x2 - radius * 2,
            y1,
            x2,
            y1 + radius * 2,
            start=0,
            extent=90,
            style="arc",
            outline=outline,
            width=outline_width
        )

        canvas.create_arc(
            x1,
            y2 - radius * 2,
            x1 + radius * 2,
            y2,
            start=180,
            extent=90,
            style="arc",
            outline=outline,
            width=outline_width
        )

        canvas.create_arc(
            x2 - radius * 2,
            y2 - radius * 2,
            x2,
            y2,
            start=270,
            extent=90,
            style="arc",
            outline=outline,
            width=outline_width
        )

    def create_submit_button(self):

        width = 140
        height = 64
        radius = 22

        background = "#f1f1f3"
        button_color = "#0d2334"

        self.button_canvas = tk.Canvas(
            self.login_frame,
            width=width,
            height=height,
            bg=background,
            highlightthickness=0,
            bd=0,
            cursor="hand2"
        )

        self.button_canvas.pack()

        self.rounded_rectangle(
            self.button_canvas,
            2,
            2,
            width - 2,
            height - 2,
            radius,
            fill=button_color,
            outline=button_color,
            outline_width=1
        )

        self.button_canvas.create_text(
            width // 2,
            height // 2,
            text="SUBMIT",
            fill="#eeeeee",
            font=(
                "Oswald",
                17,
                "bold"
            )
        )

        self.button_canvas.bind(
            "<Button-1>",
            lambda event: self.login()
        )

    def login(self):

        username = (
            self.username_entry["entry"]
            .get()
            .strip()
        )

        password = (
            self.password_entry["entry"]
            .get()
            .strip()
        )

        # Local accounts (backend/account_store.py, salted hashes), shared
        # with dashboard.py and login.py; no plain-text password here.
        ok, message, account = authenticate(
            username,
            password
        )

        if ok:

            print(
                "[+] Login Successful!"
            )

            self.app.current_user = account
            self.app.refresh_user_labels()

            try:

                self.app.show_page(
                    "dashboard"
                )

            except Exception as exc:

                # Any other failure while opening the dashboard:
                # say so instead of failing silently.
                self.app.set_window_mode("login")

                messagebox.showerror(
                    "CyberSentry could not open the dashboard",
                    f"{exc}"
                )

        else:

            print(
                "[-] Invalid Credentials."
            )

            messagebox.showerror(
                "Login Failed",
                message
            )


# =============================================================
# DASHBOARD PAGE
# =============================================================

class CyberSentryDashboard:

    BG = "#011425"
    DARK_BLUE = "#164979"
    ACTIVE_BLUE = "#2385C6"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    CELL_BG = "#061827"
    TEXT = "#D6DCE2"
    ACTIVE_TEXT = "#061425"

    NORMAL_COLOR = "#00FFCC"
    ANOMALY_COLOR = "#FF4D4D"
    PAUSED_COLOR = "#FFC107"
    OFF_COLOR = "#FF8C00"

    def __init__(
        self,
        parent,
        app
    ):

        self.app = app

        self.root = (
            create_scrollable_page(
                parent,
                self.BG,
                design_height=DASHBOARD_DESIGN_HEIGHT
            )
        )

        self.text_font = font.Font(
            family="Roboto Condensed",
            size=-20
        )

        self.panel_font = font.Font(
            family="Roboto Condensed",
            size=-16
        )

        self.current_page = "Dashboard"
        self.sidebar_buttons = {}

        self.build_ui()

        self.refresh_dashboard_display()

        self._process_queue_batch()

        # IMPORTANT:
        # Capture starts here, after successful login.
        if (
            self.app.control_state
            == "Active"
        ):
            self.app.start_live_capture()

    # =========================================================
    # BUILD
    # =========================================================

    def build_ui(self):

        self.create_header()
        self.create_sidebar()

        self.content_frame = tk.Frame(
            self.root,
            bg=self.BG
        )

        self.content_frame.place(
            x=312,
            y=110,
            width=1075,
            height=1335
        )

        for column in range(3):

            self.content_frame.grid_columnconfigure(
                column,
                weight=1,
                uniform="dashboard"
            )

        self.show_dashboard()

        try:

            make_responsive(
                self.root,
                design_height=DASHBOARD_DESIGN_HEIGHT
            )

        except Exception as exc:

            print(
                f"[!] Dashboard responsive layout warning: {exc}"
            )

    # =========================================================
    # HEADER
    # =========================================================

    def create_header(self):

        self.header = tk.Frame(
            self.root,
            bg=self.HEADER_BG
        )

        self.header.place(
            x=0,
            y=0,
            width=1440,
            height=88
        )

        self.header_border = tk.Frame(
            self.root,
            bg=self.BORDER_BLUE
        )

        self.header_border.place(
            x=0,
            y=86,
            width=1440,
            height=2
        )

        logo_path = os.path.join(
            BASE_DIR,
            "Cybersentry.png"
        )

        try:

            logo_image = Image.open(
                logo_path
            )

            max_width = 600
            max_height = 200

            original_width, original_height = (
                logo_image.size
            )

            if (
                original_width > 0
                and original_height > 0
            ):

                scale = min(
                    max_width / original_width,
                    max_height / original_height
                )

                new_width = max(
                    int(
                        original_width *
                        scale
                    ),
                    1
                )

                new_height = max(
                    int(
                        original_height *
                        scale
                    ),
                    1
                )

                logo_image = (
                    logo_image.resize(
                        (
                            new_width,
                            new_height
                        ),
                        Image.Resampling.LANCZOS
                    )
                )

                self.cybersentry_logo = (
                    ImageTk.PhotoImage(
                        logo_image
                    )
                )

                logo_label = tk.Label(
                    self.header,
                    image=self.cybersentry_logo,
                    bg=self.HEADER_BG,
                    bd=0,
                    highlightthickness=0
                )

                logo_label.place(
                    x=10,
                    y=(
                        86 -
                        new_height
                    ) // 2
                )

        except Exception as exc:

            print(
                f"[!] Dashboard logo error: {exc}"
            )

        self.network_status = tk.StringVar()

        tk.Label(
            self.header,
            textvariable=self.network_status,
            bg=self.HEADER_BG,
            fg=self.TEXT,
            font=self.text_font
        ).place(
            relx=1,
            rely=0.5,
            x=-24,
            y=0,
            anchor="e"
        )

        self.update_network_status()

    def update_network_status(self):

        interface = getattr(
            self.app,
            "selected_interface",
            "Unknown"
        )

        state = getattr(
            self.app,
            "control_state",
            "Unknown"
        )

        self.network_status.set(
            header_text(interface, state)
        )

    # =========================================================
    # SIDEBAR
    # =========================================================

    def create_sidebar(self):

        self.sidebar, self.sidebar_buttons = build_sidebar(
            self.root,
            self.app,
            "Dashboard",
            self.text_font
        )

    def on_show(self):
        """Called by the app each time this page is brought to the front."""

        if hasattr(self, "interface_var"):
            self.interface_var.set(self.app.selected_interface)

        self.update_network_status()
        self.refresh_dashboard_display()

    def create_sidebar_button(
        self,
        name,
        y
    ):

        button = tk.Label(
            self.sidebar,
            text=name,
            font=self.text_font,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            anchor="w",
            padx=30,
            cursor="hand2"
        )

        button.place(
            x=22,
            y=y,
            width=225,
            height=75
        )

        self.sidebar_buttons[name] = button

        button.bind(
            "<Button-1>",
            lambda event, page=name:
                self.change_page(page)
        )

        button.bind(
            "<Enter>",
            lambda event, page=name:
                self.sidebar_hover_enter(
                    event.widget,
                    page
                )
        )

        button.bind(
            "<Leave>",
            lambda event, page=name:
                self.sidebar_hover_leave(
                    event.widget,
                    page
                )
        )

        return button

    def set_active_sidebar(
        self,
        page
    ):

        self.current_page = page

        for (
            name,
            button
        ) in self.sidebar_buttons.items():

            if name == page:

                button.configure(
                    bg=self.ACTIVE_BLUE,
                    fg=self.ACTIVE_TEXT
                )

            else:

                button.configure(
                    bg=self.DARK_BLUE,
                    fg=self.TEXT
                )

    def sidebar_hover_enter(
        self,
        button,
        page
    ):

        if page != self.current_page:

            button.configure(
                bg="#1D5B92"
            )

    def sidebar_hover_leave(
        self,
        button,
        page
    ):

        if page != self.current_page:

            button.configure(
                bg=self.DARK_BLUE
            )

    def change_page(
        self,
        page
    ):

        if page == "Dashboard":

            self.show_dashboard()

        elif page == "Reports":

            self.app.show_page(
                "reports"
            )

        elif page == "Visualization":

            self.app.show_page(
                "visualization"
            )

    # =========================================================
    # CONTENT
    # =========================================================

    def clear_content(self):

        for widget in (
            self.content_frame
            .winfo_children()
        ):

            widget.destroy()

    def show_dashboard(self):

        self.clear_content()

        self.set_active_sidebar(
            "Dashboard"
        )

        dashboard = tk.Frame(
            self.content_frame,
            bg=self.BG
        )

        dashboard.place(
            x=0,
            y=0,
            width=1075,
            height=1335
        )

        for column in range(3):

            dashboard.grid_columnconfigure(
                column,
                weight=1,
                uniform="dashboard"
            )

        # -----------------------------------------------------
        # Monitoring status, interface selector and On/Off/Pause
        # are in the header (assessor feedback 2026-11-24).
        # -----------------------------------------------------

        p_status = self.create_header_controls()

        status_text = (
            self.app.control_state.upper()
        )

        status_color = (
            self.NORMAL_COLOR
            if self.app.control_state
            == "Active"

            else self.PAUSED_COLOR
            if self.app.control_state
            == "Paused"

            else self.OFF_COLOR
        )

        self.lbl_monitoring_status = tk.Label(
            p_status,
            text=status_text,
            bg=self.DARK_BLUE,
            fg=status_color,
            font=(
                "Roboto Condensed",
                11,
                "bold"
            )
        )

        self.lbl_monitoring_status.pack(
            fill="both",
            expand=True
        )

        # -----------------------------------------------------
        # LEVEL 0 (panel recommendation 3/4): alert counts by
        # urgency (click to open the Alert Center) and this
        # computer's device / interface identification.
        # -----------------------------------------------------

        self.urgency_summary = None
        self.device_panel = None

        if PANEL_FEATURES_ERROR is None:

            overview_colors = {
                "BG": self.BG,
                "PANEL": self.DARK_BLUE,
                "TEXT": self.TEXT
            }

            p_urgency = self.create_dashboard_panel(
                dashboard,
                "Alert urgency summary",
                0,
                0,
                height=140,
                columnspan=2
            )

            self.urgency_summary = build_alert_summary(
                p_urgency,
                overview_colors,
                on_open=self.open_alert_center
            )

            self.urgency_summary.pack(
                fill="both",
                expand=True
            )

            p_device = self.create_dashboard_panel(
                dashboard,
                "This device",
                0,
                2,
                height=140
            )

            self.device_panel = build_device_panel(
                p_device,
                overview_colors
            )

            self.device_panel.pack(
                fill="both",
                expand=True
            )

            self.refresh_overview_panels(force_device=True)

        # "Real-time anomaly alert" and "Active anomaly alert" panels were
        # removed on the owner's request (2026-12-10); alert counts are in
        # the urgency summary and details in the table / Alert Center.

        # -----------------------------------------------------
        # Anomaly table
        # -----------------------------------------------------

        self.create_anomaly_table(
            dashboard,
            3,
            0,
            columnspan=3
        )

        # -----------------------------------------------------
        # DR Score
        # -----------------------------------------------------

        p_score = (
            self.create_dashboard_panel(
                dashboard,
                "DR-Score",
                2,
                1,
                height=85
            )
        )

        latest_dr = (
            f"{self.app.dr_score_history[-1]:.2f}"
            if self.app.dr_score_history
            else "--"  # no decision yet (a 0.00 looked like a real score)
        )

        self.lbl_dr_score = tk.Label(
            p_score,
            text=latest_dr,
            bg=self.DARK_BLUE,
            fg=self.NORMAL_COLOR,
            font=(
                "Roboto Condensed",
                22,
                "bold"
            )
        )

        self.lbl_dr_score.pack(
            expand=True
        )

        # -----------------------------------------------------
        # Timestamp
        # -----------------------------------------------------

        p_time = (
            self.create_dashboard_panel(
                dashboard,
                "Timestamp",
                2,
                2,
                height=85
            )
        )

        self.lbl_timestamp = tk.Label(
            p_time,
            text=self.app.last_timestamp,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            font=(
                "Roboto Condensed",
                18
            )
        )

        self.lbl_timestamp.pack(
            expand=True
        )

        # -----------------------------------------------------
        # Live detection result
        # -----------------------------------------------------

        p_live = (
            self.create_dashboard_panel(
                dashboard,
                "Live detection results",
                2,
                0,
                height=85
            )
        )

        self.live_panel = p_live      # blinks with the detection alarm

        live_text = (
            "ANOMALY DETECTED"
            if self.app.active_threat_hold
            else "NORMAL"
        )

        live_color = (
            self.ANOMALY_COLOR
            if self.app.active_threat_hold
            else self.NORMAL_COLOR
        )

        self.lbl_live_results = tk.Label(
            p_live,
            text=live_text,
            bg=self.DARK_BLUE,
            fg=live_color,
            font=(
                "Roboto Condensed",
                20,
                "bold"
            )
        )

        self.lbl_live_results.pack(
            expand=True
        )

        # "ANOMALY DETECTED" wraps to two lines in narrow windows
        # instead of being cut off at the panel edges.
        p_live.bind(
            "<Configure>",
            lambda e: self.lbl_live_results.configure(
                wraplength=max(e.width - 16, 120),
                justify="center"
            ),
            add="+"
        )

        # ---- Summary first (2026-12-10): secondary information is
        # behind "View More Details", in collapsible groups. Every
        # existing panel is still built, refreshed and reachable.
        traffic = detection = health = dashboard
        rows = {"summary": 4, "charts": 5, "flagged": 6, "pipeline": 7}

        self.details = None

        if DetailsArea is not None:

            self.details = DetailsArea(
                dashboard,
                4,
                {"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT},
                self.panel_font,
                start_open=False,
                on_change=self._details_changed
            )
            traffic = self.details.add_group("Traffic Analysis")
            detection = self.details.add_group("Detection Details")
            health = self.details.add_group("System Health")
            rows = {"summary": 0, "charts": 1, "flagged": 0, "pipeline": 0}

        # ---- LEVEL 2: operational summary and recent activity
        self.create_summary_row(
            traffic,
            rows["summary"]
        )

        # Traffic chart
        self.create_traffic_visualization_panel(
            traffic,
            rows["charts"],
            2
        )

        # Trend chart (recent detection activity)
        self.create_trend_chart_panel(
            traffic,
            rows["charts"],
            0,
            columnspan=2
        )

        # ---- LEVEL 3: details
        self.create_flagged_traffic_table(
            detection,
            rows["flagged"],
            0,
            columnspan=3
        )

        # -----------------------------------------------------
        # Live pipeline status (redesigned pipeline metrics)
        # -----------------------------------------------------

        p_pipe = self.create_dashboard_panel(
            health,
            "Live pipeline (capture -> flows -> MAD-GAN -> alerts)",
            rows["pipeline"],
            0,
            height=60,      # 48 cut off the second line
            columnspan=3
        )

        self.lbl_pipeline = tk.Label(
            p_pipe,
            text=pipeline_status_text(self.app.live_ids, {}),
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            anchor="w",
            justify="left",
            font=("Roboto Condensed", 10)
        )

        self.lbl_pipeline.pack(
            fill="both",
            expand=True,
            padx=10
        )

        if self.details is not None:
            self.root.after(300, lambda: self._details_changed(self.details))

    def _details_changed(self, details):
        """Scroll only as far as the visible part of the page, so the
        collapsed details leave no blank area below the dashboard."""

        try:
            set_scroll_limit(self.root, details.visible_bottom(self.root) + 40)
        except (tk.TclError, AttributeError, NameError):
            pass

    # =========================================================
    # PANEL RECOMMENDATIONS: urgency, overview panels, Alert Center
    # =========================================================

    @staticmethod
    def _urgency_for(incident_id, fallback):
        """Urgency level of a confirmed alert (display only). Uses the
        backend's alert record (it has the incident size) when available."""

        if PANEL_FEATURES_ERROR is not None:
            return ""

        store = data_store_for_status()

        if incident_id is not None and store is not None:
            for a in list(getattr(store, "alerts", [])):
                if a.get("id") == incident_id:
                    return urgency_level(a)

        return urgency_level(fallback or {})

    @staticmethod
    def _mac_for(incident_id):
        """Source-device MAC recorded on the backend's alert (display only),
        or 'Unavailable' when it is not reliably known."""

        store = data_store_for_status()

        if incident_id is not None and store is not None:
            for a in list(getattr(store, "alerts", [])):
                if a.get("id") == incident_id:
                    return a.get("src_mac") or "Unavailable"

        return "Unavailable"

    def refresh_overview_panels(self, force_device=False):
        """Urgency counts and the 'This device' panel (display only)."""

        summary = getattr(self, "urgency_summary", None)

        if summary is not None and summary.winfo_exists():
            store = data_store_for_status()
            summary.update_counts(
                list(getattr(store, "alerts", [])) if store is not None else []
            )

        panel = getattr(self, "device_panel", None)

        if panel is not None and panel.winfo_exists():
            panel.update_device(
                self.app.selected_interface,
                self.app.control_state,
                force=force_device
            )

    def open_alert_center(self, level=None):
        """Alert Center: every kept alert, most urgent first, with filters."""

        if PANEL_FEATURES_ERROR is not None:
            messagebox.showinfo("Alert Center unavailable", PANEL_FEATURES_ERROR, parent=self.root)
            return None

        def alerts():
            store = data_store_for_status()
            return list(getattr(store, "alerts", [])) if store is not None else []

        return open_alert_center(
            self.root,
            alerts,
            {"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT},
            level
        )

    # =========================================================
    # CONFIRMED-ALERT ROW REFRESH (pipeline v2)
    # =========================================================

    def _refresh_incident_rows(self):
        """Update each confirmed-alert row from the backend's current alert.

        The v2 engine keeps every alert in data_store.alerts up to date as
        its incident grows (flows, DR-Score, cause, action) but only sends
        a UI event when the alert is first confirmed or its pattern changes,
        so rows used to keep their first counts. Rows are replaced in place:
        still one row per alert, no new rows. Display only.
        """

        incident_rows = getattr(self.app, "incident_rows", None)
        store = data_store_for_status()

        if not incident_rows or store is None:
            return

        current = {
            a.get("id"): a
            for a in list(getattr(store, "alerts", []))
        }

        for incident_id, (record, detail) in list(incident_rows.items()):

            alert = current.get(incident_id)

            if alert is None:
                continue

            name, cause, action = build_anomaly_details(alert)
            a_type, explanation = build_anomaly_type(alert)
            strength = evidence_strength_of(alert)
            urgency = self._urgency_for(incident_id, alert)
            new_record = (
                category_cell({"anomaly_type": a_type, "evidence_strength": strength}),
                name,
                cause,
                severity_cell(alert.get("anomaly_score"), alert.get("threshold"), alert["dr_score"]),
                action,
                urgency,
                alert.get("src_mac") or "Unavailable",
                alert.get("dr_score"),
                alert.get("src_ip") or "Unavailable"
            )
            severity = severity_text(alert.get("anomaly_score"), alert.get("threshold"))

            if new_record == record:
                continue

            for i, row in enumerate(self.app.detected_anomalies):
                if row is record:
                    self.app.detected_anomalies[i] = new_record
                    break

            detail.update({
                "anomaly_type": a_type,
                "evidence_strength": strength,
                "anomaly_name": name,
                "explanation": explanation,
                "cause": cause,
                "suggested_action": action,
                "severity": severity,
                "urgency": urgency,
                "src_mac": new_record[6],
                "dr_score": f"{float(alert['dr_score']):.4f}"
            })

            incident_rows[incident_id] = (new_record, detail)

        newest = getattr(store, "alerts", [])

        if self.app.active_threat_hold and newest:
            self.app.active_alert_text = (
                f"Threat Confirmed - "
                f"DR-Score: {float(newest[0]['dr_score']):.2f}"
            )

    # =========================================================
    # QUEUE PROCESSING
    # =========================================================

    def _process_queue_batch(self):

        if self.app.control_state == "Active":

            has_new_packets = False

            latest_timestamp = None
            latest_dr_score = None
            latest_result = None

            batch_packet_count = 0
            batch_anomaly_count = 0

            while True:

                try:

                    (
                        timestamp,
                        dr_score,
                        result,
                        pkt_entry
                    ) = (
                        self.app.packet_queue
                        .get_nowait()
                    )

                except queue.Empty:

                    break

                has_new_packets = True

                batch_packet_count += 1

                latest_timestamp = timestamp

                latest_dr_score = dr_score

                latest_result = result

                self.app.last_timestamp = (
                    timestamp
                )

                packet_is_anomaly = bool(
                    result.get(
                        "is_anomaly",
                        False
                    )
                )

                # -------------------------------------------------
                # Per-packet histories.
                # Keep these 1:1 aligned.
                # -------------------------------------------------

                try:

                    numeric_dr = float(
                        dr_score
                    )

                except (
                    TypeError,
                    ValueError
                ):

                    numeric_dr = 0.0

                self.app.dr_score_history.append(
                    numeric_dr
                )

                self.app.dr_anomaly_history.append(
                    packet_is_anomaly
                )

                # Retain only recent trend points.
                if len(
                    self.app.dr_score_history
                ) > self.app.MAX_DR_HISTORY:

                    del self.app.dr_score_history[
                        :-self.app.MAX_DR_HISTORY
                    ]

                if len(
                    self.app.dr_anomaly_history
                ) > self.app.MAX_DR_HISTORY:

                    del self.app.dr_anomaly_history[
                        :-self.app.MAX_DR_HISTORY
                    ]

                # Severity of each FLAGGED decision, from its anomaly
                # score vs the trained threshold (the decision score).
                if packet_is_anomaly:
                    level = severity_of(
                        result.get("anomaly_score"),
                        result.get("model_threshold")
                    )
                    if level:
                        history = self.app.__dict__.setdefault("severity_history", [])
                        history.append(level)
                        del history[:-100]

                # -------------------------------------------------
                # Packet history.
                # -------------------------------------------------

                self.app.captured_packets.insert(
                    0,
                    pkt_entry
                )

                # v2: remember which incident an anomalous connection
                # belongs to, so its export row shows that alert's
                # Anomaly Type (display only; bounded).
                if packet_is_anomaly and result.get("incident_id") is not None:
                    links = self.app.__dict__.setdefault("packet_incidents", {})
                    links[tuple(str(v) for v in pkt_entry[:5])] = result["incident_id"]
                    if len(links) > 2000:
                        links.pop(next(iter(links)))

                if (
                    len(
                        self.app.captured_packets
                    )
                    >
                    self.app.MAX_PACKET_HISTORY
                ):

                    self.app.captured_packets = (
                        self.app.captured_packets[
                            :self.app.MAX_PACKET_HISTORY
                        ]
                    )

                # -------------------------------------------------
                # Flagged (ANOMALY) traffic history -- kept separately
                # from captured_packets so confirmed anomalies stay
                # visible in the "Flagged network traffic" table and
                # are not pushed out by subsequent normal traffic.
                # -------------------------------------------------

                if packet_is_anomaly:

                    self.app.flagged_traffic_rows.insert(
                        0,
                        pkt_entry
                    )

                    if (
                        len(
                            self.app.flagged_traffic_rows
                        )
                        >
                        self.app.MAX_FLAGGED_HISTORY
                    ):

                        self.app.flagged_traffic_rows = (
                            self.app.flagged_traffic_rows[
                                :self.app.MAX_FLAGGED_HISTORY
                            ]
                        )

                # -------------------------------------------------
                # Session statistics.
                # -------------------------------------------------

                # v1: every gated anomaly decision is a confirmed anomaly.
                # v2: per-flow model decisions are counted, but only a
                # confirmed (deduplicated) alert enters "Recent confirmed
                # anomalies", carrying the incident's DR-Score.
                is_v2 = result.get("pipeline") == "v2"

                confirmed = (
                    bool(result.get("alert_confirmed"))
                    if is_v2
                    else packet_is_anomaly
                )

                alert_dr = (
                    result.get("alert_dr_score", numeric_dr)
                    if is_v2
                    else numeric_dr
                )

                if packet_is_anomaly:

                    batch_anomaly_count += 1

                    self.app.session_anomaly_count += 1

                else:

                    self.app.session_normal_count += 1

                if confirmed:

                    # Audible notification (alert_sound.py), once per new
                    # alert: a v2 pattern update of an existing incident
                    # does not sound again. Never interrupts processing.
                    # Emergency notification by urgency (emergency_alerts.py):
                    # once per newly confirmed v2 alert, from the backend's
                    # alert record; pattern updates never notify again.
                    store_alert = None
                    if is_v2 and not result.get("alert_update"):
                        store = data_store_for_status()
                        store_alert = next(
                            (a for a in list(getattr(store, "alerts", []))
                             if a.get("id") == result.get("incident_id")),
                            None
                        ) if store is not None else None
                    # Live detection results now shows ANOMALY DETECTED:
                    # repeating alarm (>= 3 s) and the panel blinks.
                    if emergency_notifier is not None:
                        try:
                            emergency_notifier.detection_alarm([
                                getattr(self, "live_panel", None),
                                getattr(self, "lbl_live_results", None)
                            ])
                        except Exception as exc:
                            print(f"[!] Detection alarm skipped: {exc}")

                    if store_alert is not None and emergency_notifier is not None:
                        try:
                            emergency_notifier.handle_alert(
                                store_alert,
                                root=self.root.winfo_toplevel()
                            )
                        except Exception as exc:
                            print(f"[!] Emergency notification skipped: {exc}")
                    elif (
                        alert_notifier is not None
                        and not result.get("alert_update")
                    ):
                        try:
                            alert_notifier.notify(
                                ("v2", result.get("incident_id"), timestamp)
                                if is_v2 else None
                            )
                        except Exception as exc:
                            print(f"[!] Alert sound skipped: {exc}")

                    self.app.active_threat_hold = True

                    self.app.active_alert_text = (
                        f"Threat Confirmed - "
                        f"DR-Score: {float(alert_dr):.2f}"
                    )

                    self.app.active_alert_color = (
                        self.ANOMALY_COLOR
                    )

                    latest_urgency = self._urgency_for(
                        result.get("incident_id") if is_v2 else None,
                        {
                            "anomaly_score": result.get("alert_anomaly_score", result.get("anomaly_score")),
                            "threshold": result.get("model_threshold"),
                            "anomaly_type": result.get("anomaly_type"),
                            "evidence_strength": result.get("evidence_strength")
                        }
                    )
                    # short enough for one line at 1100 px:
                    # time, urgency, suspected category, DR-Score
                    message = (
                        f"[{str(timestamp)[-8:]}] "
                        + (f"{latest_urgency.upper()}: " if latest_urgency else "ALERT: ")
                        + f"{result.get('anomaly_type') or 'Unclassified Anomaly'}"
                        f" (DR {float(alert_dr):.2f})"
                    )

                    if message not in (
                        self.app.threat_stream
                    ):

                        self.app.threat_stream.insert(
                            0,
                            message
                        )

                        self.app.threat_stream = (
                            self.app.threat_stream[:5]
                        )

                    (
                        anomaly_name,
                        anomaly_cause,
                        suggested_action
                    ) = build_anomaly_details(
                        result,
                        pkt_entry,
                        numeric_dr
                    )

                    anomaly_type, anomaly_explanation = build_anomaly_type(
                        result
                    )
                    anomaly_strength = evidence_strength_of(result)

                    # Severity from the anomaly score (the decision score):
                    # the alert's highest score for v2, this flow's for v1.
                    # The DR-Score is shown next to it as its own number.
                    alert_score = (
                        result.get("alert_anomaly_score", result.get("anomaly_score"))
                        if is_v2 else result.get("anomaly_score")
                    )
                    anomaly_severity = severity_text(
                        alert_score,
                        result.get("model_threshold")
                    )
                    # Urgency (display only): from the backend's alert
                    # record when it exists, else from this event's values.
                    anomaly_urgency = self._urgency_for(
                        result.get("incident_id") if is_v2 else None,
                        {
                            "anomaly_score": alert_score,
                            "threshold": result.get("model_threshold"),
                            "anomaly_type": anomaly_type,
                            "evidence_strength": anomaly_strength
                        }
                    )
                    anomaly_record = (
                        category_cell({
                            "anomaly_type": anomaly_type,
                            "evidence_strength": anomaly_strength
                        }),
                        anomaly_name,
                        anomaly_cause,
                        severity_cell(
                            alert_score,
                            result.get("model_threshold"),
                            alert_dr
                        ),
                        suggested_action,
                        anomaly_urgency,
                        self._mac_for(
                            result.get("incident_id") if is_v2 else None
                        ),
                        alert_dr,
                        pkt_entry[1] if len(pkt_entry) > 1 and pkt_entry[1] else "Unavailable"
                    )

                    # v2 sends a second event when an incident's alert is
                    # updated (pattern changed). Replace that incident's
                    # earlier row instead of adding another one, so the table
                    # shows one row per confirmed alert, as dashboard.py does.
                    incident_id = (
                        result.get("incident_id") if is_v2 else None
                    )
                    incident_rows = getattr(self.app, "incident_rows", None)
                    if incident_rows is None:
                        incident_rows = self.app.incident_rows = {}
                    if incident_id is not None and incident_id in incident_rows:
                        old_record, old_detail = incident_rows.pop(incident_id)
                        self.app.detected_anomalies = [
                            r for r in self.app.detected_anomalies
                            if r is not old_record
                        ]
                        self.app.confirmed_anomaly_details = [
                            d for d in self.app.confirmed_anomaly_details
                            if d is not old_detail
                        ]

                    # Store every confirmed anomaly event so the dashboard
                    # and exports can show the actual detection details.
                    self.app.detected_anomalies.insert(
                        0,
                        anomaly_record
                    )

                    self.app.detected_anomalies = (
                        self.app.detected_anomalies[:10]
                    )

                    anomaly_detail = {
                        "timestamp": timestamp,
                        "src_ip": pkt_entry[1] if len(pkt_entry) > 1 else "",
                        "dst_ip": pkt_entry[2] if len(pkt_entry) > 2 else "",
                        "proto": pkt_entry[3] if len(pkt_entry) > 3 else "",
                        "dr_score": (
                            f"{float(alert_dr):.4f}" if is_v2
                            else (str(pkt_entry[4]) if len(pkt_entry) > 4 else str(numeric_dr))
                        ),
                        "anomaly_type": anomaly_type,
                        "evidence_strength": anomaly_strength,
                        "anomaly_name": anomaly_name,
                        "explanation": anomaly_explanation,
                        "cause": anomaly_cause,
                        "suggested_action": suggested_action,
                        "severity": anomaly_severity,
                        "urgency": anomaly_urgency,
                        "src_mac": anomaly_record[6]
                    }

                    self.app.confirmed_anomaly_details.insert(
                        0,
                        anomaly_detail
                    )

                    self.app.confirmed_anomaly_details = (
                        self.app.confirmed_anomaly_details[:10]
                    )

                    if incident_id is not None:
                        incident_rows[incident_id] = (
                            anomaly_record,
                            anomaly_detail
                        )

            # v2: keep confirmed-alert rows current as their incidents grow.
            try:
                self._refresh_incident_rows()
            except Exception as exc:  # display-only; never stop queue processing
                print(f"[!] Alert row refresh skipped: {exc}")

            # Emergency notification for an incident that has grown into
            # Critical (announced once; new alerts are handled above).
            if emergency_notifier is not None:
                try:
                    store = data_store_for_status()
                    known = [
                        a for a in list(getattr(store, "alerts", []))
                        if emergency_notifier.is_known(a)
                    ] if store is not None else []
                    emergency_notifier.review(known, root=self.root.winfo_toplevel())
                except Exception as exc:
                    print(f"[!] Emergency escalation check skipped: {exc}")

            # -----------------------------------------------------
            # Batch statistics
            # -----------------------------------------------------

            if has_new_packets:

                self.app.packet_counts.append(
                    batch_packet_count
                )

                self.app.anomaly_counts.append(
                    batch_anomaly_count
                )

                if len(
                    self.app.packet_counts
                ) > self.app.MAX_BATCH_HISTORY:

                    del self.app.packet_counts[
                        :-self.app.MAX_BATCH_HISTORY
                    ]

                if len(
                    self.app.anomaly_counts
                ) > self.app.MAX_BATCH_HISTORY:

                    del self.app.anomaly_counts[
                        :-self.app.MAX_BATCH_HISTORY
                    ]

                # -------------------------------------------------
                # Use the BACKEND live decision as the single
                # source of truth.
                # -------------------------------------------------

                if latest_result is not None:

                    latest_is_anomaly = bool(
                        latest_result.get(
                            "is_anomaly",
                            False
                        )
                    )

                    live_decision = (
                        latest_result.get(
                            "live_decision",
                            "NORMAL"
                        )
                    )

                    if (
                        live_decision
                        == "CALIBRATING"
                    ):

                        self.app.active_threat_hold = False

                        self.app.active_alert_text = (
                            "Calibrating live detector..."
                        )

                        self.app.active_alert_color = (
                            "#FFC107"
                        )

                    elif latest_is_anomaly:

                        self.app.active_threat_hold = True

                    else:

                        self.app.active_threat_hold = False

                        self.app.active_alert_text = (
                            "System Normal"
                        )

                        self.app.active_alert_color = (
                            self.NORMAL_COLOR
                        )

                # -------------------------------------------------
                # Update visible fields.
                # -------------------------------------------------

                if (
                    latest_dr_score is not None
                    and hasattr(
                        self,
                        "lbl_dr_score"
                    )
                    and self.lbl_dr_score.winfo_exists()
                ):

                    try:

                        self.lbl_dr_score.config(
                            text=f"{float(latest_dr_score):.2f}"
                        )

                    except (
                        TypeError,
                        ValueError
                    ):

                        pass

                if (
                    latest_timestamp
                    and hasattr(
                        self,
                        "lbl_timestamp"
                    )
                    and self.lbl_timestamp.winfo_exists()
                ):

                    self.lbl_timestamp.config(
                        text=str(
                            latest_timestamp
                        )
                    )

                self.refresh_dashboard_display()

                if (
                    hasattr(self, "anomaly_canvas")
                    and self.anomaly_canvas.winfo_exists()
                ):
                    self.draw_anomaly_table(
                        self.anomaly_canvas
                    )

                self.draw_traffic_chart()

                self.draw_trend_chart()

                if (
                    hasattr(
                        self,
                        "flagged_canvas"
                    )
                    and self.flagged_canvas.winfo_exists()
                ):

                    self.draw_flagged_table(
                        self.flagged_canvas,
                        self.flagged_canvas.winfo_width(),
                        self.flagged_canvas.winfo_height()
                    )

        # ---------------------------------------------------------
        # Continue polling.
        # ---------------------------------------------------------

        if (
            hasattr(
                self,
                "root"
            )
            and self.root.winfo_exists()
        ):

            self.root.after(
                250,
                self._process_queue_batch
            )

    # =========================================================
    # DASHBOARD REFRESH
    # =========================================================

    def refresh_dashboard_display(self):

        try:
            self.refresh_summary_row()
        except tk.TclError:
            pass

        try:
            self.refresh_overview_panels()
        except tk.TclError:
            pass

        if (
            hasattr(
                self,
                "lbl_pipeline"
            )
            and self.lbl_pipeline.winfo_exists()
        ):

            self.lbl_pipeline.config(
                text=pipeline_status_text(
                    self.app.live_ids,
                    getattr(data_store_for_status(), "live_metrics", {})
                )
            )

        if (
            hasattr(
                self,
                "lbl_active_alert"
            )
            and self.lbl_active_alert.winfo_exists()
        ):

            self.lbl_active_alert.config(
                text=self.app.active_alert_text,
                fg=self.app.active_alert_color
            )

        if (
            hasattr(
                self,
                "lbl_realtime_alert"
            )
            and self.lbl_realtime_alert.winfo_exists()
        ):

            if self.app.threat_stream:

                self.lbl_realtime_alert.config(
                    text="\n".join(
                        self.app.threat_stream[:3]
                    ),
                    fg=self.ANOMALY_COLOR
                )

            else:

                self.lbl_realtime_alert.config(
                    text="No active threats",
                    fg=self.TEXT
                )

        if (
            hasattr(
                self,
                "lbl_live_results"
            )
            and self.lbl_live_results.winfo_exists()
        ):

            if self.app.active_threat_hold:

                self.lbl_live_results.config(
                    text="ANOMALY DETECTED",
                    fg=self.ANOMALY_COLOR
                )

            else:

                live_decision = (
                    self.app.active_alert_text
                )

                if (
                    "Calibrating"
                    in live_decision
                ):

                    self.lbl_live_results.config(
                        text="CALIBRATING",
                        fg=self.PAUSED_COLOR
                    )

                elif (
                    self.app.session_anomaly_count
                    + self.app.session_normal_count
                ) == 0:

                    # No model decision yet: don't claim the traffic is normal.
                    self.lbl_live_results.config(
                        text="NO DATA",
                        fg=self.TEXT
                    )

                else:

                    self.lbl_live_results.config(
                        text="NORMAL",
                        fg=self.NORMAL_COLOR
                    )

        if (
            hasattr(
                self,
                "lbl_monitoring_status"
            )
            and self.lbl_monitoring_status.winfo_exists()
        ):

            status_text = (
                self.app.control_state.upper()
            )

            status_color = (
                self.NORMAL_COLOR
                if self.app.control_state
                == "Active"

                else self.PAUSED_COLOR
                if self.app.control_state
                == "Paused"

                else self.OFF_COLOR
            )

            self.lbl_monitoring_status.config(
                text=status_text,
                fg=status_color
            )

        self.update_network_status()

    # =========================================================
    # INTERFACE SELECTOR
    # =========================================================

    def get_interface_options(self):

        return self.app.get_available_interfaces()

    def create_header_controls(self):
        """Monitoring status, interface selector and On/Off/Pause in the
        page header (same widgets, names and callbacks as the former
        dashboard panels). Returns the status panel for the caller."""

        old = getattr(self, "header_controls", None)

        if old is not None and old.winfo_exists():
            old.destroy()

        bg = self.HEADER_BG
        small = ("Roboto Condensed", 10)

        hc = tk.Frame(self.header, bg=bg)
        hc.place(x=290, y=6, width=700, height=76)
        self.header_controls = hc

        status_box = tk.Frame(hc, bg=bg)
        status_box.place(x=0, y=0, width=150, height=76)
        titled_row(status_box, "Monitoring", help_for("monitoring status"), bg, self.TEXT, small).pack(anchor="w")
        status_panel = tk.Frame(status_box, bg=self.DARK_BLUE, height=40)
        status_panel.pack(fill="x", pady=(4, 0))
        status_panel.pack_propagate(False)

        iface_box = tk.Frame(hc, bg=bg)
        iface_box.place(x=165, y=0, width=270, height=76)
        titled_row(iface_box, "Interface", help_for("selected interface"), bg, self.TEXT, small).pack(anchor="w")
        iface_panel = tk.Frame(iface_box, bg=self.DARK_BLUE, height=40)
        iface_panel.pack(fill="x", pady=(4, 0))
        iface_panel.pack_propagate(False)
        self.create_interface_selector(iface_panel)

        ctrl_box = tk.Frame(hc, bg=bg)
        ctrl_box.place(x=450, y=0, width=245, height=76)
        titled_row(ctrl_box, "Control", help_for("control actions"), bg, self.TEXT, small).pack(anchor="w")
        add_sound_toggle(ctrl_box, bg, self.TEXT, self.DARK_BLUE, small)
        ctrl_panel = tk.Frame(ctrl_box, bg=self.DARK_BLUE, height=40)
        ctrl_panel.pack(fill="x", pady=(4, 0))
        ctrl_panel.pack_propagate(False)
        self.create_control_actions(ctrl_panel)

        return status_panel

    def create_summary_row(
        self,
        parent,
        row
    ):
        """Level-2 live session counters (moved from the Reports page,
        which now shows evaluation results only)."""

        container = tk.Frame(parent, bg=self.BG)
        container.grid(row=row, column=0, columnspan=3, sticky="nsew", padx=6, pady=5)
        titled_row(container, "Session summary (live)", help_for("session summary"), self.BG,
                   self.TEXT, self.panel_font).pack(fill="x", pady=(0, 3))
        cards = tk.Frame(container, bg=self.BG)
        cards.pack(fill="x")
        self.summary_labels = {}

        for i, (key, title) in enumerate((("packets", "Packets captured"),
                                          ("flows", "Connections analysed"),
                                          ("normal", "Normal decisions"),
                                          ("anomaly", "Anomalous decisions"))):
            cards.grid_columnconfigure(i, weight=1, uniform="summary")
            card = tk.Frame(cards, bg=self.DARK_BLUE, height=62)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0))
            card.pack_propagate(False)
            value = tk.Label(card, text="0", font=self.panel_font, fg=self.TEXT, bg=self.DARK_BLUE)
            value.pack(pady=(8, 0))
            tk.Label(card, text=title, font=("Roboto Condensed", 10), fg=self.TEXT,
                     bg=self.DARK_BLUE).pack()
            self.summary_labels[key] = value

        self.refresh_summary_row()

    def refresh_summary_row(self):

        labels = getattr(self, "summary_labels", None)

        if not labels:
            return

        store = data_store_for_status()
        metrics = (getattr(store, "live_metrics", {}) or {}) if store is not None else {}
        values = {
            "packets": int(getattr(self.app, "captured_packet_count", 0) or 0),
            "flows": int(metrics.get("flows_scored", 0) or 0),
            "normal": int(getattr(self.app, "session_normal_count", 0) or 0),
            "anomaly": int(getattr(self.app, "session_anomaly_count", 0) or 0),
        }

        for key, label in labels.items():
            if label.winfo_exists():
                label.config(text=f"{values[key]:,}",
                             fg=self.ANOMALY_COLOR if key == "anomaly" and values[key] else self.TEXT)

    def clear_latest_decision(self):
        """After the session data is reset (interface switch or Off), show the
        empty state instead of the previous session's DR-Score and time.
        Display only; the next model decision fills them in again."""

        for attr, text in (("lbl_dr_score", "--"),
                           ("lbl_timestamp", getattr(self.app, "last_timestamp", "--:--:--"))):
            label = getattr(self, attr, None)
            if label is not None and label.winfo_exists():
                label.config(text=text)

    def create_interface_selector(
        self,
        parent
    ):

        panel = parent      # header panel (create_header_controls)

        available = self.get_interface_options()

        if not available:

            available = [
                self.app.selected_interface
            ]

        if (
            self.app.selected_interface
            not in available
        ):

            available.insert(
                0,
                self.app.selected_interface
            )

        self.interface_var = tk.StringVar(
            value=self.app.selected_interface
        )

        selector = tk.OptionMenu(
            panel,
            self.interface_var,
            *available,
            command=self.update_interface_status
        )

        selector.configure(
            font=self.panel_font,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            activebackground=self.ACTIVE_BLUE,
            activeforeground=self.TEXT,
            highlightthickness=0,
            bd=0,
            anchor="w"
        )

        selector["menu"].configure(
            font=self.panel_font,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            activebackground=self.ACTIVE_BLUE,
            activeforeground=self.TEXT
        )

        selector.pack(
            fill="both",
            expand=True,
            padx=6,
            pady=2
        )

        self.interface_selector = selector

    def update_interface_status(
        self,
        selected_interface
    ):

        selected_interface = str(
            selected_interface
        ).strip()

        if not selected_interface:
            return

        if (
            selected_interface
            ==
            self.app.selected_interface
        ):

            return

        was_active = (
            self.app.control_state
            == "Active"
        )

        self.app.stop_live_capture(
            reset_detector=True
        )

        self.app.selected_interface = (
            selected_interface
        )

        self.app.reset_all_data()

        self.clear_latest_decision()

        self.interface_var.set(
            selected_interface
        )

        self.update_network_status()

        self.refresh_dashboard_display()

        try:
            # device name / IP / MAC of the newly selected interface
            self.refresh_overview_panels(force_device=True)
        except tk.TclError:
            pass

        if was_active:

            self.app.start_live_capture()

    # =========================================================
    # CONTROL ACTIONS
    # =========================================================

    def create_control_actions(
        self,
        parent
    ):

        panel = parent      # header panel (create_header_controls)

        self.control_buttons = {}

        for action in (
            "On",
            "Off",
            "Pause"
        ):

            button = tk.Button(
                panel,
                text=action,
                font=self.panel_font,
                bg=self.DARK_BLUE,
                fg=self.TEXT,
                activebackground=self.ACTIVE_BLUE,
                activeforeground=self.TEXT,
                bd=0,
                relief="flat",
                cursor="hand2",
                command=lambda current_action=action:
                    self.update_control_status(
                        current_action
                    )
            )

            button.pack(
                side="left",
                fill="both",
                expand=True,
                padx=4,
                pady=4
            )

            self.control_buttons[
                action
            ] = button

        current_active = (
            "On"
            if self.app.control_state
            == "Active"

            else "Pause"
            if self.app.control_state
            == "Paused"

            else "Off"
        )

        self.control_buttons[
            current_active
        ].configure(
            bg=self.ACTIVE_BLUE
        )

    def update_control_status(
        self,
        action
    ):

        if action == "On":

            self.app.control_state = (
                "Active"
            )

            self.app.start_live_capture()

        elif action == "Pause":

            self.app.control_state = (
                "Paused"
            )

            self.app.stop_live_capture(
                reset_detector=False
            )

        elif action == "Off":

            self.app.control_state = (
                "Off"
            )

            self.app.stop_live_capture(
                reset_detector=True
            )

            self.app.reset_all_data()

            self.clear_latest_decision()

        self.update_network_status()

        self.refresh_dashboard_display()

        for (
            button_action,
            button
        ) in self.control_buttons.items():

            button.configure(
                bg=(
                    self.ACTIVE_BLUE
                    if button_action
                    == action
                    else self.DARK_BLUE
                )
            )

    # =========================================================
    # GENERIC PANEL
    # =========================================================

    def create_dashboard_panel(
        self,
        parent,
        title,
        row,
        column,
        height=100,
        columnspan=1
    ):

        container = tk.Frame(
            parent,
            bg=self.BG
        )

        container.grid(
            row=row,
            column=column,
            columnspan=columnspan,
            sticky="nsew",
            padx=6,
            pady=5
        )

        # Title with a "(?)" tooltip when help_texts.py explains it.
        label = titled_row(
            container,
            title,
            help_for(title),
            self.BG,
            self.TEXT,
            self.panel_font
        )

        label.pack(
            fill="x",
            pady=(0, 3)
        )

        panel = tk.Frame(
            container,
            bg=self.DARK_BLUE,
            height=height
        )

        panel.pack(
            fill="x"
        )

        panel.pack_propagate(
            False
        )

        return panel

    # =========================================================
    # ANOMALY TABLE
    # =========================================================

    def create_anomaly_table(
        self,
        parent,
        row,
        col,
        columnspan=1
    ):

        panel = (
            self.create_dashboard_panel(
                parent,
                "Recent confirmed anomalies (most urgent first)",
                row,
                col,
                height=238,
                columnspan=columnspan
            )
        )

        # Navigation to the full, filterable alert list (panel recommendation 3)
        bar = tk.Frame(panel, bg=self.DARK_BLUE)
        bar.pack(side="bottom", fill="x")
        tk.Label(
            bar,
            text="Urgency is a triage aid from the recorded evidence; categories are suspected, not confirmed.",
            bg=self.DARK_BLUE,
            fg="#AFC3D6",
            font=("Roboto Condensed", 9)
        ).pack(side="left", padx=8)
        tk.Button(
            bar,
            text="Open Alert Center",
            command=self.open_alert_center,
            bg="#0A192F",
            fg=self.TEXT,
            activebackground=self.ACTIVE_BLUE,
            bd=0,
            padx=10,
            pady=2,
            cursor="hand2",
            font=("Roboto Condensed", 10, "bold")
        ).pack(side="right", padx=6, pady=3)

        canvas = tk.Canvas(
            panel,
            bg=self.DARK_BLUE,
            highlightthickness=0
        )

        canvas.pack(
            fill="both",
            expand=True
        )

        self.anomaly_canvas = canvas

        # Click a row: the Alert Center shows why it was flagged.
        canvas.bind(
            "<Button-1>",
            lambda event: self.open_alert_center() if event.y > 34 else None
        )

        canvas.bind(
            "<Configure>",
            lambda event: self.draw_anomaly_table(
                canvas
            )
        )

        self.draw_anomaly_table(
            canvas
        )

    def draw_anomaly_table(
        self,
        canvas
    ):

        canvas.delete("all")

        width = canvas.winfo_width()

        if width <= 1:
            return

        # 2026-12-10 (owner request): Severity removed (urgency already
        # ranks it; DR-Score shown under the urgency), Anomaly Name +
        # Cause merged into Anomaly Description, IP beside the MAC.
        headers = [
            "Urgency / DR-Score",
            "Anomaly Type",
            "Anomaly Description",
            "MAC Address",
            "IP Address",
            "Suggested Action"
        ]

        header_h = 34      # headers wrap inside their own column

        column_widths = [
            width * 0.11,
            width * 0.14,
            width * 0.25,
            width * 0.13,
            width * 0.11,
            width * 0.26
        ]

        x = 0

        for index, header in enumerate(
            headers
        ):

            canvas.create_rectangle(
                x,
                0,
                x + column_widths[index],
                header_h,
                outline="#1E3A5F",
                fill="#0A192F"
            )

            canvas.create_text(
                x + 8,
                header_h / 2,
                text=header,
                anchor="w",
                width=max(column_widths[index] - 12, 30),
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    9,
                    "bold"
                )
            )

            x += column_widths[index]

        anomalies = getattr(
            self.app,
            "detected_anomalies",
            []
        )

        if not anomalies:

            canvas.create_text(
                width / 2,
                50,
                text="No confirmed anomalies",
                anchor="center",
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    10
                )
            )

            return

        y = header_h
        canvas_height = max(canvas.winfo_height(), 60)
        shown = 0

        def urgency_of_record(r):
            return r[5] if len(r) >= 6 and r[5] else ""

        ranks = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        # Most urgent first; the list is newest first and sorted() is
        # stable, so within a level the newest stays on top.
        ordered = sorted(
            anomalies,
            key=lambda r: ranks.get(urgency_of_record(r), 4)
        )

        for row_data in ordered[:3]:

            level = urgency_of_record(row_data)

            # (type, name, cause, dr_score, action[, urgency]); records made
            # without a DR-Score (older 3-field form) show "n/a", never a
            # guess, and records without a type are shown as unclassified.
            if len(row_data) == 3:
                row_data = (row_data[0], row_data[1], "n/a", row_data[2])
            if len(row_data) == 4:
                row_data = (category_cell({}),) + tuple(row_data)

            # Compact cause: its first (evidence) sentence. The full
            # cause and the type's explanation are in the Reports exports.
            cause = str(row_data[2])
            short_cause = cause.split(". ")[0] + ("." if ". " in cause else "")
            badge = (
                URGENCY_BADGES.get(level, "-").replace(" ", "\n", 1)
                if PANEL_FEATURES_ERROR is None else "-"
            )
            # Urgency already ranks severity, so the table shows the
            # urgency with the alert's highest DR-Score under it.
            dr_text = "n/a"
            if len(row_data) >= 8 and row_data[7] is not None:
                try:
                    dr_text = f"{float(row_data[7]):.2f}"
                except (TypeError, ValueError):
                    pass
            else:
                found = re.search(r"DR-Score ([0-9.]+)", str(row_data[3]))
                dr_text = found.group(1).rstrip(".") if found else "n/a"
            urgency_cell = f"{badge}\nDR-Score {dr_text}"
            mac = row_data[6] if len(row_data) >= 7 and row_data[6] else "Unavailable"
            ip = row_data[8] if len(row_data) >= 9 and row_data[8] else "Unavailable"
            # Anomaly Description = anomaly name (red) + its evidence (cause)
            cells = (urgency_cell, row_data[0], (row_data[1], short_cause), mac, ip, row_data[4])

            # Draw the text first, then size the row to its tallest
            # wrapped cell so long suggestions never overlap.
            items = []
            x = 0
            bottom = y + 20

            for index, value in enumerate(cells):

                parts = value if isinstance(value, tuple) else (value,)
                top = y + 4

                for part_index, part in enumerate(parts):

                    item = canvas.create_text(
                        x + 8,
                        top,
                        text=str(part),
                        anchor="nw",
                        width=max(column_widths[index] - 16, 20),
                        fill=(
                            URGENCY_COLORS.get(level, self.TEXT)
                            if index == 0 and PANEL_FEATURES_ERROR is None
                            else self.ANOMALY_COLOR
                            if index == 1 or (index == 2 and part_index == 0)
                            else self.TEXT
                        ),
                        font=(
                            "Roboto Condensed",
                            9,
                            "bold" if index == 0 else "normal"
                        )
                    )

                    items.append(item)
                    top = canvas.bbox(item)[3] + 2
                    bottom = max(bottom, canvas.bbox(item)[3])

                x += column_widths[index]

            row_bottom = bottom + 4

            if row_bottom > canvas_height and shown:
                # No room: say so instead of overlapping the panel edge.
                for item in items:
                    canvas.delete(item)
                canvas.create_text(
                    8,
                    y + 4,
                    anchor="nw",
                    fill=self.TEXT,
                    font=("Roboto Condensed", 9),
                    text=f"+{min(len(anomalies), 3) - shown} more confirmed anomalies (see Reports)"
                )
                break

            x = 0

            for index in range(len(cells)):

                canvas.create_rectangle(
                    x,
                    y,
                    x + column_widths[index],
                    row_bottom,
                    outline="#1E3A5F"
                )

                x += column_widths[index]

            shown += 1
            y = row_bottom

    # =========================================================
    # FLAGGED TRAFFIC
    # =========================================================

    def create_flagged_traffic_table(
        self,
        parent,
        row,
        column,
        columnspan=1
    ):

        container = tk.Frame(
            parent,
            bg=self.BG
        )

        container.grid(
            row=row,
            column=column,
            columnspan=columnspan,
            sticky="nsew",
            padx=6,
            pady=5
        )

        label = titled_row(
            container,
            "Flagged network traffic",
            help_for("flagged network traffic")
            + "\n\nColumns: Timestamp = when the connection was scored; Src IP / Dst IP = "
              "source and destination; Proto = protocol; DR-Score = discrimination and reconstruction "
              "score (displayed; severity levels come from the anomaly score); "
              "Alert = the model's decision for that connection (ANOMALY).",
            self.BG,
            self.TEXT,
            self.panel_font
        )

        label.pack(
            fill="x",
            pady=(0, 3)
        )

        table_frame = tk.Frame(
            container,
            bg=self.DARK_BLUE,
            height=140
        )

        table_frame.pack(
            fill="both",
            expand=True
        )

        table_frame.pack_propagate(
            False
        )

        self.flagged_canvas = tk.Canvas(
            table_frame,
            bg=self.CELL_BG,
            highlightthickness=0
        )

        self.flagged_canvas.pack(
            fill="both",
            expand=True,
            padx=8,
            pady=8
        )

        self.flagged_canvas.bind(
            "<Configure>",
            lambda event:
                self.draw_flagged_table(
                    self.flagged_canvas,
                    event.width,
                    event.height
                )
        )

    def draw_flagged_table(
        self,
        canvas,
        width,
        height
    ):

        canvas.delete("all")

        if width <= 1 or height <= 1:
            return

        columns = [
            "Timestamp",
            "Src IP",
            "Dst IP",
            "Proto",
            "DR-Score",
            "Alert"
        ]

        column_width = (
            width /
            len(columns)
        )

        header_height = 32
        row_height = 35

        canvas.create_rectangle(
            0,
            0,
            width,
            header_height,
            fill=self.DARK_BLUE,
            outline=""
        )

        for index, title in enumerate(
            columns
        ):

            x = (
                index *
                column_width
            )

            canvas.create_text(
                x + 6,
                header_height / 2,
                text=title,
                anchor="w",
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    11,
                    "bold"
                )
            )

        # Sourced from the persistent flagged_traffic_rows list (not
        # captured_packets) so confirmed anomalies remain on this table
        # even after normal traffic has pushed them out of the
        # short, MAX_PACKET_HISTORY-capped recent-packets history.
        flagged = [
            pkt
            for pkt in self.app.flagged_traffic_rows
            if len(pkt) > 5
            and pkt[5] == "ANOMALY"
        ]

        for row_index, pkt in enumerate(
            flagged[:6]
        ):

            y_pos = (
                header_height
                +
                row_index *
                row_height
                +
                row_height / 2
            )

            for col_index, value in enumerate(
                pkt
            ):

                x_pos = (
                    col_index *
                    column_width
                    + 6
                )

                text_color = (
                    self.ANOMALY_COLOR
                    if col_index == 5
                    and value == "ANOMALY"
                    else self.TEXT
                )

                # Compact dashboard table: time only (the full date and
                # time are on the Reports page and in the exports).
                shown = (
                    str(value)[-8:]
                    if col_index == 0
                    else str(value)
                )

                canvas.create_text(
                    x_pos,
                    y_pos,
                    text=shown,
                    anchor="w",
                    fill=text_color,
                    font=(
                        "Roboto Condensed",
                        10
                    )
                )

        if not flagged:

            canvas.create_text(
                width // 2,
                height // 2,
                text="No confirmed anomalies",
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    10
                )
            )

    # =========================================================
    # TRAFFIC VISUALIZATION
    # =========================================================

    def create_traffic_visualization_panel(
        self,
        parent,
        row,
        col
    ):

        panel = (
            self.create_dashboard_panel(
                parent,
                "Traffic activity visualization",
                row,
                col,
                height=200
            )
        )

        # Legend and axes (colours as drawn in draw_traffic_chart()).
        chart_caption(
            panel, self.DARK_BLUE, self.TEXT,
            legend=[(self.ACTIVE_BLUE, "Normal decisions"),
                    (self.ANOMALY_COLOR, "Anomaly decisions")],
            x_axis="last 10 screen updates with new decisions (oldest on the left)",
            y_axis="connections scored in that update",
            note="Bar height = connections the model scored in one update; the red part at the "
                 "bottom = how many of them were anomalous.",
            wrap=320
        ).pack(side="bottom", fill="x", padx=6, pady=(0, 4))

        self.traffic_canvas = tk.Canvas(
            panel,
            bg=self.CELL_BG,
            highlightthickness=0
        )

        self.traffic_canvas.pack(
            fill="both",
            expand=True,
            padx=6,
            pady=6
        )

        self.traffic_canvas.bind(
            "<Configure>",
            lambda event:
                self.draw_traffic_chart()
        )

        self.draw_traffic_chart()

    def draw_traffic_chart(self):

        if (
            not hasattr(
                self,
                "traffic_canvas"
            )
            or not self.traffic_canvas.winfo_exists()
        ):
            return

        canvas = self.traffic_canvas

        canvas.delete("all")

        width = canvas.winfo_width()
        height = canvas.winfo_height()

        if width <= 1 or height <= 1:
            return

        # Grid
        for y in range(
            20,
            height,
            25
        ):

            canvas.create_line(
                0,
                y,
                width,
                y,
                fill="#1E3A5F",
                dash=(2, 4)
            )

        counts = list(
            getattr(
                self.app,
                "packet_counts",
                [0] * 10
            )
        )

        if not counts:

            counts = [0]

        if max(counts) <= 0:

            # Empty state instead of an unexplained empty grid.
            canvas.create_text(
                width // 2,
                height // 2,
                text="No decisions yet - click On",
                fill=self.TEXT,
                font=("Roboto Condensed", 11)
            )

            return

        max_value = max(
            max(counts),
            1
        )

        bar_width = (
            width - 20
        ) / len(counts)

        anomaly_counts = list(
            getattr(
                self.app,
                "anomaly_counts",
                []
            )
        )

        for index, value in enumerate(
            counts
        ):

            value = max(
                int(value),
                0
            )

            x0 = (
                10
                +
                index *
                bar_width
                + 2
            )

            x1 = (
                x0
                +
                bar_width
                - 4
            )

            bar_height = (
                value /
                max_value
            ) * (
                height - 30
            )

            y0 = (
                height
                - 15
                - bar_height
            )

            y1 = (
                height
                - 15
            )

            canvas.create_rectangle(
                x0,
                y0,
                x1,
                y1,
                fill=self.ACTIVE_BLUE,
                outline=""
            )

            anomaly_count = (
                anomaly_counts[index]
                if index < len(
                    anomaly_counts
                )
                else 0
            )

            anomaly_count = max(
                0,
                min(
                    int(anomaly_count),
                    value
                )
            )

            if (
                value > 0
                and anomaly_count > 0
            ):

                anomaly_height = (
                    anomaly_count /
                    value
                ) * bar_height

                canvas.create_rectangle(
                    x0,
                    y1 - anomaly_height,
                    x1,
                    y1,
                    fill=self.ANOMALY_COLOR,
                    outline=""
                )

    # =========================================================
    # TREND CHART
    # =========================================================

    def create_trend_chart_panel(
        self,
        parent,
        row,
        col,
        columnspan=1
    ):

        panel = (
            self.create_dashboard_panel(
                parent,
                "DR-Score trend chart",
                row,
                col,
                height=140,
                columnspan=columnspan
            )
        )

        # Legend and axes (colours as drawn in draw_trend_chart()).
        chart_caption(
            panel, self.DARK_BLUE, self.TEXT,
            legend=[(self.NORMAL_COLOR, "Normal decision"),
                    (self.ANOMALY_COLOR, "Anomaly decision")],
            x_axis="last 20 decisions, oldest on the left",
            y_axis="DR-Score (scale fitted to the values shown; numbers at the edges are its "
                   "maximum and minimum)",
            wrap=1000
        ).pack(side="bottom", fill="x", padx=6, pady=(0, 3))

        self.trend_canvas = tk.Canvas(
            panel,
            bg=self.CELL_BG,
            highlightthickness=0
        )

        self.trend_canvas.pack(
            fill="both",
            expand=True,
            padx=6,
            pady=6
        )

        self.trend_canvas.bind(
            "<Configure>",
            lambda event:
                self.draw_trend_chart()
        )

        self.draw_trend_chart()

    def draw_trend_chart(self):

        if (
            not hasattr(
                self,
                "trend_canvas"
            )
            or not self.trend_canvas.winfo_exists()
        ):
            return

        canvas = self.trend_canvas

        canvas.delete("all")

        width = canvas.winfo_width()
        height = canvas.winfo_height()

        if width <= 1 or height <= 1:
            return

        # Grid
        for y in range(
            15,
            height,
            20
        ):

            canvas.create_line(
                0,
                y,
                width,
                y,
                fill="#1E3A5F",
                dash=(2, 4)
            )

        history = list(
            getattr(
                self.app,
                "dr_score_history",
                []
            )
        )

        if not history:

            canvas.create_text(
                width // 2,
                height // 2,
                text="Awaiting Traffic Data...",
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    10
                )
            )

            return

        anomaly_history = list(
            getattr(
                self.app,
                "dr_anomaly_history",
                []
            )
        )

        # Make sure both histories remain aligned.
        point_count = min(
            len(history),
            len(anomaly_history)
        )

        if point_count > 0:

            history = history[
                -point_count:
            ]

            anomaly_history = (
                anomaly_history[
                    -point_count:
                ]
            )

        else:

            return

        min_score = min(
            history
        )

        max_score = max(
            history
        )

        if (
            max_score ==
            min_score
        ):

            padding = max(
                abs(max_score) * 0.10,
                0.01
            )

        else:

            padding = (
                max_score -
                min_score
            ) * 0.10

        graph_min = (
            min_score -
            padding
        )

        graph_max = (
            max_score +
            padding
        )

        denominator = (
            graph_max -
            graph_min
        )

        if denominator <= 0:

            denominator = 1.0

        step = (
            (width - 30) /
            max(
                len(history) - 1,
                1
            )
        )

        points = []

        for index, value in enumerate(
            history
        ):

            try:

                value = float(value)

            except (
                TypeError,
                ValueError
            ):

                value = 0.0

            x = (
                15
                +
                index *
                step
            )

            normalized = (
                (value - graph_min)
                /
                denominator
            )

            y = (
                height
                - 15
                -
                normalized *
                (height - 30)
            )

            points.append(
                (x, y)
            )

        # -----------------------------------------------------
        # Line segments
        # -----------------------------------------------------

        for index in range(
            len(points) - 1
        ):

            is_anomaly = bool(
                anomaly_history[
                    index + 1
                ]
            )

            line_color = (
                self.ANOMALY_COLOR
                if is_anomaly
                else self.NORMAL_COLOR
            )

            canvas.create_line(
                points[index][0],
                points[index][1],
                points[index + 1][0],
                points[index + 1][1],
                fill=line_color,
                width=2
            )

        # -----------------------------------------------------
        # Points
        # -----------------------------------------------------

        for index, point in enumerate(
            points
        ):

            is_anomaly = bool(
                anomaly_history[index]
            )

            point_color = (
                self.ANOMALY_COLOR
                if is_anomaly
                else self.NORMAL_COLOR
            )

            canvas.create_oval(
                point[0] - 3,
                point[1] - 3,
                point[0] + 3,
                point[1] + 3,
                fill=point_color,
                outline=""
            )

        # -----------------------------------------------------
        # Labels
        # -----------------------------------------------------

        canvas.create_text(
            5,
            8,
            text=f"{graph_max:.3f}",
            fill=self.TEXT,
            anchor="nw",
            font=(
                "Roboto Condensed",
                8
            )
        )

        canvas.create_text(
            5,
            height - 8,
            text=f"{graph_min:.3f}",
            fill=self.TEXT,
            anchor="sw",
            font=(
                "Roboto Condensed",
                8
            )
        )

        latest = history[-1]

        canvas.create_text(
            width - 10,
            8,
            text=f"Latest: {latest:.4f}",
            fill=self.TEXT,
            anchor="ne",
            font=(
                "Roboto Condensed",
                9,
                "bold"
            )
        )


# =============================================================
# REPORTS PAGE
# =============================================================

class CyberSentryReports:

    BG = "#011425"
    DARK_BLUE = "#164979"
    ACTIVE_BLUE = "#2385C6"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    CELL_BG = "#061827"
    TEXT = "#D6DCE2"
    ACTIVE_TEXT = "#061425"

    def __init__(
        self,
        parent,
        app
    ):

        self.app = app

        self.root = (
            create_scrollable_page(
                parent,
                self.BG
            )
        )

        self.text_font = font.Font(
            family="Roboto Condensed",
            size=-20
        )

        self.small_text_font = font.Font(
            family="Roboto Condensed",
            size=-18
        )

        self.build_ui()

    # =========================================================
    # BUILD
    # =========================================================

    def build_ui(self):

        self.create_header()
        self.create_sidebar()
        self.create_top_buttons()
        self.create_confusion_matrix()
        # Reports = evaluation only (2026-11-24): the live session counters
        # moved to the Dashboard summary row; this shows the offline
        # per-traffic-type results from the same VERIFIED evaluation file.
        self.create_per_type_table()
        self.create_logs_table()

        try:

            make_responsive(
                self.root
            )

        except Exception as exc:

            print(
                f"[!] Reports responsive layout warning: {exc}"
            )

    # =========================================================
    # HEADER
    # =========================================================

    def create_header(self):

        header = tk.Frame(
            self.root,
            bg=self.HEADER_BG
        )

        self.header = header

        header.place(
            x=0,
            y=0,
            width=1440,
            height=88
        )

        self.header_border = tk.Frame(
            self.root,
            bg=self.BORDER_BLUE
        )

        self.header_border.place(
            x=0,
            y=86,
            width=1440,
            height=2
        )

        logo_path = os.path.join(
            BASE_DIR,
            "Cybersentry.png"
        )

        try:

            logo_image = Image.open(
                logo_path
            )

            max_width = 600
            max_height = 200

            original_width, original_height = (
                logo_image.size
            )

            scale = min(
                max_width / original_width,
                max_height / original_height
            )

            new_width = max(
                int(
                    original_width *
                    scale
                ),
                1
            )

            new_height = max(
                int(
                    original_height *
                    scale
                ),
                1
            )

            logo_image = (
                logo_image.resize(
                    (
                        new_width,
                        new_height
                    ),
                    Image.Resampling.LANCZOS
                )
            )

            self.cybersentry_logo = (
                ImageTk.PhotoImage(
                    logo_image
                )
            )

            logo_label = tk.Label(
                header,
                image=self.cybersentry_logo,
                bg=self.HEADER_BG,
                bd=0,
                highlightthickness=0
            )

            logo_label.place(
                x=10,
                y=(
                    86 -
                    new_height
                ) // 2
            )

        except Exception as exc:

            print(
                f"[!] Reports logo error: {exc}"
            )

        self.status_label = tk.Label(
            header,
            text="",
            bg=self.HEADER_BG,
            fg=self.TEXT,
            font=self.text_font
        )

        self.status_label.place(
            relx=1,
            rely=0.5,
            x=-24,
            y=0,
            anchor="e"
        )

        self.update_header_status()

    def update_header_status(self):

        interface = getattr(
            self.app,
            "selected_interface",
            "Unknown"
        )

        state = getattr(
            self.app,
            "control_state",
            "Unknown"
        )

        self.status_label.configure(
            text=header_text(interface, state)
        )

    # =========================================================
    # SIDEBAR
    # =========================================================

    def create_sidebar(self):

        self.sidebar, self.sidebar_buttons = build_sidebar(
            self.root,
            self.app,
            "Reports",
            self.text_font
        )
        self.reports_button = self.sidebar_buttons["Reports"]

    def create_sidebar_button(
        self,
        text,
        y,
        command
    ):

        button = tk.Button(
            self.sidebar,
            text=text,
            font=self.text_font,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            activebackground=self.DARK_BLUE,
            activeforeground=self.TEXT,
            bd=0,
            relief="flat",
            anchor="w",
            padx=30,
            cursor="hand2",
            command=command
        )

        button.place(
            x=22,
            y=y,
            width=225,
            height=75
        )

        return button

    # =========================================================
    # TOP BUTTONS
    # =========================================================

    def create_top_buttons(self):

        button_data = [
            (
                "Generate Report",
                self.generate_report
            ),
            (
                "Export PDF",
                self.export_pdf
            ),
            (
                "Export CSV",
                self.export_csv
            ),
            (
                "Report Status",
                self.report_status
            ),
            (
                "TON_IoT Replay",  # "...Demo" was clipped by the button width
                self.open_replay
            )
        ]

        start_x = 312
        start_y = 110

        button_width = 203
        button_height = 72
        gap = 15

        for index, (
            text,
            command
        ) in enumerate(
            button_data
        ):

            x = (
                start_x
                +
                index *
                (
                    button_width
                    +
                    gap
                )
            )

            button = tk.Button(
                self.root,
                text=text,
                font=self.text_font,
                bg=self.DARK_BLUE,
                fg=self.TEXT,
                activebackground=self.ACTIVE_BLUE,
                activeforeground=self.TEXT,
                bd=0,
                relief="flat",
                cursor="hand2",
                command=command
            )

            button.place(
                x=x,
                y=start_y,
                width=button_width,
                height=button_height
            )

    # =========================================================
    # CONFUSION MATRIX
    # =========================================================

    def create_confusion_matrix(self):

        self.matrix_title = tk.Label(
            self.root,
            text="Confusion Matrix - TON_IoT Test Set",
            bg=self.BG,
            fg=self.TEXT,
            font=self.text_font
        )
        self.matrix_title.place(
            x=315,
            y=200
        )

        place_help(
            self.root,
            (help_for("confusion matrix") or "") + "\n\n" + (help_for("evaluation metrics") or ""),
            x=1352,
            y=202,
            bg=self.BG
        )

        panel = tk.Frame(
            self.root,
            bg=self.DARK_BLUE
        )

        panel.place(
            x=312,
            y=230,
            width=1075,
            height=180
        )

        tk.Label(
            panel,
            text="Predicted: Normal",
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            font=self.text_font
        ).place(
            x=450,
            y=10
        )

        tk.Label(
            panel,
            text="Predicted: Anomaly",
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            font=self.text_font
        ).place(
            x=780,
            y=10
        )

        tk.Label(
            panel,
            text="Actual: Normal",
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            font=self.text_font
        ).place(
            x=140,
            y=55
        )

        tk.Label(
            panel,
            text="Actual: Anomaly",
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            font=self.text_font
        ).place(
            x=140,
            y=115
        )

        # Values come only from a VERIFIED offline evaluation of the
        # labelled TON_IoT test split (backend/evaluate_ton_iot.py).
        # The numbers that used to be hard-coded here were not traceable
        # to the deployed model, so they are no longer shown.
        self.offline_evaluation, offline_info = load_test_evaluation()

        tn_text, fp_text, fn_text, tp_text = confusion_cell_texts(
            self.offline_evaluation
        )

        if self.offline_evaluation:
            # The offline metrics were loaded but never shown on this page;
            # show them under the matrix and move the provenance to the title.
            m = offline_metric_texts(self.offline_evaluation)
            source_text = (
                f"Accuracy {m.get('Accuracy', 'n/a')}   |   "
                f"Precision {m.get('Precision', 'n/a')}   |   "
                f"Recall {m.get('Recall', 'n/a')}   |   "
                f"F1 {m.get('F1-Score', 'n/a')}   |   "
                f"ROC-AUC {m.get('ROC-AUC', 'n/a')}   |   "
                f"{m.get('FPR/FNR', '')}"
            )
            source_color = self.TEXT
            self.matrix_title.config(
                text=(
                    "Confusion Matrix and Metrics - "
                    + offline_info["source_line"]
                )
            )
        else:
            source_text = offline_info.replace("\n", "  ")
            source_color = "#FFC107"

        tk.Label(
            panel,
            text=source_text,
            bg=self.DARK_BLUE,
            fg=source_color,
            font=self.small_text_font,
            justify="left",
            anchor="w"
        ).place(
            x=10,
            y=150,
            width=1055,
            height=28
        )

        matrix_cells = [
            (
                350,
                40,
                tn_text
            ),
            (
                680,
                40,
                fp_text
            ),
            (
                350,
                100,
                fn_text
            ),
            (
                680,
                100,
                tp_text
            )
        ]

        for (
            x,
            y,
            display_text
        ) in matrix_cells:

            cell = tk.Frame(
                panel,
                bg=self.CELL_BG
            )

            cell.place(
                x=x,
                y=y,
                width=320,
                height=50
            )

            tk.Label(
                cell,
                text=display_text,
                bg=self.CELL_BG,
                fg=self.TEXT,
                font=(
                    "Roboto Condensed",
                    18,
                    "bold"
                )
            ).place(
                relx=0.5,
                rely=0.5,
                anchor="center"
            )

    # =========================================================
    # METRICS
    # =========================================================

    def create_per_type_table(self):

        titled_row(
            self.root,
            "Detection by traffic type - offline TON_IoT test split",
            help_for("per-type detection"),
            self.BG,
            self.TEXT,
            self.text_font
        ).place(x=315, y=425)

        table = tk.Frame(self.root, bg=self.DARK_BLUE)
        table.place(x=312, y=460, width=1075, height=250)

        per_type = (
            (self.offline_evaluation or {}).get("per_type", {})
            if getattr(self, "offline_evaluation", None) else {}
        )

        if not per_type:
            tk.Label(table, text="Not available: no VERIFIED offline evaluation file.",
                     bg=self.DARK_BLUE, fg="#FFC107", font=self.small_text_font).pack(expand=True)
            return

        for col in range(5):
            table.grid_columnconfigure(col, weight=1, uniform="pertype")

        for i, (name, v) in enumerate(sorted(per_type.items())):
            cell = tk.Frame(table, bg=self.CELL_BG)
            cell.grid(row=i // 5, column=i % 5, sticky="nsew", padx=6, pady=6)
            table.grid_rowconfigure(i // 5, weight=1)
            colour = "#FF4D4D" if name == "normal" else self.TEXT   # the app's anomaly colour
            tk.Label(cell, text=name, bg=self.CELL_BG, fg=self.TEXT,
                     font=self.small_text_font).pack(pady=(14, 0))
            tk.Label(cell, text=f"{v['flagged_rate'] * 100:.2f}% flagged", bg=self.CELL_BG, fg=colour,
                     font=("Roboto Condensed", 18, "bold")).pack()
            tk.Label(cell, text=f"n = {v['n']:,}" + ("  (false positive rate)" if name == "normal" else ""),
                     bg=self.CELL_BG, fg=self.TEXT, font=("Roboto Condensed", 10)).pack()

    def create_metrics(self):

        captured = int(
            getattr(
                self.app,
                "captured_packet_count",
                0
            )
        )

        evaluated = int(
            getattr(
                self.app,
                "evaluated_packet_count",
                0
            )
        )

        anomalies = int(
            getattr(
                self.app,
                "session_anomaly_count",
                0
            )
        )

        normals = int(
            getattr(
                self.app,
                "session_normal_count",
                0
            )
        )

        history = list(
            getattr(
                self.app,
                "dr_score_history",
                []
            )
        )

        avg_dr = (
            sum(history) /
            len(history)
            if history
            else 0.0
        )

        threat_ratio = (
            (
                anomalies /
                evaluated
            ) * 100
            if evaluated > 0
            else 0.0
        )

        metrics_data = [
            (
                "Live Packets Captured",
                str(captured),
                312,
                430
            ),
            (
                "Detected Anomalies",
                str(anomalies),
                675,
                430
            ),
            (
                "Normal Traffic",
                str(normals),
                1037,
                430
            ),
            (
                "Average DR-Score",
                f"{avg_dr:.2f}",
                312,
                600
            ),
            (
                "Session Status",
                (
                    "Active Monitoring"
                    if self.app.control_state
                    == "Active"
                    else self.app.control_state
                ),
                675,
                600
            ),
            (
                "Threat Ratio",
                f"{threat_ratio:.1f}%",
                1037,
                600
            )
        ]

        for (
            title,
            value,
            x,
            y
        ) in metrics_data:

            card = tk.Frame(
                self.root,
                bg=self.DARK_BLUE
            )

            card.place(
                x=x,
                y=y,
                width=350,
                height=155
            )

            place_help(
                card,
                {
                    "Live Packets Captured": "Packets captured on the selected interface in this "
                                             "session (live traffic only, not the offline evaluation).",
                    "Detected Anomalies": "Connections the model scored as anomalous in this session. "
                                          "Live traffic has no labels, so this is not an accuracy figure.",
                    "Normal Traffic": "Connections the model scored as normal in this session.",
                    "Average DR-Score": "Average DR-Score of the recent decisions (last 20). DR-Score is "
                                        "a severity indicator; it does not make the decision.",
                    "Session Status": "Current monitoring state (Off, Active or Paused).",
                    "Threat Ratio": "Share of this session's scored connections that the model marked "
                                    "anomalous. Not an accuracy figure.",
                }.get(title, ""),
                x=318,
                y=6,
                bg=self.DARK_BLUE
            )

            tk.Label(
                card,
                text=title,
                bg=self.DARK_BLUE,
                fg=self.TEXT,
                font=self.text_font
            ).pack(
                side="top",
                pady=15
            )

            value_font = font.Font(
                family="Roboto Condensed",
                size=-20,
                weight="bold"
            )

            value_color = (
                "#FF4D4D"
                if title
                == "Detected Anomalies"
                and anomalies > 0
                else self.TEXT
            )

            tk.Label(
                card,
                text=value,
                bg=self.DARK_BLUE,
                fg=value_color,
                font=value_font
            ).pack(
                side="top",
                pady=5
            )

    # =========================================================
    # REPORT VALIDATION
    # =========================================================

    def run_evaluation_pipeline(self):

        """
        Validate that there is live-session data available for
        report generation.

        This function does not claim to run a new ML evaluation.
        """

        return (
            self.app.captured_packet_count > 0
            or
            bool(
                self.app.captured_packets
            )
        )

    def show_popup(
        self,
        title,
        message
    ):

        if (
            "Aborted" in title
            or "Error" in title
        ):

            messagebox.showwarning(
                title,
                message
            )

        else:

            messagebox.showinfo(
                title,
                message
            )

    # =========================================================
    # PDF EXPORT
    # =========================================================

    def get_anomaly_details_for_packet(self, pkt):

        """Return stored anomaly metadata for a captured packet:
        (anomaly_type, evidence_strength, anomaly_name, explanation, cause,
        suggested_action)."""

        details = getattr(
            self.app,
            "confirmed_anomaly_details",
            []
        )

        if len(pkt) >= 6 and pkt[5] == "ANOMALY":

            packet_key = (
                str(pkt[0]),
                str(pkt[1]),
                str(pkt[2]),
                str(pkt[3]),
                str(pkt[4])
            )

            for item in details:

                item_key = (
                    str(item.get("timestamp", "")),
                    str(item.get("src_ip", "")),
                    str(item.get("dst_ip", "")),
                    str(item.get("proto", "")),
                    str(item.get("dr_score", ""))
                )

                if item_key == packet_key:
                    a_type, explanation = build_anomaly_type(item)
                    return (
                        a_type,
                        evidence_strength_of(item),
                        item.get("anomaly_name", "Confirmed Network Anomaly"),
                        explanation,
                        item.get("cause", "Live IDS decision gate confirmed anomalous network behavior."),
                        item.get("suggested_action", "Inspect the source/destination IPs and review the associated traffic/session before taking containment action.")
                    )

            # A connection of a confirmed alert: that alert's type and
            # explanation (the evidence is the incident's, not this row's).
            incident_id = getattr(self.app, "packet_incidents", {}).get(packet_key)
            row = getattr(self.app, "incident_rows", {}).get(incident_id)
            if row is not None:
                detail = row[1]
                a_type, explanation = build_anomaly_type(detail)
                return (
                    a_type,
                    evidence_strength_of(detail),
                    detail.get("anomaly_name", "Confirmed Network Anomaly"),
                    f"Part of confirmed alert #{incident_id}: {explanation}",
                    detail.get("cause", ""),
                    detail.get("suggested_action", "")
                )

            # An anomalous decision without confirmed-alert evidence.
            name, cause, action = build_anomaly_details({}, pkt, pkt[4])
            return (
                UNCLASSIFIED_TYPE,
                UNCLASSIFIED_STRENGTH,
                name,
                UNCLASSIFIED_FLOW_EXPLANATION,
                cause,
                action
            )

        return (
            "-",
            "-",
            "None",
            "-",
            "No confirmed anomaly",
            "No anomaly-specific action required"
        )

    # =========================================================
    # REPORT CONTENTS (panel recommendation 5)
    # =========================================================

    REPORT_SECTION_KEYS = (
        "header", "device", "session", "urgency", "alerts",
        "decisions", "protocols", "pipeline", "offline"
    )

    def _store_alerts(self):
        store = data_store_for_status()
        return list(getattr(store, "alerts", [])) if store is not None else []

    def _protocol_counts(self):
        """Session-wide packet counts by protocol (app.protocol_counts)."""
        return {
            k: v for k, v in dict(getattr(self.app, "protocol_counts", {}) or {}).items()
            if v
        }

    def _pipeline_rows(self):
        if PANEL_FEATURES_ERROR is not None:
            return []
        store = data_store_for_status()
        return report_export.pipeline_rows(getattr(store, "live_metrics", {}) if store is not None else {})

    def _device_rows(self):
        if PANEL_FEATURES_ERROR is not None:
            return []
        return device_info.device_summary(self.app.selected_interface, self.app.control_state)

    def _choose_sections(self, kind):
        """Selected section keys, or None when the user cancelled. Without
        the shared modules every original section is exported, as before."""

        if PANEL_FEATURES_ERROR is not None:
            return ["header", "session", "alerts", "decisions"]

        alerts = self._store_alerts() or getattr(self.app, "confirmed_anomaly_details", [])
        packets = getattr(self.app, "captured_packets", [])
        test, _ = load_test_evaluation()
        pipeline = self._pipeline_rows()
        protocols = self._protocol_counts()
        labels = report_export.SECTION_LABELS
        options = [
            ("header", labels["header"], True, True, ""),
            ("device", labels["device"], True, True, ""),
            ("session", "Live session summary (packets captured / evaluated, confirmed anomalies)", True, True, ""),
            ("urgency", labels["urgency"], bool(alerts), True, "" if alerts else "no confirmed alerts yet"),
            ("alerts", "Confirmed anomaly details (urgency, suspected category, evidence, cause, action)",
             True, True, ""),
            ("decisions", "Recent network traffic (latest connection records)", bool(packets), True,
             "" if packets else "no traffic records yet"),
            ("protocols", labels["protocols"], bool(protocols), False,
             "" if protocols else "no traffic records yet"),
            ("pipeline", labels["pipeline"], bool(pipeline), False,
             "" if pipeline else "monitoring has not run yet"),
            ("offline", labels["offline"], bool(test), False,
             "" if test else "no verified evaluation file"),
        ]
        return ask_sections(
            self.root, kind, options,
            colors={"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT}
        )

    # =========================================================
    # PDF EXPORT
    # =========================================================

    def export_pdf(self):

        if not REPORTLAB_AVAILABLE:

            messagebox.showerror(
                "PDF Export",
                "ReportLab is not installed."
            )

            return

        sections = self._choose_sections("pdf")

        if not sections:
            return

        want = set(sections)

        file_path = (
            filedialog.asksaveasfilename(
                defaultextension=".pdf",
                filetypes=[
                    (
                        "PDF Documents",
                        "*.pdf"
                    )
                ]
            )
        )

        if not file_path:
            return

        try:

            document = SimpleDocTemplate(
                file_path,
                pagesize=letter
            )

            styles = getSampleStyleSheet()

            title_style = ParagraphStyle(
                "ReportTitle",
                parent=styles["Heading1"],
                fontSize=16,
                spaceAfter=12
            )

            story = []
            number = [0]

            def heading(text):
                number[0] += 1
                return f"{number[0]}. {text}"

            if "header" in want:

                story.append(Paragraph("CyberSentry Security Report", title_style))
                story.append(Paragraph(
                    f"<b>Interface:</b> {escape(str(self.app.selected_interface))}", styles["Normal"]))
                story.append(Paragraph(
                    f"<b>Generated:</b> {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
                    f" by CyberSentry_single.py", styles["Normal"]))
                user = getattr(self.app, "current_user", None)
                if user:
                    story.append(Paragraph(
                        f"<b>Generated by user:</b> {escape(str(user.get('username', '')))} "
                        f"({escape(str(user.get('role', '')))})", styles["Normal"]))
                story.append(Spacer(1, 12))

            if "device" in want and PANEL_FEATURES_ERROR is None:
                story += report_export.pdf_device_section(
                    heading("Device and network interface"), self._device_rows(),
                    getattr(self.app, "current_user", None))

            if "session" in want:

                story.append(Paragraph(f"<b>{heading('Live session summary')}</b>", styles["Heading2"]))
                story.append(Paragraph(
                    f"<b>Packets Captured:</b> {self.app.captured_packet_count}", styles["Normal"]))
                story.append(Paragraph(
                    f"<b>Packets Evaluated:</b> {self.app.evaluated_packet_count}", styles["Normal"]))
                story.append(Paragraph(
                    f"<b>Confirmed Anomalies:</b> {self.app.session_anomaly_count}", styles["Normal"]))
                story.append(Spacer(1, 12))

            if "urgency" in want and PANEL_FEATURES_ERROR is None:
                story += report_export.pdf_urgency_section(
                    heading("Alert summary by urgency"), self._store_alerts())

            # -----------------------------------------------------
            # CONFIRMED ANOMALY SUMMARY
            # -----------------------------------------------------

            if "alerts" in want:

                story.append(Paragraph(f"<b>{heading('Confirmed Anomaly Summary')}</b>", styles["Heading2"]))

                anomaly_details = getattr(self.app, "confirmed_anomaly_details", [])
                ranks = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
                # most urgent first (stable: newest first within a level)
                ordered = sorted(anomaly_details[:10], key=lambda d: ranks.get(d.get("urgency", ""), 4))

                if ordered:

                    for detail in ordered:

                        a_type, explanation = build_anomaly_type(detail)

                        if detail.get("urgency"):
                            story.append(Paragraph(
                                f"<b>Urgency:</b> {escape(str(detail.get('urgency')))} "
                                f"(triage aid from the recorded evidence)", styles["Normal"]))
                        story.append(Paragraph(
                            f"<b>Anomaly Type (suspected):</b> {escape(a_type)} | "
                            f"<b>Evidence strength:</b> {escape(evidence_strength_of(detail))}",
                            styles["Normal"]))
                        story.append(Paragraph(
                            f"<b>Anomaly Name:</b> "
                            f"{escape(str(detail.get('anomaly_name', 'Confirmed Network Anomaly')))}",
                            styles["Normal"]))
                        story.append(Paragraph(f"<b>Explanation:</b> {escape(explanation)}", styles["Normal"]))
                        story.append(Paragraph(
                            f"<b>Cause:</b> {escape(str(detail.get('cause', 'Live IDS decision gate confirmed anomalous network behavior.')))}",
                            styles["Normal"]))
                        story.append(Paragraph(
                            f"<b>Suggested Action:</b> {escape(str(detail.get('suggested_action', 'Inspect the source/destination IPs and review the associated traffic/session before taking containment action.')))}",
                            styles["Normal"]))
                        story.append(Paragraph(
                            f"<b>Evidence:</b> {escape(str(detail.get('timestamp', '')))} | {escape(str(detail.get('src_ip', '')))} -> {escape(str(detail.get('dst_ip', '')))} | {escape(str(detail.get('proto', '')))} | Source MAC {escape(str(detail.get('src_mac') or 'Unavailable'))} | Severity {escape(str(detail.get('severity', '-')))} | DR-Score {escape(str(detail.get('dr_score', '')))}",
                            styles["Normal"]))
                        story.append(Spacer(1, 7))

                else:

                    story.append(Paragraph("No confirmed anomalies in this session.", styles["Normal"]))

                story.append(Spacer(1, 8))

            if "decisions" in want:

                story.append(Paragraph(f"<b>{heading('Recent Network Traffic')}</b>", styles["Heading2"]))

                packets = getattr(self.app, "captured_packets", [])

                if packets:

                    for pkt in packets:

                        if len(pkt) < 6:
                            continue

                        a_type, strength, name, explanation, cause, action = self.get_anomaly_details_for_packet(pkt)

                        line = (
                            f"Date &amp; Time: {escape(str(pkt[0]))} | "
                            f"Src: {escape(str(pkt[1]))} -> "
                            f"Dst: {escape(str(pkt[2]))} | "
                            f"Proto: {escape(str(pkt[3]))} | "
                            f"DR-Score: {escape(str(pkt[4]))} | "
                            f"Alert: {escape(str(pkt[5]))} | "
                            f"Anomaly Type: {escape(str(a_type))} | "
                            f"Evidence: {escape(str(strength))} | "
                            f"Anomaly Name: {escape(str(name))} | "
                            f"Explanation: {escape(str(explanation))} | "
                            f"Cause: {escape(str(cause))} | "
                            f"Suggested Action: {escape(str(action))}"
                        )

                        story.append(Paragraph(line, styles["BodyText"]))
                        story.append(Spacer(1, 5))

                else:

                    story.append(Paragraph("No recent packet records available.", styles["BodyText"]))

                story.append(Spacer(1, 8))

            if "protocols" in want and PANEL_FEATURES_ERROR is None:
                story += report_export.pdf_table_section(
                    heading("Protocol distribution"),
                    "Packets captured in this live session, by protocol.",
                    sorted(self._protocol_counts().items(), key=lambda kv: -kv[1]))

            if "pipeline" in want and PANEL_FEATURES_ERROR is None:
                story += report_export.pdf_table_section(
                    heading("Detection pipeline health"), "Live engine metrics for this session.",
                    self._pipeline_rows())

            if "offline" in want and PANEL_FEATURES_ERROR is None:
                story += report_export.pdf_offline_section(
                    heading("Offline model evaluation (labelled TON_IoT test split)"))

            document.build(story)

            messagebox.showinfo(
                "Export Success",
                f"PDF saved to:\n{file_path}"
            )

        except Exception as exc:

            messagebox.showerror(
                "Export Error",
                f"Failed to generate PDF:\n{exc}"
            )

    # =========================================================
    # GENERATE REPORT
    # =========================================================

    def generate_report(self):

        print(
            "[+] Validating CyberSentry live-session data..."
        )

        evaluation_success = (
            self.run_evaluation_pipeline()
        )

        if evaluation_success:

            print(
                "[+] Live-session data is ready."
            )

            self.show_popup(
                "Report Ready",
                "Current live-session data is ready to export."
            )

            self.export_pdf()

        else:

            print(
                "[-] No live-session data available."
            )

            self.show_popup(
                "Export Aborted",
                "No live-session packet data is available."
            )

    # =========================================================
    # CSV EXPORT
    # =========================================================

    def export_csv(self):

        sections = self._choose_sections("csv")

        if not sections:
            return

        want = set(sections)

        file_path = (
            filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[
                    (
                        "CSV Files",
                        "*.csv"
                    )
                ]
            )
        )

        if not file_path:
            return

        try:

            import csv

            packets = getattr(
                self.app,
                "captured_packets",
                []
            )

            anomaly_details = getattr(
                self.app,
                "confirmed_anomaly_details",
                []
            )

            with open(
                file_path,
                mode="w",
                newline="",
                encoding="utf-8"
            ) as file:

                writer = csv.writer(file)

                if "header" in want:
                    writer.writerow(["CyberSentry Security Report"])
                    writer.writerow(["Interface", self.app.selected_interface])
                    writer.writerow(["Generated", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                     "CyberSentry_single.py"])
                    writer.writerow(["Sections"] + [s for s in self.REPORT_SECTION_KEYS if s in want])
                    writer.writerow([])

                if "device" in want and PANEL_FEATURES_ERROR is None:
                    report_export.write_device_csv(writer, self._device_rows(),
                                                   getattr(self.app, "current_user", None))

                if "session" in want:
                    # Report-level summary makes it explicit that the
                    # exported report contains confirmed anomalies.
                    writer.writerow(["Packets Captured", self.app.captured_packet_count])
                    writer.writerow(["Packets Evaluated", self.app.evaluated_packet_count])
                    writer.writerow(["Confirmed Anomalies", self.app.session_anomaly_count])
                    writer.writerow([])

                if "urgency" in want and PANEL_FEATURES_ERROR is None:
                    report_export.write_urgency_csv(writer, self._store_alerts())

                if "alerts" in want:

                    writer.writerow([
                        "Confirmed Anomaly Details"
                    ])

                    writer.writerow([
                        "Urgency",
                        "Date & Time",
                        "Src IP",
                        "Dst IP",
                        "Proto",
                        "Source MAC",
                        "Severity",
                        "DR-Score",
                        "Anomaly Type (suspected)",
                        "Evidence Strength",
                        "Anomaly Name",
                        "Explanation",
                        "Cause",
                        "Suggested Action"
                    ])

                    ranks = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
                    ordered = sorted(anomaly_details[:10], key=lambda d: ranks.get(d.get("urgency", ""), 4))

                    if ordered:

                        for detail in ordered:

                            a_type, explanation = build_anomaly_type(detail)

                            writer.writerow([
                                detail.get("urgency", ""),
                                detail.get("timestamp", ""),
                                detail.get("src_ip", ""),
                                detail.get("dst_ip", ""),
                                detail.get("proto", ""),
                                detail.get("src_mac") or "Unavailable",
                                detail.get("severity", "-"),
                                detail.get("dr_score", ""),
                                a_type,
                                evidence_strength_of(detail),
                                detail.get("anomaly_name", "Confirmed Network Anomaly"),
                                explanation,
                                detail.get("cause", ""),
                                detail.get("suggested_action", "")
                            ])

                    else:

                        writer.writerow([
                            "-", "", "", "", "", "", "-", "",
                            "-",
                            "-",
                            "None",
                            "-",
                            "No confirmed anomaly",
                            "No anomaly-specific action required"
                        ])

                    writer.writerow([])

                if "decisions" in want:

                    writer.writerow(["Recent Network Traffic"])
                    writer.writerow([
                        "Date & Time",
                        "Src IP",
                        "Dst IP",
                        "Proto",
                        "DR-Score",
                        "Alert",
                        "Anomaly Type (suspected)",
                        "Evidence Strength",
                        "Anomaly Name",
                        "Explanation",
                        "Cause",
                        "Suggested Action",
                        "Status"
                    ])

                    for pkt in packets:

                        if len(pkt) < 6:
                            continue

                        is_anomaly = pkt[5] == "ANOMALY"
                        a_type, strength, name, explanation, cause, action = self.get_anomaly_details_for_packet(pkt)

                        status = (
                            "CONFIRMED ANOMALY"
                            if is_anomaly
                            else "No confirmed anomaly"
                        )

                        writer.writerow([
                            pkt[0],
                            pkt[1],
                            pkt[2],
                            pkt[3],
                            pkt[4],
                            pkt[5],
                            a_type,
                            strength,
                            name,
                            explanation,
                            cause,
                            action,
                            status
                        ])

                    writer.writerow([])

                if "protocols" in want and PANEL_FEATURES_ERROR is None:
                    report_export.write_protocols_csv(writer, self._protocol_counts())

                if "pipeline" in want and PANEL_FEATURES_ERROR is None:
                    report_export.write_pipeline_csv(writer, self._pipeline_rows())

                if "offline" in want and PANEL_FEATURES_ERROR is None:
                    report_export.write_offline_csv(writer)

            messagebox.showinfo(
                "Export CSV",
                f"CSV saved to:\n{file_path}"
            )

        except Exception as exc:

            messagebox.showerror(
                "CSV Export Error",
                f"Failed to export CSV:\n{exc}"
            )

    # =========================================================
    # LOG TABLE
    # =========================================================

    def create_logs_table(self):

        tk.Label(
            self.root,
            text="Live Evaluation & Captured Packet Logs",
            bg=self.BG,
            fg=self.TEXT,
            font=self.text_font
        ).place(
            x=315,
            y=815
        )

        table_frame = tk.Frame(
            self.root,
            bg=self.DARK_BLUE
        )

        table_frame.place(
            x=315,
            y=850,
            width=1072,
            height=130
        )

        self.reports_canvas = tk.Canvas(
            table_frame,
            bg=self.CELL_BG,
            highlightthickness=0
        )

        self.reports_canvas.pack(
            fill="both",
            expand=True,
            padx=6,
            pady=6
        )

        self.reports_canvas.bind(
            "<Configure>",
            lambda event:
                self.draw_reports_logs(
                    self.reports_canvas,
                    event.width,
                    event.height
                )
        )

    def draw_reports_logs(
        self,
        canvas,
        width,
        height
    ):

        canvas.delete("all")

        if width <= 1 or height <= 1:
            return

        columns = [
            "Timestamp",
            "Src IP",
            "Dst IP",
            "Proto",
            "DR-Score",
            "Result"
        ]

        column_width = (
            width /
            len(columns)
        )

        header_height = 28
        row_height = 28

        canvas.create_rectangle(
            0,
            0,
            width,
            header_height,
            fill=self.DARK_BLUE,
            outline=""
        )

        for index, title in enumerate(
            columns
        ):

            canvas.create_text(
                index * column_width + 8,
                header_height / 2,
                text=title,
                anchor="w",
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    10,
                    "bold"
                )
            )

        packets = getattr(
            self.app,
            "captured_packets",
            []
        )

        for index, pkt in enumerate(
            packets[:3]
        ):

            if len(pkt) < 6:
                continue

            y = (
                header_height
                +
                index * row_height
                +
                row_height / 2
            )

            for column_index, value in enumerate(
                pkt
            ):

                x = (
                    column_index *
                    column_width
                    + 8
                )

                text_color = (
                    "#FF4D4D"
                    if column_index == 5
                    and value == "ANOMALY"
                    else self.TEXT
                )

                canvas.create_text(
                    x,
                    y,
                    text=str(value),
                    anchor="w",
                    fill=text_color,
                    font=(
                        "Roboto Condensed",
                        9
                    )
                )

    # =========================================================
    # NAVIGATION
    # =========================================================

    def dashboard_clicked(self):

        self.app.show_page(
            "dashboard"
        )

    def reports_clicked(self):

        self.app.show_page(
            "reports"
        )

    def visualization_clicked(self):

        self.app.show_page(
            "visualization"
        )

    # =========================================================
    # STATUS
    # =========================================================

    def open_replay(self):
        """Labelled TON_IoT replay window (same window as dashboard.py)."""
        from replay_demo import open_replay_window

        def pipeline():
            ids = getattr(self.app, "live_ids", None)
            return getattr(getattr(ids, "detector", None), "pipeline", None)

        open_replay_window(
            self.root,
            pipeline_provider=pipeline,
            live_running=lambda: bool(getattr(self.app, "is_sniffing", False))
        )

    def report_status(self):

        captured = getattr(
            self.app,
            "captured_packet_count",
            0
        )

        evaluated = getattr(
            self.app,
            "evaluated_packet_count",
            0
        )

        anomalies = getattr(
            self.app,
            "session_anomaly_count",
            0
        )

        # This app keeps its own live counters; TON_IoT replay results live
        # in the replay session (backend/replay_source.py).
        try:
            from replay_source import current_session
            replay = current_session()
        except ImportError:
            replay = None
        replay_records = replay.snapshot() if replay else []
        replay_anomaly = sum(r.prediction == "ANOMALY" for r in replay_records)
        replay_normal = len(replay_records) - replay_anomaly

        messagebox.showinfo(
            "Report Status",
            (
                "CyberSentry session status\n\n"
                f"Packets captured: {captured}\n"
                f"Packets evaluated: {evaluated}\n"
                f"Confirmed anomalies: {anomalies}\n"
                f"Interface: {self.app.selected_interface}\n"
                f"Monitoring: {self.app.control_state}\n"
                f"TON_IoT replay decisions: "
                f"{replay_normal} normal, "
                f"{replay_anomaly} anomaly"
            )
        )


# =============================================================
# VISUALIZATION PAGE
# =============================================================

class CyberSentryVisualization:

    BG = "#011425"
    DARK_BLUE = "#164979"
    ACTIVE_BLUE = "#2385C6"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"

    TEXT = "#D6DCE2"
    ACTIVE_TEXT = "#061425"
    ACCENT = "#DFFF00"

    PANEL_BG = "#061827"

    NORMAL_COLOR = "#00FFCC"
    ANOMALY_COLOR = "#FF4D4D"

    # These are DISPLAY bands only.
    # They are not the IDS anomaly threshold.
    DR_LOW_MAX = 0.20
    DR_MEDIUM_MAX = 0.45
    DR_HIGH_MAX = 0.70

    def __init__(
        self,
        parent,
        app
    ):

        self.app = app

        self.root = (
            create_scrollable_page(
                parent,
                self.BG
            )
        )

        self.text_font = font.Font(
            family="Roboto Condensed",
            size=-20
        )

        self.small_text_font = font.Font(
            family="Roboto Condensed",
            size=-16
        )

        self.current_page = "Visualization"

        self.chart_canvases = {}

        self.build_ui()

        self._refresh_job = None

        self._schedule_refresh()

    # =========================================================
    # BUILD
    # =========================================================

    def build_ui(self):

        self.create_header()
        self.create_sidebar()
        self.create_top_buttons()
        self.create_visualization_panels()

        try:

            make_responsive(
                self.root
            )

        except Exception as exc:

            print(
                f"[!] Visualization responsive warning: {exc}"
            )

    # =========================================================
    # HEADER
    # =========================================================

    def create_header(self):

        header = tk.Frame(
            self.root,
            bg=self.HEADER_BG
        )

        self.header = header

        header.place(
            x=0,
            y=0,
            width=1440,
            height=88
        )

        tk.Frame(
            self.root,
            bg=self.BORDER_BLUE
        ).place(
            x=0,
            y=86,
            width=1440,
            height=2
        )

        logo_path = os.path.join(
            BASE_DIR,
            "Cybersentry.png"
        )

        try:

            logo_image = Image.open(
                logo_path
            )

            max_width = 600
            max_height = 200

            original_width, original_height = (
                logo_image.size
            )

            scale = min(
                max_width / original_width,
                max_height / original_height
            )

            new_width = max(
                int(
                    original_width *
                    scale
                ),
                1
            )

            new_height = max(
                int(
                    original_height *
                    scale
                ),
                1
            )

            logo_image = (
                logo_image.resize(
                    (
                        new_width,
                        new_height
                    ),
                    Image.Resampling.LANCZOS
                )
            )

            self.cybersentry_logo = (
                ImageTk.PhotoImage(
                    logo_image
                )
            )

            tk.Label(
                header,
                image=self.cybersentry_logo,
                bg=self.HEADER_BG,
                bd=0,
                highlightthickness=0
            ).place(
                x=10,
                y=(
                    86 -
                    new_height
                ) // 2
            )

        except Exception as exc:

            print(
                f"[!] Visualization logo error: {exc}"
            )

        self.status_label = tk.Label(
            header,
            text="",
            bg=self.HEADER_BG,
            fg=self.TEXT,
            font=self.text_font
        )

        self.status_label.place(
            relx=1,
            rely=0.5,
            x=-24,
            y=0,
            anchor="e"
        )

        self.update_header_status()

    def update_header_status(self):

        interface = getattr(
            self.app,
            "selected_interface",
            "Unknown"
        )

        state = getattr(
            self.app,
            "control_state",
            "Unknown"
        )

        self.status_label.config(
            text=header_text(interface, state)
        )

    # =========================================================
    # SIDEBAR
    # =========================================================

    def create_sidebar(self):

        self.sidebar, self.sidebar_buttons = build_sidebar(
            self.root,
            self.app,
            "Visualization",
            self.text_font
        )

    def on_show(self):
        """Called by the app each time this page is brought to the front."""

        self.update_header_status()
        self.refresh_charts()

    def create_sidebar_button(
        self,
        text,
        y,
        command
    ):

        button = tk.Button(
            self.sidebar,
            text=text,
            font=self.text_font,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            activebackground=self.DARK_BLUE,
            activeforeground=self.TEXT,
            bd=0,
            relief="flat",
            anchor="w",
            padx=30,
            cursor="hand2",
            command=command
        )

        button.place(
            x=15,
            y=y,
            width=225,
            height=75
        )

        return button

    # =========================================================
    # TOP BUTTON
    # =========================================================

    def create_top_buttons(self):

        self.legend_button = tk.Button(
            self.root,
            text="Severity Legend",
            font=self.text_font,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            activebackground=self.DARK_BLUE,
            activeforeground=self.TEXT,
            bd=0,
            relief="flat",
            cursor="hand2",
            command=self.open_severity_legend
        )

        self.legend_button.place(
            x=312,
            y=110,
            width=230,
            height=80
        )

    # =========================================================
    # PANELS
    # =========================================================

    def create_visualization_panels(self):

        self.chart_canvases[
            "dr_score"
        ] = self.create_chart_panel(
            "Live DR-Score Stream",
            312,
            225,
            500,
            330,
            self.draw_dr_score_graph
        )

        self.chart_canvases[
            "timeline"
        ] = self.create_chart_panel(
            "Live Traffic Timeline",
            830,
            225,
            500,
            330,
            self.draw_timeline_chart
        )

        self.chart_canvases[
            "severity"
        ] = self.create_chart_panel(
            "Live Anomaly Severity Distribution",
            312,
            600,
            500,
            330,
            self.draw_severity_chart
        )

        self.chart_canvases[
            "traffic"
        ] = self.create_chart_panel(
            "Live Protocol Distribution",
            830,
            600,
            500,
            330,
            self.draw_traffic_instance_chart
        )

    # Legend and axis captions for the four charts (colours as drawn by
    # draw_dr_score_graph / draw_timeline_chart / draw_severity_chart /
    # draw_traffic_instance_chart).
    def chart_info(self, title):

        info = {
            "Live DR-Score Stream": dict(
                legend=[(self.NORMAL_COLOR, "Normal decision"), (self.ANOMALY_COLOR, "Anomaly decision")],
                x_axis="last 20 decisions, oldest on the left",
                y_axis="DR-Score (scale fitted to the values shown)",
                note="Each point is one scored connection."),
            "Live Traffic Timeline": dict(
                legend=[(self.ACTIVE_BLUE, "Normal decisions"), (self.ANOMALY_COLOR, "Anomaly decisions")],
                x_axis="last 10 screen updates with new decisions (oldest on the left)",
                y_axis="connections scored in that update",
                note="The red part at the bottom of a bar = anomalous decisions in that update."),
            "Live Anomaly Severity Distribution": dict(
                legend=[(color, name) for name, _, color in SEVERITY_LEVELS],
                note="Share of the last 100 FLAGGED decisions at each severity level: how far the "
                     "anomaly score is above the trained threshold. Normal decisions have no severity; "
                     "severity never changes a decision."),
            "Live Protocol Distribution": dict(
                legend=[(self.NORMAL_COLOR, "Scored connections")],
                x_axis="protocol", y_axis="connections scored this session",
                note="Counts every scored connection by protocol, normal or anomalous."),
        }

        return info.get(title, {})

    def create_chart_panel(
        self,
        title,
        x,
        y,
        width,
        height,
        draw_func
    ):

        titled_row(
            self.root,
            title,
            help_for(title),
            self.BG,
            self.TEXT,
            self.small_text_font
        ).place(
            x=x,
            y=y - 24
        )

        panel = tk.Frame(
            self.root,
            bg=self.DARK_BLUE
        )

        panel.place(
            x=x,
            y=y,
            width=width,
            height=height
        )

        tk.Frame(
            panel,
            bg=self.ACCENT
        ).place(
            x=0,
            y=0,
            width=5,
            height=height
        )

        canvas = tk.Canvas(
            panel,
            bg=self.PANEL_BG,
            highlightthickness=0
        )

        caption_h = 76

        canvas.place(
            x=15,
            y=12,
            width=width - 30,
            height=height - 24 - caption_h
        )

        chart_caption(
            panel, self.DARK_BLUE, self.TEXT, wrap=width - 34,
            **self.chart_info(title)
        ).place(
            x=15,
            y=height - 8 - caption_h,
            width=width - 26,
            height=caption_h
        )

        canvas.bind(
            "<Configure>",
            lambda event,
            c=canvas,
            df=draw_func:
                df(c)
        )

        return canvas

    # =========================================================
    # REFRESH
    # =========================================================

    def _schedule_refresh(self):

        if (
            hasattr(
                self,
                "root"
            )
            and self.root.winfo_exists()
        ):

            self.refresh_charts()

            self._refresh_job = (
                self.root.after(
                    500,
                    self._schedule_refresh
                )
            )

    def refresh_charts(self):

        if (
            self.current_page
            !=
            "Visualization"
        ):

            return

        # Page is kept alive while another tab is showing; skip redraws
        # until it is visible again (on_show refreshes it immediately).
        if self.app.current_page is not self:

            return

        for (
            name,
            canvas
        ) in self.chart_canvases.items():

            if canvas.winfo_exists():

                try:

                    canvas.event_generate(
                        "<Configure>"
                    )

                except tk.TclError:

                    pass

        self.update_header_status()

    # =========================================================
    # DR SCORE
    # =========================================================

    def draw_dr_score_graph(
        self,
        canvas
    ):

        canvas.delete("all")

        width = canvas.winfo_width()
        height = canvas.winfo_height()

        if width <= 10 or height <= 10:
            return

        scores = list(
            getattr(
                self.app,
                "dr_score_history",
                []
            )
        )

        if not scores:

            canvas.create_text(
                width // 2,
                height // 2,
                text="Awaiting Live Packet Stream...",
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    11
                )
            )

            return

        # Grid
        for y in range(
            30,
            height - 30,
            40
        ):

            canvas.create_line(
                30,
                y,
                width - 15,
                y,
                fill="#1E3A5F",
                dash=(2, 4)
            )

        min_score = min(
            scores
        )

        max_score = max(
            scores
        )

        if (
            max_score ==
            min_score
        ):

            max_score = (
                min_score + 1.0
            )

        padding = (
            max_score -
            min_score
        ) * 0.10

        graph_min = (
            min_score -
            padding
        )

        graph_max = (
            max_score +
            padding
        )

        denominator = (
            graph_max -
            graph_min
        )

        if denominator <= 0:

            denominator = 1.0

        step = (
            (width - 55)
            /
            max(
                len(scores) - 1,
                1
            )
        )

        points = []

        for index, value in enumerate(
            scores
        ):

            value = float(
                value
            )

            x = (
                30
                +
                index *
                step
            )

            normalized = (
                value -
                graph_min
            ) / denominator

            y = (
                height
                - 30
                -
                normalized *
                (
                    height -
                    60
                )
            )

            points.append(
                (x, y)
            )

        anomaly_history = list(
            getattr(
                self.app,
                "dr_anomaly_history",
                []
            )
        )

        # Lines
        for index in range(
            len(points) - 1
        ):

            segment_anomaly = (
                index + 1
                <
                len(anomaly_history)
                and bool(
                    anomaly_history[
                        index + 1
                    ]
                )
            )

            canvas.create_line(
                points[index][0],
                points[index][1],
                points[index + 1][0],
                points[index + 1][1],
                fill=(
                    self.ANOMALY_COLOR
                    if segment_anomaly
                    else self.NORMAL_COLOR
                ),
                width=2
            )

        # Points
        for index, point in enumerate(
            points
        ):

            is_anomaly = (
                index <
                len(anomaly_history)
                and bool(
                    anomaly_history[
                        index
                    ]
                )
            )

            canvas.create_oval(
                point[0] - 3,
                point[1] - 3,
                point[0] + 3,
                point[1] + 3,
                fill=(
                    self.ANOMALY_COLOR
                    if is_anomaly
                    else self.NORMAL_COLOR
                ),
                outline=""
            )

        canvas.create_text(
            5,
            20,
            text=f"{graph_max:.2f}",
            fill=self.TEXT,
            anchor="w",
            font=(
                "Roboto Condensed",
                8
            )
        )

        canvas.create_text(
            5,
            height - 20,
            text=f"{graph_min:.2f}",
            fill=self.TEXT,
            anchor="w",
            font=(
                "Roboto Condensed",
                8
            )
        )

        canvas.create_text(
            width - 10,
            10,
            text=(
                f"Latest: "
                f"{float(scores[-1]):.4f}"
            ),
            fill=self.TEXT,
            anchor="ne",
            font=(
                "Roboto Condensed",
                9,
                "bold"
            )
        )

    # =========================================================
    # TIMELINE
    # =========================================================

    def draw_timeline_chart(
        self,
        canvas
    ):

        canvas.delete("all")

        width = canvas.winfo_width()
        height = canvas.winfo_height()

        if width <= 10 or height <= 10:
            return

        counts = list(
            getattr(
                self.app,
                "packet_counts",
                []
            )
        )

        if not counts or sum(counts) == 0:

            canvas.create_text(
                width // 2,
                height // 2,
                text="No Packet Traffic Captured",
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    11
                )
            )

            return

        anomaly_counts = list(
            getattr(
                self.app,
                "anomaly_counts",
                []
            )
        )

        bar_width = (
            width - 40
        ) / len(counts)

        max_count = max(
            max(counts),
            1
        )

        for index, count in enumerate(
            counts
        ):

            count = max(
                int(count),
                0
            )

            x0 = (
                25
                +
                index *
                bar_width
                +
                4
            )

            x1 = (
                x0
                +
                bar_width
                -
                8
            )

            bar_height = (
                count /
                max_count
            ) * (
                height - 60
            )

            y0 = (
                height
                - 30
                -
                bar_height
            )

            y1 = (
                height - 30
            )

            canvas.create_rectangle(
                x0,
                y0,
                x1,
                y1,
                fill=self.ACTIVE_BLUE,
                outline=""
            )

            anomaly_count = (
                anomaly_counts[index]
                if index <
                len(anomaly_counts)
                else 0
            )

            anomaly_count = max(
                0,
                min(
                    int(anomaly_count),
                    count
                )
            )

            if (
                count > 0
                and anomaly_count > 0
            ):

                anomaly_height = (
                    anomaly_count /
                    count
                ) * bar_height

                canvas.create_rectangle(
                    x0,
                    y1 - anomaly_height,
                    x1,
                    y1,
                    fill=self.ANOMALY_COLOR,
                    outline=""
                )

            canvas.create_text(
                (x0 + x1) / 2,
                y0 - 8,
                text=str(count),
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    8
                )
            )

            canvas.create_text(
                (x0 + x1) / 2,
                height - 15,
                text=str(
                    index + 1
                ),
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    8
                )
            )

    # =========================================================
    # SEVERITY
    # =========================================================

    def draw_severity_chart(
        self,
        canvas
    ):

        canvas.delete("all")

        width = canvas.winfo_width()
        height = canvas.winfo_height()

        if width <= 10 or height <= 10:
            return

        # Severity levels of the recent FLAGGED decisions (anomaly score
        # vs trained threshold); normal decisions have no severity.
        history = list(
            getattr(
                self.app,
                "severity_history",
                []
            )
        )

        if not history:

            canvas.create_text(
                width // 2,
                height // 2,
                text="No flagged decisions yet",
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    11
                )
            )

            return

        total = len(history)

        slices = [
            (
                name,
                history.count(name),
                color
            )
            for name, _, color in SEVERITY_LEVELS
        ]

        center_x = width // 3
        center_y = height // 2

        radius = min(
            width,
            height
        ) // 3

        start_angle = 0

        for (
            name,
            value,
            color
        ) in slices:

            if value <= 0:
                continue

            extent = (
                value /
                total
            ) * 360

            canvas.create_arc(
                center_x - radius,
                center_y - radius,
                center_x + radius,
                center_y + radius,
                start=start_angle,
                extent=extent,
                fill=color,
                outline=self.PANEL_BG
            )

            start_angle += extent

        canvas.create_oval(
            center_x - radius // 2,
            center_y - radius // 2,
            center_x + radius // 2,
            center_y + radius // 2,
            fill=self.PANEL_BG,
            outline=""
        )

        legend_x = (
            width * 2
        ) // 3 - 20

        for index, (
            name,
            value,
            color
        ) in enumerate(
            slices
        ):

            legend_y = (
                height // 5
                +
                index * 24
            )

            percentage = (
                int(
                    (
                        value /
                        total
                    ) * 100
                )
            )

            canvas.create_rectangle(
                legend_x,
                legend_y,
                legend_x + 12,
                legend_y + 12,
                fill=color,
                outline=""
            )

            canvas.create_text(
                legend_x + 20,
                legend_y + 6,
                text=f"{name}: {percentage}%",
                fill=self.TEXT,
                anchor="w",
                font=(
                    "Roboto Condensed",
                    9
                )
            )

    # =========================================================
    # PROTOCOL DISTRIBUTION
    # =========================================================

    def draw_traffic_instance_chart(
        self,
        canvas
    ):

        canvas.delete("all")

        width = canvas.winfo_width()
        height = canvas.winfo_height()

        if width <= 10 or height <= 10:
            return

        protocol_counts = getattr(
            self.app,
            "protocol_counts",
            {
                "TCP": 0,
                "UDP": 0,
                "ICMP": 0,
                "IP": 0,
                "OTHER": 0
            }
        )

        protocols = [
            "TCP",
            "UDP",
            "ICMP",
            "IP",
            "OTHER"
        ]

        volumes = [
            max(
                int(
                    protocol_counts.get(
                        proto,
                        0
                    )
                ),
                0
            )
            for proto in protocols
        ]

        if sum(volumes) == 0:

            canvas.create_text(
                width // 2,
                height // 2,
                text="Awaiting Protocol Data...",
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    11
                )
            )

            return

        max_volume = max(
            max(volumes),
            1
        )

        bar_height = (
            height - 40
        ) / len(protocols)

        for index, proto in enumerate(
            protocols
        ):

            y0 = (
                20
                +
                index *
                bar_height
                + 4
            )

            y1 = (
                y0
                +
                bar_height
                - 8
            )

            x0 = 60

            x1 = (
                x0
                +
                (
                    volumes[index] /
                    max_volume
                )
                *
                (
                    width -
                    130
                )
            )

            canvas.create_text(
                30,
                (
                    y0 + y1
                ) / 2,
                text=proto,
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    9
                )
            )

            canvas.create_rectangle(
                x0,
                y0,
                max(
                    x1,
                    x0 + 2
                ),
                y1,
                fill=self.NORMAL_COLOR,
                outline=""
            )

            canvas.create_text(
                x1 + 15,
                (
                    y0 + y1
                ) / 2,
                text=str(
                    volumes[index]
                ),
                fill=self.TEXT,
                font=(
                    "Roboto Condensed",
                    8
                )
            )

    # =========================================================
    # LEGEND
    # =========================================================

    def open_severity_legend(self):

        popup = tk.Toplevel(
            self.root
        )

        popup.title(
            "Severity Legend"
        )

        popup.geometry(
            "460x400"
        )

        popup.resizable(
            False,
            False
        )

        popup.configure(
            bg=self.BG
        )

        tk.Label(
            popup,
            text="Severity Legend",
            bg=self.BG,
            fg=self.TEXT,
            font=self.text_font
        ).place(
            x=25,
            y=25
        )

        tk.Label(
            popup,
            text=(
                "Severity applies only to flagged events: how far the\n"
                "anomaly score is above the trained threshold (cut-offs\n"
                "from the validation split). The DR-Score is displayed\n"
                "separately and does not set the severity."
            ),
            bg=self.BG,
            fg=self.TEXT,
            font=(
                "Roboto Condensed",
                11
            ),
            justify="left"
        ).place(
            x=25,
            y=70
        )

        legend_items = []
        lower = 0.0

        for name, upper, color in SEVERITY_LEVELS:

            span = (
                f"above threshold by {lower:.3f} - {upper:.3f}"
                if upper != float("inf")
                else f"above threshold by {lower:.3f} or more"
            )
            legend_items.append((f"{name}  ({span})", color))
            lower = upper

        for index, (
            name,
            color
        ) in enumerate(
            legend_items
        ):

            y = (
                170
                +
                index * 50
            )

            tk.Frame(
                popup,
                bg=color
            ).place(
                x=30,
                y=y,
                width=28,
                height=28
            )

            tk.Label(
                popup,
                text=name,
                bg=self.BG,
                fg=self.TEXT,
                font=self.small_text_font
            ).place(
                x=75,
                y=y + 2
            )

    # =========================================================
    # NAVIGATION
    # =========================================================

    def dashboard_clicked(self):

        self.app.show_page(
            "dashboard"
        )

    def reports_clicked(self):

        self.app.show_page(
            "reports"
        )

    def visualization_clicked(self):

        self.app.show_page(
            "visualization"
        )


# =============================================================
# DETECTION ENVIRONMENT PAGE (optional heavy network environment)
# =============================================================

class CyberSentryEnvironment:
    """This app's own Detection Environment page (header, sidebar,
    colours). The panel content is drawn by environment_tab.py and the
    generator is controlled by backend/environment_service.py."""

    BG = "#011425"
    DARK_BLUE = "#164979"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    TEXT = "#D6DCE2"

    def __init__(
        self,
        parent,
        app
    ):

        self.app = app

        self.root = create_scrollable_page(
            parent,
            self.BG
        )

        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.small_text_font = font.Font(family="Roboto Condensed", size=-16)
        self.title_font = font.Font(family="Roboto Condensed", size=-22, weight="bold")

        header = tk.Frame(self.root, bg=self.HEADER_BG)
        header.place(x=0, y=0, width=1440, height=88)

        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)

        try:
            logo_path = Path(__file__).resolve().parent / "Cybersentry.png"
            if logo_path.exists():
                logo_image = Image.open(logo_path)
                scale = min(600 / logo_image.width, 200 / logo_image.height)
                new_w = max(int(logo_image.width * scale), 1)
                new_h = max(int(logo_image.height * scale), 1)
                self.cybersentry_logo = ImageTk.PhotoImage(
                    logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS)
                )
                tk.Label(header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0,
                         highlightthickness=0).place(x=10, y=(86 - new_h) // 2)
        except Exception as exc:
            print(f"[!] Detection Environment logo error: {exc}")

        self.status_label = tk.Label(header, text="", bg=self.HEADER_BG, fg=self.TEXT, font=self.text_font)
        self.status_label.place(relx=1, rely=0.5, x=-24, y=0, anchor="e")
        self.on_show()

        self.sidebar, self.sidebar_buttons = build_sidebar(
            self.root,
            self.app,
            "Detection Environment",
            self.text_font
        )

        titled_row(self.root, "Detection Environment", help_for("detection environment"), self.BG,
                   self.TEXT, self.title_font).place(x=312, y=110, height=40)

        if build_environment_panel is not None and self.app.environment is not None:
            panel = build_environment_panel(
                self.root, self.app, self.app.environment,
                colors={"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT, "MUTED": "#AFC3D6"},
                fonts={"title": self.title_font, "text": self.text_font, "small": self.small_text_font}
            )
        else:
            panel = tk.Label(self.root, bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font,
                             text=f"Detection Environment unavailable: {ENVIRONMENT_IMPORT_ERROR}")

        panel.place(x=312, y=160, width=1075, height=820)

        try:
            make_responsive(self.root)
        except Exception as exc:
            print(f"[!] Detection Environment responsive layout warning: {exc}")

    def on_show(self):

        self.status_label.config(
            text=header_text(getattr(self.app, 'selected_interface', 'Unknown'),
                             getattr(self.app, 'control_state', 'Unknown'))
        )


# =============================================================
# ABOUT PAGE
# =============================================================

class CyberSentryAbout:
    """This app's own About page (header, sidebar, colours). The text is
    drawn by about_page.py, shared with dashboard.py."""

    BG = "#011425"
    DARK_BLUE = "#164979"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"
    TEXT = "#D6DCE2"

    def __init__(
        self,
        parent,
        app
    ):

        self.app = app

        self.root = create_scrollable_page(
            parent,
            self.BG,
            design_height=ABOUT_DESIGN_HEIGHT
        )

        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.body_font = font.Font(family="Roboto Condensed", size=-17)
        self.small_text_font = font.Font(family="Roboto Condensed", size=-15)
        self.title_font = font.Font(family="Roboto Condensed", size=-26, weight="bold")
        self.heading_font = font.Font(family="Roboto Condensed", size=-19, weight="bold")

        header = tk.Frame(self.root, bg=self.HEADER_BG)
        header.place(x=0, y=0, width=1440, height=88)

        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)

        try:
            logo_path = Path(__file__).resolve().parent / "Cybersentry.png"
            if logo_path.exists():
                logo_image = Image.open(logo_path)
                scale = min(600 / logo_image.width, 200 / logo_image.height)
                new_w = max(int(logo_image.width * scale), 1)
                new_h = max(int(logo_image.height * scale), 1)
                self.cybersentry_logo = ImageTk.PhotoImage(
                    logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS)
                )
                tk.Label(header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0,
                         highlightthickness=0).place(x=10, y=(86 - new_h) // 2)
        except Exception as exc:
            print(f"[!] About logo error: {exc}")

        self.status_label = tk.Label(header, text="", bg=self.HEADER_BG, fg=self.TEXT, font=self.text_font)
        self.status_label.place(relx=1, rely=0.5, x=-24, y=0, anchor="e")
        self.on_show()

        self.sidebar, self.sidebar_buttons = build_sidebar(
            self.root,
            self.app,
            "About",
            self.text_font
        )

        if build_about_panel is not None:
            panel = build_about_panel(
                self.root,
                colors={"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT, "MUTED": "#AFC3D6",
                        "ACCENT": "#7FC4F0"},
                fonts={"title": self.title_font, "heading": self.heading_font, "text": self.body_font,
                       "small": self.small_text_font},
                wrap=1010
            )
        else:
            panel = tk.Label(self.root, bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font,
                             text="About page unavailable (about_page.py not found).")

        panel.place(x=312, y=110, width=1075, height=ABOUT_DESIGN_HEIGHT - 140)

        try:
            make_responsive(self.root, design_height=ABOUT_DESIGN_HEIGHT)
        except Exception as exc:
            print(f"[!] About responsive layout warning: {exc}")

        canvas = getattr(self.root, "scroll_canvas", None)
        if canvas is not None:
            bind_mousewheel(panel, canvas)

    def on_show(self):

        self.status_label.config(
            text=header_text(getattr(self.app, 'selected_interface', 'Unknown'),
                             getattr(self.app, 'control_state', 'Unknown'))
        )


# =============================================================
# ACCOUNTS PAGE (panel recommendation 1)
# =============================================================

class CyberSentryAccounts(CyberSentryAbout):
    """Same header and sidebar as About; the body is account_page.py,
    shared with dashboard.py. Rules are in backend/account_store.py."""

    def __init__(
        self,
        parent,
        app
    ):

        self.app = app

        self.root = create_scrollable_page(
            parent,
            self.BG,
            design_height=ACCOUNTS_DESIGN_HEIGHT
        )

        self.text_font = font.Font(family="Roboto Condensed", size=-20)
        self.body_font = font.Font(family="Roboto Condensed", size=-17)
        self.small_text_font = font.Font(family="Roboto Condensed", size=-15)
        self.title_font = font.Font(family="Roboto Condensed", size=-26, weight="bold")

        header = tk.Frame(self.root, bg=self.HEADER_BG)
        header.place(x=0, y=0, width=1440, height=88)

        tk.Frame(self.root, bg=self.BORDER_BLUE).place(x=0, y=86, width=1440, height=2)

        try:
            logo_path = Path(__file__).resolve().parent / "Cybersentry.png"
            if logo_path.exists():
                logo_image = Image.open(logo_path)
                scale = min(600 / logo_image.width, 200 / logo_image.height)
                new_w = max(int(logo_image.width * scale), 1)
                new_h = max(int(logo_image.height * scale), 1)
                self.cybersentry_logo = ImageTk.PhotoImage(
                    logo_image.resize((new_w, new_h), Image.Resampling.LANCZOS)
                )
                tk.Label(header, image=self.cybersentry_logo, bg=self.HEADER_BG, bd=0,
                         highlightthickness=0).place(x=10, y=(86 - new_h) // 2)
        except Exception as exc:
            print(f"[!] Accounts logo error: {exc}")

        self.status_label = tk.Label(header, text="", bg=self.HEADER_BG, fg=self.TEXT, font=self.text_font)
        self.status_label.place(relx=1, rely=0.5, x=-24, y=0, anchor="e")

        self.sidebar, self.sidebar_buttons = build_sidebar(
            self.root,
            self.app,
            "Accounts",
            self.text_font
        )

        if PANEL_FEATURES_ERROR is None:
            self.panel = build_account_panel(
                self.root,
                self.app,
                colors={"BG": self.BG, "PANEL": self.DARK_BLUE, "TEXT": self.TEXT, "MUTED": "#AFC3D6"},
                fonts={"title": self.title_font, "text": self.body_font, "small": self.small_text_font},
                on_sign_out=self.app.sign_out
            )
        else:
            self.panel = tk.Label(self.root, bg=self.DARK_BLUE, fg=self.TEXT, font=self.text_font,
                                  text=f"Account management unavailable: {PANEL_FEATURES_ERROR}")

        self.panel.place(x=312, y=110, width=1075, height=760)

        try:
            make_responsive(self.root, design_height=ACCOUNTS_DESIGN_HEIGHT)
        except Exception as exc:
            print(f"[!] Accounts responsive layout warning: {exc}")

        self.on_show()

    def on_show(self):

        super().on_show()

        refresh = getattr(self.panel, "refresh", None)
        if refresh is not None:
            refresh()


# =============================================================
# MAIN CYBERSENTRY APPLICATION
# =============================================================

class CyberSentryApp:

    MAX_PACKET_HISTORY = 10
    MAX_DR_HISTORY = 20
    MAX_BATCH_HISTORY = 10

    # Flagged (ANOMALY) rows get their own, much larger history so they
    # are not evicted from the "Flagged network traffic" table just
    # because normal traffic keeps pushing captured_packets (capped at
    # MAX_PACKET_HISTORY = 10) forward. Set high so flagged rows
    # effectively persist for the whole session.
    MAX_FLAGGED_HISTORY = 5000

    def __init__(self):

        self.root = tk.Tk()

        self.root.title(
            "CyberSentry"
        )

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self.on_close
        )

        self.current_page = None

        self.window_mode = None

        # Dashboard / Visualization pages kept between tab switches.
        self.page_instances = {}

        # Monitoring starts Off (owner decision, 2026-11-21): capture begins
        # only when the user clicks On, as in dashboard.py. It used to start
        # automatically after login on the auto-detected interface.
        self.control_state = "Off"

        # -----------------------------------------------------
        # Queues
        # -----------------------------------------------------

        self.packet_queue = queue.Queue()

        # -----------------------------------------------------
        # UI history
        # -----------------------------------------------------

        self.captured_packets = []

        # Persistent, separately-capped store of flagged (ANOMALY) rows
        # only. Unlike captured_packets, this is never trimmed by the
        # arrival of new normal traffic -- rows are only removed once
        # MAX_FLAGGED_HISTORY is exceeded or on an explicit reset.
        self.flagged_traffic_rows = []

        self.detected_anomalies = []

        self.confirmed_anomaly_details = []

        self.threat_stream = []

        self.dr_score_history = []

        self.dr_anomaly_history = []

        self.packet_counts = [0] * 10

        self.anomaly_counts = [0] * 10

        # -----------------------------------------------------
        # Session counters
        # -----------------------------------------------------

        self.captured_packet_count = 0

        self.evaluated_packet_count = 0

        self.session_anomaly_count = 0

        self.session_normal_count = 0

        self.protocol_counts = {
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "IP": 0,
            "OTHER": 0
        }

        # -----------------------------------------------------
        # Threat state
        # -----------------------------------------------------

        self.active_threat_hold = False

        # Neutral until the model has made a decision.
        self.active_alert_text = (
            "No Confirmed Alerts"
        )

        self.active_alert_color = (
            "#00FFCC"
        )

        self.last_timestamp = (
            "--:--:--"
        )

        # -----------------------------------------------------
        # Live IDS
        # -----------------------------------------------------

        self.live_ids = None

        self.is_sniffing = False

        self.sniff_thread = None

        self.capture_lock = threading.Lock()

        # -----------------------------------------------------
        # Interface
        # -----------------------------------------------------

        self.selected_interface = (
            self.get_active_interface()
        )

        # -----------------------------------------------------
        # Pages
        # -----------------------------------------------------

        self.pages = {
            "login": CyberSentryLogin,
            "dashboard": CyberSentryDashboard,
            "reports": CyberSentryReports,
            "visualization": CyberSentryVisualization,
            "detection environment": CyberSentryEnvironment,
            "accounts": CyberSentryAccounts,
            "about": CyberSentryAbout
        }

        # Signed-in account (account_store public view; never the hash).
        self.current_user = None
        self.user_labels = []

        # Optional heavy network environment: disabled at start-up,
        # stopped in on_close() and at interpreter exit.
        self.environment = (
            HeavyEnvironmentService()
            if HeavyEnvironmentService is not None
            else None
        )

        # Keep the header's network description current (cached OS query).
        self.root.after(1500, self._refresh_header)

        self.show_page(
            "login"
        )

    # =========================================================
    # INTERFACE DISCOVERY
    # =========================================================

    @staticmethod
    def get_available_interfaces():

        if not SCAPY_AVAILABLE:
            return []

        interfaces = []

        # Adapters that can't carry the traffic being monitored.
        skip_words = (
            "virtual",
            "wan miniport",
            "bluetooth"
        )

        # Prefer Scapy's interface objects because on Windows
        # their "name" values are usually usable directly with sniff().
        try:

            for iface in conf.ifaces.values():

                name = getattr(
                    iface,
                    "name",
                    None
                )

                description = str(
                    getattr(iface, "description", "")
                ).lower()

                # Only real adapters with an IPv4 address.
                if (
                    not getattr(iface, "ip", None)
                    or any(word in description for word in skip_words)
                ):
                    continue

                if name:

                    name = str(
                        name
                    ).strip()

                    if (
                        name
                        and name not in interfaces
                    ):

                        interfaces.append(
                            name
                        )

        except Exception:

            pass

        # Fallback.
        if not interfaces:

            try:

                for name in get_if_list():

                    name = str(
                        name
                    ).strip()

                    if (
                        name
                        and name not in interfaces
                    ):

                        interfaces.append(
                            name
                        )

            except Exception:

                pass

        return interfaces

    @staticmethod
    def get_active_interface():

        if not SCAPY_AVAILABLE:

            return "Wi-Fi"

        # Try the adapter that actually reaches the network first.
        try:

            working_name = getattr(
                get_working_if(),
                "name",
                None
            )

            if working_name:

                return str(
                    working_name
                )

        except Exception:

            pass

        # Then Scapy's current interface.
        try:

            default_iface = conf.iface

            if default_iface:

                name = getattr(
                    default_iface,
                    "name",
                    None
                )

                if name:

                    return str(
                        name
                    )

                return str(
                    default_iface
                )

        except Exception:

            pass

        # Fallback to working interface.
        try:

            working = (
                get_working_if()
            )

            name = getattr(
                working,
                "name",
                None
            )

            if name:

                return str(
                    name
                )

        except Exception:

            pass

        interfaces = (
            CyberSentryApp
            .get_available_interfaces()
        )

        if interfaces:

            return interfaces[0]

        return "Wi-Fi"

    # Backward compatibility.
    @staticmethod
    def get_active_wifi_interface():

        return (
            CyberSentryApp
            .get_active_interface()
        )

    # =========================================================
    # RESET
    # =========================================================

    def reset_all_data(self):

        self.active_threat_hold = False

        # Neutral until the model has made a decision.
        self.active_alert_text = (
            "No Confirmed Alerts"
        )

        self.active_alert_color = (
            "#00FFCC"
        )

        self.last_timestamp = (
            "--:--:--"
        )

        self.captured_packets.clear()
        self.__dict__.get("packet_incidents", {}).clear()
        self.__dict__.get("severity_history", []).clear()

        self.flagged_traffic_rows.clear()

        self.detected_anomalies.clear()

        self.confirmed_anomaly_details.clear()

        getattr(self, "incident_rows", {}).clear()

        self.threat_stream.clear()

        self.dr_score_history.clear()

        self.dr_anomaly_history.clear()

        self.packet_counts = (
            [0] * 10
        )

        self.anomaly_counts = (
            [0] * 10
        )

        self.captured_packet_count = 0

        self.evaluated_packet_count = 0

        self.session_anomaly_count = 0

        self.session_normal_count = 0

        self.protocol_counts = {
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "IP": 0,
            "OTHER": 0
        }

        while True:

            try:

                self.packet_queue.get_nowait()

            except queue.Empty:

                break

    # =========================================================
    # PAGE HELPERS
    # =========================================================

    def show_dashboard(self):

        self.show_page(
            "dashboard"
        )

    def show_reports(self):

        self.show_page(
            "reports"
        )

    def show_visualization(self):

        self.show_page(
            "visualization"
        )

    # =========================================================
    # START LIVE CAPTURE
    # =========================================================

    def start_live_capture(self):

        if not SCAPY_AVAILABLE:

            print(
                "[ERROR] Scapy is unavailable."
            )

            return

        if (
            self.control_state
            != "Active"
        ):

            return

        try:
            from replay_source import replay_running
        except ImportError:
            replay_running = None

        if replay_running is not None and replay_running():
            # Live capture and the TON_IoT replay are kept apart, so
            # replayed records never mix with live decisions.
            print("[*] TON_IoT replay is running; live capture not started.")
            return

        with self.capture_lock:

            if self.is_sniffing:

                return

            if LiveNetworkIDS is None:

                print(
                    "[ERROR] LiveNetworkIDS is unavailable."
                )

                if LIVE_IDS_IMPORT_ERROR:

                    print(
                        f"[ERROR] Import details: "
                        f"{LIVE_IDS_IMPORT_ERROR}"
                    )

                return

            # -------------------------------------------------
            # Initialize the live detector once per session.
            # -------------------------------------------------

            if self.live_ids is None:

                try:

                    print(
                        "[*] Initializing MAD-GAN live detector..."
                    )

                    if create_live_ids is not None:
                        # v2 (redesigned) or v1 (original) pipeline and the
                        # model, per System Code/config/live_settings.json.
                        self.live_ids = create_live_ids(
                            interface=self.selected_interface,
                            ui_callback=self._on_madgan_result,
                            controller=sniffer_controller,
                            v1_class=LiveNetworkIDS
                        )
                    else:
                        self.live_ids = (
                            LiveNetworkIDS(
                                interface=self.selected_interface,
                                ui_callback=self._on_madgan_result
                            )
                        )

                except Exception as exc:

                    print(
                        "[ERROR] Failed to initialize "
                        f"MAD-GAN detector: {exc}"
                    )

                    self.live_ids = None

                    # The dashboard used to keep showing ACTIVE with
                    # nothing being captured; show the reason and Off.
                    self.control_state = "Off"

                    messagebox.showerror(
                        "CyberSentry could not start monitoring",
                        f"The detection model could not be loaded:\n\n{exc}\n\n"
                        "Check that the files in 'System Code\\model' are "
                        "present and unmodified (restore them from the "
                        "backup if needed), then start CyberSentry again."
                    )

                    return

            self.is_sniffing = True

            if sniffer_controller is not None:

                sniffer_controller.set_state(
                    "ON"
                )

            interface_name = (
                self.selected_interface
            )

            self.sniff_thread = (
                threading.Thread(
                    target=self._sniff_worker,
                    args=(interface_name,),
                    daemon=True,
                    name="CyberSentrySniffer"
                )
            )

            self.sniff_thread.start()

        print(
            f"[*] Live packet capture started on "
            f"{self.selected_interface}"
        )

    # =========================================================
    # STOP LIVE CAPTURE
    # =========================================================

    def stop_live_capture(
        self,
        reset_detector=False
    ):

        with self.capture_lock:

            self.is_sniffing = False

            if sniffer_controller is not None:

                sniffer_controller.set_state(
                    "OFF"
                )

        thread = self.sniff_thread

        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):

            thread.join(
                timeout=2.0
            )

        self.sniff_thread = None

        # v2: finish and score the flows that were still open, in the
        # background (nothing pending is silently discarded at Off).
        # When the detector is reset, use shutdown() instead: it does the
        # same finishing and then stops the engine's worker threads. Before
        # (2026-11-24 fix), discarded engines kept running: 3 threads leaked
        # per On/Off cycle and their metrics thread kept overwriting the new
        # engine's live_metrics with stale counts.
        old_ids = self.live_ids
        finish = getattr(old_ids, "finish_pending", None)
        shutdown = getattr(old_ids, "shutdown", None)

        if reset_detector and callable(shutdown):

            threading.Thread(
                target=shutdown,
                daemon=True,
                name="CyberSentryShutdownEngine"
            ).start()

        elif callable(finish):

            threading.Thread(
                target=finish,
                daemon=True,
                name="CyberSentryFinishFlows"
            ).start()

        if reset_detector:

            self.live_ids = None

        print(
            "[*] Live packet capture stopped."
        )

    # =========================================================
    # SCAPY WORKER
    # =========================================================

    def _sniff_worker(
        self,
        iface_name
    ):

        if not SCAPY_AVAILABLE:

            return

        try:

            print(
                "[*] Sniffer worker active on "
                f"{iface_name}"
            )

            # timeout lets the loop notice OFF without waiting
            # indefinitely for another packet.
            while (
                self.is_sniffing
                and self.control_state == "Active"
            ):

                sniff(
                    iface=iface_name,
                    filter="ip",
                    prn=self._process_live_packet,
                    store=False,
                    timeout=1
                )

        except PermissionError:

            print(
                "[ERROR] Scapy requires "
                "Administrative privileges on Windows."
            )

            self._report_capture_error(
                iface_name,
                "Permission denied. Run CyberSentry as Administrator, "
                "or reinstall Npcap without the 'Administrators only' option."
            )

        except Exception as exc:

            print(
                f"[ERROR] Live capture failed on "
                f"{iface_name}: {exc}"
            )

            self._report_capture_error(
                iface_name,
                str(exc)
            )

        finally:

            self.is_sniffing = False

            if sniffer_controller is not None:

                sniffer_controller.set_state(
                    "OFF"
                )

            print(
                "[*] Sniffer worker stopped."
            )
    
    def _report_capture_error(
        self,
        iface_name,
        message
    ):
        """Called from the sniffer thread; shows the error on the UI thread."""

        try:

            self.root.after(
                0,
                lambda: self._show_capture_error(
                    iface_name,
                    message
                )
            )

        except (RuntimeError, tk.TclError):

            pass

    def _show_capture_error(
        self,
        iface_name,
        message
    ):

        # Capture is not running, so don't keep showing "Active".
        self.control_state = "Off"

        dashboard = self.page_instances.get(
            "dashboard"
        )

        if dashboard is not None:

            try:

                dashboard.update_network_status()
                dashboard.refresh_dashboard_display()

                for action, button in dashboard.control_buttons.items():

                    button.configure(
                        bg=(
                            dashboard.ACTIVE_BLUE
                            if action == "Off"
                            else dashboard.DARK_BLUE
                        )
                    )

            except (AttributeError, tk.TclError):

                pass

        messagebox.showerror(
            "Live capture failed",
            f"Could not capture on '{iface_name}':\n\n{message}\n\n"
            "Pick another interface and click On again. "
            "Npcap must be installed.",
            parent=self.root
        )

    # =========================================================
    # PACKET CALLBACK FROM SCAPY
    # =========================================================

    def _process_live_packet(
        self,
        packet
    ):

        if not self.is_sniffing:
            return

        if (
            self.control_state
            != "Active"
        ):
            return

        if not packet.haslayer(IP):
            return

        self.captured_packet_count += 1

        if self.live_ids is None:
            return

        self.live_ids.packet_callback(
            packet
        )

    # =========================================================
    # MAD-GAN RESULT CALLBACK
    # =========================================================

    def _on_madgan_result(
        self,
        payload
    ):

        if (
            self.control_state
            not in (
                "Active",
                "Paused"
            )
        ):

            return

        if not isinstance(
            payload,
            dict
        ):

            return

        result = payload.get(
            "result",
            {}
        )

        if not isinstance(
            result,
            dict
        ):

            result = {}

        src_ip = payload.get(
            "src_ip",
            "-"
        )

        dst_ip = payload.get(
            "dst_ip",
            "-"
        )

        proto_num = payload.get(
            "proto",
            0
        )

        is_anomaly = bool(
            result.get(
                "is_anomaly",
                False
            )
        )

        # IMPORTANT:
        # DR-Score is the displayed metric.
        # The actual anomaly decision is the backend's
        # result["is_anomaly"] after its live gate.
        score = result.get(
            "dr_score",
            0.0
        )

        try:

            score = float(
                score
            )

        except (
            TypeError,
            ValueError
        ):

            score = 0.0

        # Full date and time of the decision as recorded by the live engine
        # (the same value as in the flow log). Before 2026-11-24 this was the
        # UI receipt time without a date. Fallback for the v1 pipeline,
        # which has no recorded decision time: the time the result arrived.
        timestamp = (
            result.get("decision_time")
            or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )

        proto = {
            6: "TCP",
            17: "UDP",
            1: "ICMP"
        }.get(
            proto_num,
            "IP"
        )

        if proto not in self.protocol_counts:

            self.protocol_counts[
                "OTHER"
            ] += 1

        else:

            self.protocol_counts[
                proto
            ] += 1

        dr_score_text = (
            f"{score:.2f}"
        )

        alert_str = (
            "ANOMALY"
            if is_anomaly
            else "NORMAL"
        )

        pkt_entry = (
            timestamp,
            src_ip,
            dst_ip,
            proto,
            dr_score_text,
            alert_str
        )

        self.evaluated_packet_count += 1

        self.packet_queue.put(
            (
                timestamp,
                dr_score_text,
                result,
                pkt_entry
            )
        )

    # =========================================================
    # PAGE SWITCHING
    # =========================================================

    # (width, height, min_width, min_height, background) per window mode
    WINDOW_MODES = {
        "login": (980, 720, 850, 600, "#f1f1f3"),
        "app": (1440, 1024, 1100, 720, "#011425"),
    }

    # Pages kept alive between tab switches (instant switching; their
    # refresh loops keep running). Reports is rebuilt each time it is
    # opened because it renders its tables and metrics on creation.
    CACHED_PAGES = ("dashboard", "visualization", "detection environment", "about")

    # =========================================================
    # SIGNED-IN USER (panel recommendation 1)
    # =========================================================

    def refresh_user_labels(self):
        """Sidebar 'Signed in' line on every page that still exists."""

        alive = []

        for label in self.user_labels:
            try:
                if label.winfo_exists():
                    set_user_label(label, self.current_user)
                    alive.append(label)
            except tk.TclError:
                pass

        self.user_labels[:] = alive

    def sign_out(self):
        """Switch monitoring Off (as the Off button does), forget the
        signed-in user and return to the login screen."""

        if self.control_state != "Off":
            dashboard = self.page_instances.get("dashboard")
            try:
                if dashboard is not None:
                    dashboard.update_control_status("Off")
                else:
                    self.control_state = "Off"
                    self.stop_live_capture(reset_detector=True)
            except tk.TclError:
                self.control_state = "Off"
                self.stop_live_capture(reset_detector=True)

        self.current_user = None
        self.refresh_user_labels()
        self.show_page("login")

    @staticmethod
    def page_container(page):

        # Scrollable pages live inside a viewport frame; destroying or
        # hiding only page.root would leave that viewport behind.
        return getattr(
            page.root,
            "scroll_viewport",
            page.root
        )

    def set_window_mode(
        self,
        mode
    ):
        """Resize and center the window only when switching login <-> app."""

        if mode == self.window_mode:
            return

        self.window_mode = mode

        width, height, min_w, min_h, background = (
            self.WINDOW_MODES[mode]
        )

        self.root.state(
            "normal"
        )

        self.root.minsize(
            min(min_w, self.root.winfo_screenwidth() - 80),
            min(min_h, self.root.winfo_screenheight() - 120)
        )

        self.root.resizable(
            True,
            True
        )

        self.root.configure(
            bg=background
        )

        # Centered size is also what "Restore Down" returns to.
        center_window(
            self.root,
            width,
            height
        )

        if mode == "app":

            # Apply the centered position before maximizing, so it sticks.
            self.root.update_idletasks()

            # Main dashboard opens maximized
            # (fills the screen, taskbar stays visible).
            self.root.state(
                "zoomed"
            )

    def show_page(
        self,
        page_name
    ):

        if page_name not in self.pages:

            raise ValueError(
                f"Unknown page: {page_name}"
            )

        previous = self.current_page

        self.set_window_mode(
            "login" if page_name == "login" else "app"
        )

        # -----------------------------------------------------
        # Reuse a kept page, or create a new one
        # -----------------------------------------------------

        page = self.page_instances.get(
            page_name
        )

        if page is not None and previous is page:
            return

        if page is None:

            page = self.pages[page_name](
                self.root,
                self
            )

            if page_name in self.CACHED_PAGES:

                self.page_instances[
                    page_name
                ] = page

        else:

            container = self.page_container(
                page
            )

            container.place(
                x=0,
                y=0,
                relwidth=1,
                relheight=1
            )

            container.lift()

            if hasattr(page, "on_show"):
                page.on_show()

        self.current_page = page

        # -----------------------------------------------------
        # Hide or remove the old page only after the new one is
        # in place, so the switch has no blank flash.
        # -----------------------------------------------------

        if previous is not None and previous is not page:

            try:

                old_container = self.page_container(
                    previous
                )

                if previous in self.page_instances.values():

                    old_container.place_forget()

                elif old_container.winfo_exists():

                    old_container.destroy()

            except (
                tk.TclError,
                AttributeError
            ):

                pass

    # =========================================================
    # APPLICATION CLOSE
    # =========================================================

    def _refresh_header(self):

        page = self.current_page

        try:
            if hasattr(page, "update_network_status"):
                page.update_network_status()
            elif hasattr(page, "update_header_status"):
                page.update_header_status()
            elif isinstance(page, (CyberSentryEnvironment, CyberSentryAbout)):
                page.on_show()
        except tk.TclError:
            pass

        try:
            self.root.after(5000, self._refresh_header)
        except tk.TclError:
            pass

    def on_close(self):

        print(
            "[*] Shutting down CyberSentry..."
        )

        try:

            self.stop_live_capture(
                reset_detector=True
            )

        except Exception as exc:

            print(
                f"[!] Capture shutdown warning: {exc}"
            )

        # Stop the optional traffic generator, if it is running.
        if getattr(self, "environment", None) is not None:

            try:
                self.environment.shutdown()
            except Exception as exc:
                print(f"[!] Heavy environment shutdown warning: {exc}")

        try:

            self.root.destroy()

        except tk.TclError:

            pass

    # =========================================================
    # RUN
    # =========================================================

    def run(self):

        self.root.mainloop()


# =============================================================
# ENTRY POINT
# =============================================================

if __name__ == "__main__":

    app = CyberSentryApp()

    app.run()
