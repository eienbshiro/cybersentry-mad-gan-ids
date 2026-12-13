import os
import sys
import subprocess
import tkinter as tk
from tkinter import font

from PIL import Image, ImageTk

# =============================================================
# MATPLOTLIB INTEGRATION
# =============================================================

import matplotlib

matplotlib.use("TkAgg")

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import matplotlib.pyplot as plt


# =============================================================
# PATH RESOLUTION
# =============================================================

# This file lives in backend/, but its UI assets and sibling
# pages (logo, dashboard.py, ...) live in frontend/.
BACKEND_DIR = os.path.dirname(
    os.path.abspath(__file__)
)

PROJECT_ROOT = os.path.abspath(
    os.path.join(
        BACKEND_DIR,
        ".."
    )
)

FRONTEND_DIR = os.path.join(
    PROJECT_ROOT,
    "frontend"
)

for _path in (PROJECT_ROOT, BACKEND_DIR, FRONTEND_DIR):
    if _path not in sys.path:
        sys.path.insert(
            0,
            _path
        )


# =============================================================
# RESPONSIVE LAYOUT
# =============================================================

from responsive_layout import make_responsive


# =============================================================
# SHARED DATA STORE
# =============================================================

try:
    from backend.data_manager import data_store

except ImportError:

    try:
        from data_manager import data_store

    except ImportError:

        # Compatibility fallback for older project layouts.
        class DummyDataStore:
            def __init__(self):
                self.timestamps = []
                self.dr_scores = []
                self.stats = {
                    "normal": 0,
                    "anomaly": 0
                }
                self.logs = []

            def add_packet_result(
                self,
                timestamp,
                classification,
                dr_score,
                log_entry
            ):
                self.timestamps.append(
                    timestamp
                )

                self.dr_scores.append(
                    float(dr_score)
                )

                self.timestamps = (
                    self.timestamps[-20:]
                )

                self.dr_scores = (
                    self.dr_scores[-20:]
                )

                if classification == "NORMAL":
                    self.stats["normal"] += 1
                else:
                    self.stats["anomaly"] += 1

                self.logs.insert(
                    0,
                    (
                        timestamp,
                        classification,
                        f"{float(dr_score):.4f}",
                        log_entry
                    )
                )

                self.logs = self.logs[:100]

        data_store = DummyDataStore()


# =============================================================
# VISUALIZATION CLASS
# =============================================================

class CyberSentryVisualization:

    # =========================================================
    # COLORS
    # =========================================================

    BG = "#011425"
    DARK_BLUE = "#164979"
    ACTIVE_BLUE = "#2385C6"
    HEADER_BG = "#242424"
    BORDER_BLUE = "#1E5B91"

    TEXT = "#D6DCE2"
    ACTIVE_TEXT = "#061425"
    ACCENT = "#DFFF00"

    CHART_BG = "#061827"

    NORMAL_COLOR = "#4CAF50"
    WARNING_COLOR = "#FFC107"
    HIGH_COLOR = "#FF9800"
    ANOMALY_COLOR = "#F44336"

    # =========================================================
    # INITIALIZATION
    # =========================================================

    def __init__(
        self,
        root,
        app=None
    ):

        self.root = root

        # Shared backend data store.
        self.data_store = data_store

        # Reference to main CyberSentry application.
        self.app = app

        self.current_page = "Visualization"

        self.sidebar_buttons = {}

        # Current chart filter.
        self.selected_chart = "All Charts"
        self.search_query = ""

        # Tkinter polling job.
        self.poll_job = None

        # Keep references to image objects.
        self.cybersentry_logo = None

        # -----------------------------------------------------
        # Window
        # -----------------------------------------------------

        self.root.title(
            "CyberSentry - Visualization"
        )

        self.root.geometry(
            "1440x1024"
        )

        self.root.minsize(
            1100,
            720
        )

        self.root.resizable(
            True,
            True
        )

        self.root.configure(
            bg=self.BG
        )

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self.on_close
        )

        # -----------------------------------------------------
        # Fonts
        # -----------------------------------------------------

        self.header_font = font.Font(
            family="Arial Narrow",
            size=-32,
            weight="bold"
        )

        self.text_font = font.Font(
            family="Roboto Condensed",
            size=-20
        )

        self.small_text_font = font.Font(
            family="Roboto Condensed",
            size=-16
        )

        # -----------------------------------------------------
        # Build interface
        # -----------------------------------------------------

        self.build_ui()

        # -----------------------------------------------------
        # Start chart polling
        # -----------------------------------------------------

        self.poll_live_charts()

    # =========================================================
    # BUILD UI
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
                f"[!] Responsive layout warning: {exc}"
            )

    # =========================================================
    # HEADER
    # =========================================================

    def create_header(self):

        header = tk.Frame(
            self.root,
            bg=self.HEADER_BG
        )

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

        # -----------------------------------------------------
        # Logo
        # -----------------------------------------------------

        logo_path = os.path.join(
            FRONTEND_DIR,
            "Cybersentry.png"
        )

        if os.path.exists(logo_path):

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
                        1,
                        int(
                            original_width *
                            scale
                        )
                    )

                    new_height = max(
                        1,
                        int(
                            original_height *
                            scale
                        )
                    )

                    logo_image = logo_image.resize(
                        (
                            new_width,
                            new_height
                        ),
                        Image.Resampling.LANCZOS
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
                            86 - new_height
                        ) // 2
                    )

            except Exception as exc:

                print(
                    f"[!] Logo load error: {exc}"
                )

        # -----------------------------------------------------
        # Status
        # -----------------------------------------------------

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

        if self.app:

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

            status_str = (
                f"{interface} - {state}"
            )

        else:

            status_str = (
                "eth0 - Active"
            )

        if hasattr(
            self,
            "status_label"
        ):
            self.status_label.configure(
                text=status_str
            )

    # =========================================================
    # SIDEBAR
    # =========================================================

    def create_sidebar(self):

        self.sidebar = tk.Frame(
            self.root,
            bg=self.DARK_BLUE
        )

        self.sidebar.place(
            x=12,
            y=110,
            width=265,
            height=875
        )

        self.create_sidebar_button(
            "Dashboard",
            10
        )

        self.create_sidebar_button(
            "Reports",
            100
        )

        self.create_sidebar_button(
            "Visualization",
            190
        )

        self.set_active_sidebar(
            "Visualization"
        )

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

    def change_page(
        self,
        page
    ):

        self.set_active_sidebar(
            page
        )

        if page == "Dashboard":

            if (
                self.app
                and hasattr(
                    self.app,
                    "show_page"
                )
            ):

                self.app.show_page(
                    "dashboard"
                )

            else:

                self.open_page(
                    "dashboard.py"
                )

        elif page == "Reports":

            if (
                self.app
                and hasattr(
                    self.app,
                    "show_page"
                )
            ):

                self.app.show_page(
                    "reports"
                )

            else:

                self.open_page(
                    "reports.py"
                )

        elif page == "Visualization":

            if (
                self.app
                and hasattr(
                    self.app,
                    "show_page"
                )
            ):

                self.app.show_page(
                    "visualization"
                )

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

        self.sidebar_buttons[
            name
        ] = button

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

    # =========================================================
    # TOP BUTTONS
    # =========================================================

    def create_top_buttons(self):

        self.filter_button = tk.Button(
            self.root,
            text="Chart filter / Search",
            font=self.text_font,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            activebackground=self.DARK_BLUE,
            activeforeground=self.TEXT,
            bd=0,
            relief="flat",
            cursor="hand2",
            command=self.open_chart_filter
        )

        self.filter_button.place(
            x=312,
            y=110,
            width=355,
            height=80
        )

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
            x=682,
            y=110,
            width=355,
            height=80
        )

    # =========================================================
    # VISUALIZATION PANELS
    # =========================================================

    def create_visualization_panels(self):

        # -----------------------------------------------------
        # Panel 1
        # -----------------------------------------------------

        panel1 = self.create_chart_panel(
            title="DR-Score Graph",
            x=312,
            y=225,
            width=500,
            height=300
        )

        self.dr_score_panel = panel1

        self.embed_dr_score_chart(
            panel1
        )

        # -----------------------------------------------------
        # Panel 2
        # -----------------------------------------------------

        panel2 = self.create_chart_panel(
            title="Timeline Chart",
            x=830,
            y=225,
            width=500,
            height=300
        )

        self.timeline_panel = panel2

        self.embed_timeline_chart(
            panel2
        )

        # -----------------------------------------------------
        # Panel 3
        # -----------------------------------------------------

        panel3 = self.create_chart_panel(
            title="Anomaly Severity Visualization",
            x=312,
            y=570,
            width=500,
            height=300
        )

        self.severity_panel = panel3

        self.embed_severity_chart(
            panel3
        )

        # -----------------------------------------------------
        # Panel 4
        # -----------------------------------------------------

        panel4 = self.create_chart_panel(
            title="Traffic Instance Visualization",
            x=830,
            y=570,
            width=500,
            height=300
        )

        self.traffic_panel = panel4

        self.embed_traffic_pie_chart(
            panel4
        )

    def create_chart_panel(
        self,
        title,
        x,
        y,
        width,
        height
    ):

        title_label = tk.Label(
            self.root,
            text=title,
            bg=self.BG,
            fg=self.TEXT,
            font=self.small_text_font
        )

        title_label.place(
            x=x,
            y=y - 22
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

        return panel

    # =========================================================
    # CHART VISIBILITY
    # =========================================================

    def chart_matches_filter(
        self,
        chart_name
    ):

        selected = self.selected_chart

        query = (
            self.search_query
            .strip()
            .lower()
        )

        if (
            selected != "All Charts"
            and selected != chart_name
        ):
            return False

        if query:

            searchable = chart_name.lower()

            if query not in searchable:
                return False

        return True

    def update_panel_visibility(self):

        panels = {
            "DR-Score Graph":
                self.dr_score_panel,

            "Timeline Chart":
                self.timeline_panel,

            "Anomaly Severity Visualization":
                self.severity_panel,

            "Traffic Instance Visualization":
                self.traffic_panel
        }

        for (
            chart_name,
            panel
        ) in panels.items():

            if self.chart_matches_filter(
                chart_name
            ):

                panel.place()

            else:

                panel.place_forget()

    # =========================================================
    # LIVE POLLING
    # =========================================================

    def poll_live_charts(self):

        if not self.root.winfo_exists():
            return

        try:

            self.update_header_status()

            self.update_dr_score_chart()

            self.update_timeline_chart()

            self.update_severity_chart()

            self.update_traffic_pie_chart()

        except Exception as exc:

            print(
                f"[!] Visualization update error: {exc}"
            )

        self.poll_job = self.root.after(
            1000,
            self.poll_live_charts
        )

    # =========================================================
    # DATA STORE SNAPSHOT
    # =========================================================

    def get_data_snapshot(self):

        timestamps = list(
            getattr(
                self.data_store,
                "timestamps",
                []
            )
            or []
        )

        dr_scores = list(
            getattr(
                self.data_store,
                "dr_scores",
                []
            )
            or []
        )

        # Keep both series aligned.
        point_count = min(
            len(timestamps),
            len(dr_scores)
        )

        timestamps = timestamps[
            -point_count:
        ] if point_count else []

        dr_scores = dr_scores[
            -point_count:
        ] if point_count else []

        return (
            timestamps,
            dr_scores
        )

    # =========================================================
    # DR-SCORE CHART
    # =========================================================

    def embed_dr_score_chart(
        self,
        parent
    ):

        self.dr_chart_parent = parent

        self.fig, self.ax = plt.subplots(
            figsize=(4.8, 2.7),
            facecolor=self.DARK_BLUE
        )

        self.dr_canvas = FigureCanvasTkAgg(
            self.fig,
            master=parent
        )

        self.dr_canvas.get_tk_widget().pack(
            fill="both",
            expand=True,
            padx=(10, 5),
            pady=5
        )

        self.update_dr_score_chart()

    def update_dr_score_chart(self):

        if (
            not hasattr(self, "ax")
            or not hasattr(
                self,
                "dr_canvas"
            )
        ):
            return

        self.ax.clear()

        self.ax.set_facecolor(
            self.CHART_BG
        )

        (
            timestamps,
            dr_scores
        ) = self.get_data_snapshot()

        if not dr_scores:

            timestamps = ["No data"]
            dr_scores = [0.0]

        self.ax.plot(
            range(len(dr_scores)),
            dr_scores,
            color=self.ACTIVE_BLUE,
            linewidth=2,
            marker="o",
            markersize=3,
            label="DR-Score"
        )

        # -----------------------------------------------------
        # Optional DR threshold.
        #
        # Only display it when supplied by the shared data
        # store. Do not invent a threshold here.
        # -----------------------------------------------------

        dr_threshold = getattr(
            self.data_store,
            "dr_threshold",
            None
        )

        try:

            if dr_threshold is not None:

                dr_threshold = float(
                    dr_threshold
                )

                self.ax.axhline(
                    y=dr_threshold,
                    color=self.ANOMALY_COLOR,
                    linestyle="--",
                    linewidth=1.2,
                    label=(
                        f"DR Threshold "
                        f"({dr_threshold:.3f})"
                    )
                )

        except (
            TypeError,
            ValueError
        ):

            pass

        # -----------------------------------------------------
        # X-axis labels
        # -----------------------------------------------------

        x_positions = range(
            len(timestamps)
        )

        self.ax.set_xticks(
            list(x_positions)
        )

        self.ax.set_xticklabels(
            timestamps,
            rotation=35,
            horizontalalignment="right"
        )

        # -----------------------------------------------------
        # Axis formatting
        # -----------------------------------------------------

        self.ax.tick_params(
            colors=self.TEXT,
            labelsize=7
        )

        self.ax.set_ylim(
            0.0,
            1.0
        )

        self.ax.set_ylabel(
            "DR-Score",
            color=self.TEXT,
            fontsize=8
        )

        self.ax.grid(
            True,
            color=self.BORDER_BLUE,
            linestyle=":",
            alpha=0.5
        )

        legend = self.ax.legend(
            facecolor=self.DARK_BLUE,
            edgecolor="none",
            fontsize=7
        )

        for text in legend.get_texts():
            text.set_color(
                self.TEXT
            )

        self.fig.tight_layout()

        self.dr_canvas.draw_idle()

    # =========================================================
    # TIMELINE CHART
    # =========================================================

    def embed_timeline_chart(
        self,
        parent
    ):

        self.timeline_fig, self.timeline_ax = (
            plt.subplots(
                figsize=(4.8, 2.7),
                facecolor=self.DARK_BLUE
            )
        )

        self.timeline_canvas = (
            FigureCanvasTkAgg(
                self.timeline_fig,
                master=parent
            )
        )

        self.timeline_canvas.get_tk_widget().pack(
            fill="both",
            expand=True,
            padx=(10, 5),
            pady=5
        )

        self.update_timeline_chart()

    def update_timeline_chart(self):

        if not hasattr(
            self,
            "timeline_ax"
        ):
            return

        self.timeline_ax.clear()

        self.timeline_ax.set_facecolor(
            self.CHART_BG
        )

        (
            timestamps,
            scores
        ) = self.get_data_snapshot()

        # Use only the most recent 10 points.
        timestamps = timestamps[-10:]
        scores = scores[-10:]

        if not scores:

            timestamps = ["No data"]
            scores = [0.0]

        x_positions = range(
            len(scores)
        )

        self.timeline_ax.bar(
            x_positions,
            scores,
            color=self.BORDER_BLUE,
            edgecolor=self.ACTIVE_BLUE,
            alpha=0.85
        )

        self.timeline_ax.set_xticks(
            list(x_positions)
        )

        self.timeline_ax.set_xticklabels(
            timestamps,
            rotation=35,
            horizontalalignment="right"
        )

        self.timeline_ax.tick_params(
            colors=self.TEXT,
            labelsize=7
        )

        self.timeline_ax.set_ylim(
            0.0,
            1.0
        )

        self.timeline_ax.set_ylabel(
            "DR-Score",
            color=self.TEXT,
            fontsize=8
        )

        self.timeline_ax.grid(
            True,
            color=self.BORDER_BLUE,
            linestyle=":",
            alpha=0.4,
            axis="y"
        )

        self.timeline_fig.tight_layout()

        self.timeline_canvas.draw_idle()

    # =========================================================
    # SEVERITY CHART
    # =========================================================

    def embed_severity_chart(
        self,
        parent
    ):

        self.sev_fig, self.sev_ax = (
            plt.subplots(
                figsize=(4.8, 2.7),
                facecolor=self.DARK_BLUE
            )
        )

        self.sev_canvas = (
            FigureCanvasTkAgg(
                self.sev_fig,
                master=parent
            )
        )

        self.sev_canvas.get_tk_widget().pack(
            fill="both",
            expand=True,
            padx=(10, 5),
            pady=5
        )

        self.update_severity_chart()

    def update_severity_chart(self):

        if not hasattr(
            self,
            "sev_ax"
        ):
            return

        self.sev_ax.clear()

        self.sev_ax.set_facecolor(
            self.CHART_BG
        )

        stats = getattr(
            self.data_store,
            "stats",
            {
                "normal": 0,
                "anomaly": 0
            }
        )

        if not isinstance(
            stats,
            dict
        ):
            stats = {
                "normal": 0,
                "anomaly": 0
            }

        normal_count = int(
            stats.get(
                "normal",
                0
            )
            or 0
        )

        anomaly_count = int(
            stats.get(
                "anomaly",
                0
            )
            or 0
        )

        categories = [
            "Normal",
            "Anomaly"
        ]

        counts = [
            normal_count,
            anomaly_count
        ]

        self.sev_ax.barh(
            categories,
            counts,
            color=[
                self.NORMAL_COLOR,
                self.ANOMALY_COLOR
            ]
        )

        self.sev_ax.tick_params(
            colors=self.TEXT,
            labelsize=8
        )

        self.sev_ax.grid(
            True,
            color=self.BORDER_BLUE,
            linestyle=":",
            alpha=0.4,
            axis="x"
        )

        self.sev_ax.set_xlabel(
            "Instances",
            color=self.TEXT,
            fontsize=8
        )

        self.sev_fig.tight_layout()

        self.sev_canvas.draw_idle()

    # =========================================================
    # TRAFFIC PIE CHART
    # =========================================================

    def embed_traffic_pie_chart(
        self,
        parent
    ):

        self.pie_fig, self.pie_ax = (
            plt.subplots(
                figsize=(4.8, 2.7),
                facecolor=self.DARK_BLUE
            )
        )

        self.pie_canvas = (
            FigureCanvasTkAgg(
                self.pie_fig,
                master=parent
            )
        )

        self.pie_canvas.get_tk_widget().pack(
            fill="both",
            expand=True,
            padx=(10, 5),
            pady=5
        )

        self.update_traffic_pie_chart()

    def update_traffic_pie_chart(self):

        if not hasattr(
            self,
            "pie_ax"
        ):
            return

        self.pie_ax.clear()

        self.pie_ax.set_facecolor(
            self.CHART_BG
        )

        stats = getattr(
            self.data_store,
            "stats",
            {
                "normal": 0,
                "anomaly": 0
            }
        )

        if not isinstance(
            stats,
            dict
        ):
            stats = {
                "normal": 0,
                "anomaly": 0
            }

        normal_count = max(
            0,
            int(
                stats.get(
                    "normal",
                    0
                )
                or 0
            )
        )

        anomaly_count = max(
            0,
            int(
                stats.get(
                    "anomaly",
                    0
                )
                or 0
            )
        )

        total_count = (
            normal_count +
            anomaly_count
        )

        if total_count == 0:

            sizes = [1]
            labels = ["No data"]
            pie_colors = [
                self.BORDER_BLUE
            ]

        else:

            sizes = [
                normal_count,
                anomaly_count
            ]

            labels = [
                "Normal",
                "Anomaly"
            ]

            pie_colors = [
                self.ACTIVE_BLUE,
                self.ANOMALY_COLOR
            ]

        self.pie_ax.pie(
            sizes,
            labels=labels,
            autopct=(
                "%1.0f%%"
                if total_count > 0
                else None
            ),
            startangle=140,
            colors=pie_colors,
            textprops={
                "color": self.TEXT,
                "size": 7
            }
        )

        self.pie_fig.tight_layout()

        self.pie_canvas.draw_idle()

    # =========================================================
    # CHART FILTER / SEARCH
    # =========================================================

    def open_chart_filter(self):

        popup = tk.Toplevel(
            self.root
        )

        popup.title(
            "Chart filter / Search"
        )

        popup.geometry(
            "420x340"
        )

        popup.resizable(
            False,
            False
        )

        popup.configure(
            bg=self.BG
        )

        # -----------------------------------------------------
        # Title
        # -----------------------------------------------------

        tk.Label(
            popup,
            text="Chart filter / Search",
            bg=self.BG,
            fg=self.TEXT,
            font=self.text_font
        ).place(
            x=25,
            y=25
        )

        # -----------------------------------------------------
        # Search
        # -----------------------------------------------------

        tk.Label(
            popup,
            text="Search chart or visualization",
            bg=self.BG,
            fg=self.TEXT,
            font=self.small_text_font
        ).place(
            x=25,
            y=85
        )

        search_entry = tk.Entry(
            popup,
            font=self.small_text_font,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            insertbackground=self.TEXT,
            bd=0
        )

        search_entry.insert(
            0,
            self.search_query
        )

        search_entry.place(
            x=25,
            y=115,
            width=370,
            height=42
        )

        # -----------------------------------------------------
        # Chart options
        # -----------------------------------------------------

        filter_options = [
            "All Charts",
            "DR-Score Graph",
            "Timeline Chart",
            "Anomaly Severity Visualization",
            "Traffic Instance Visualization"
        ]

        selected_chart = tk.StringVar(
            value=self.selected_chart
            if self.selected_chart in filter_options
            else "All Charts"
        )

        dropdown = tk.OptionMenu(
            popup,
            selected_chart,
            *filter_options
        )

        dropdown.configure(
            font=self.small_text_font,
            bg=self.DARK_BLUE,
            fg=self.TEXT,
            activebackground=self.DARK_BLUE,
            activeforeground=self.TEXT,
            highlightthickness=0,
            bd=0
        )

        dropdown["menu"].configure(
            bg=self.DARK_BLUE,
            fg=self.TEXT
        )

        dropdown.place(
            x=25,
            y=180,
            width=370,
            height=42
        )

        # -----------------------------------------------------
        # Apply
        # -----------------------------------------------------

        def apply_filter():

            self.selected_chart = (
                selected_chart.get()
            )

            self.search_query = (
                search_entry.get()
                .strip()
            )

            self.update_panel_visibility()

            popup.destroy()

        tk.Button(
            popup,
            text="Apply",
            font=self.small_text_font,
            bg=self.ACTIVE_BLUE,
            fg=self.ACTIVE_TEXT,
            activebackground=self.ACTIVE_BLUE,
            activeforeground=self.ACTIVE_TEXT,
            bd=0,
            cursor="hand2",
            command=apply_filter
        ).place(
            x=25,
            y=245,
            width=370,
            height=42
        )

        search_entry.focus_set()

        search_entry.bind(
            "<Return>",
            lambda event: apply_filter()
        )

    # =========================================================
    # SEVERITY LEGEND
    # =========================================================

    def open_severity_legend(self):

        popup = tk.Toplevel(
            self.root
        )

        popup.title(
            "Severity Legend"
        )

        popup.geometry(
            "420x360"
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

        legend_items = [
            (
                "Low",
                self.NORMAL_COLOR
            ),
            (
                "Medium",
                self.WARNING_COLOR
            ),
            (
                "High",
                self.HIGH_COLOR
            ),
            (
                "Critical",
                self.ANOMALY_COLOR
            )
        ]

        start_y = 95

        for index, (
            name,
            color
        ) in enumerate(
            legend_items
        ):

            y = (
                start_y +
                (index * 55)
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
    # NAVIGATION HELPERS
    # =========================================================

    def dashboard_clicked(self):

        self.change_page(
            "Dashboard"
        )

    def reports_clicked(self):

        self.change_page(
            "Reports"
        )

    def visualization_clicked(self):

        self.change_page(
            "Visualization"
        )

    def open_page(
        self,
        filename
    ):

        file_path = os.path.join(
            FRONTEND_DIR,
            filename
        )

        if not os.path.exists(
            file_path
        ):

            print(
                f"[!] Page not found: {file_path}"
            )

            return

        try:

            subprocess.Popen(
                [
                    sys.executable,
                    file_path
                ]
            )

            self.on_close()

        except Exception as exc:

            print(
                f"[!] Unable to open page "
                f"{filename}: {exc}"
            )

    # =========================================================
    # CLEANUP
    # =========================================================

    def on_close(self):

        # Cancel scheduled polling.
        if self.poll_job is not None:

            try:

                self.root.after_cancel(
                    self.poll_job
                )

            except (
                tk.TclError,
                Exception
            ):

                pass

            self.poll_job = None

        # Close Matplotlib figures.
        for figure_name in (
            "fig",
            "timeline_fig",
            "sev_fig",
            "pie_fig"
        ):

            figure = getattr(
                self,
                figure_name,
                None
            )

            if figure is not None:

                try:

                    plt.close(
                        figure
                    )

                except Exception:
                    pass

        try:

            self.root.destroy()

        except tk.TclError:
            pass


# =============================================================
# APPLICATION ENTRY POINT
# =============================================================

if __name__ == "__main__":

    root = tk.Tk()

    app = CyberSentryVisualization(
        root
    )

    root.mainloop()