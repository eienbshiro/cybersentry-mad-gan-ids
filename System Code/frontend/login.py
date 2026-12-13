import os
import sys
import threading
import tkinter as tk
from tkinter import messagebox
from PIL import Image, ImageTk


# Same account check as dashboard.py's built-in login: local accounts with
# salted hashes in System Code/config/accounts.json (backend/account_store.py;
# the old auth.json account is migrated), no plain-text password.
_BACKEND_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend")
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)
from account_store import authenticate  # noqa: E402
_FRONTEND_DIR = os.path.dirname(os.path.abspath(__file__))
if _FRONTEND_DIR not in sys.path:
    sys.path.insert(0, _FRONTEND_DIR)
try:
    from login_options import add_login_links  # noqa: E402  Forgot Password? / Create New Account
except ImportError:
    add_login_links = None


class CyberSentryLogin:

    def __init__(self, root):

        self.root = root

        # Set to True once valid credentials are entered; the
        # entry point below then opens the dashboard.
        self.authenticated = False

        # =====================================================
        # WINDOW
        # =====================================================

        self.root.title("CyberSentry")
        self.root.minsize(850, 600)
        self.root.configure(bg="#f1f1f3")

        # Center the 980x720 login window on the screen
        self.root.update_idletasks()
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        width = min(980, screen_w - 80)
        height = min(720, screen_h - 120)
        x = max((screen_w - width) // 2, 0)
        y = max((screen_h - height) // 2 - 20, 0)
        self.root.geometry(f"{width}x{height}+{x}+{y}")

        # =====================================================
        # GET UI FOLDER PATH
        # =====================================================

        BASE_DIR = os.path.dirname(os.path.abspath(__file__))

        LOGO_PATH = os.path.join(
            BASE_DIR,
            "Cybersentry.png"
        )

        # Keep image references alive
        self.logo_image = None
        self.original_logo = None

        # =====================================================
        # LOAD CYBERSENTRY LOGO
        # =====================================================

        try:

            self.original_logo = Image.open(
                LOGO_PATH
            ).convert("RGBA")

        except FileNotFoundError:

            print("\nERROR: Cybersentry.png was not found.")
            print(f"Expected location: {LOGO_PATH}\n")

        # =====================================================
        # MAIN CONTAINER
        # =====================================================

        self.main = tk.Frame(
            self.root,
            bg="#f1f1f3"
        )

        self.main.pack(
            fill="both",
            expand=True
        )

        # Create panels
        self.create_left_panel()
        self.create_right_panel()

        # Press Enter to login
        self.root.bind(
            "<Return>",
            lambda event: self.login()
        )


    # =========================================================
    # LEFT PANEL
    # =========================================================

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

        # Redraw when window resizes
        self.left_canvas.bind(
            "<Configure>",
            self.redraw_left_panel
        )


    # =========================================================
    # REDRAW LEFT PANEL
    # =========================================================

    def redraw_left_panel(self, event):

        canvas = self.left_canvas

        width = event.width
        height = event.height

        canvas.delete("all")

        # =====================================================
        # FIGMA BACKGROUND
        # =====================================================

        # Exact black from Figma
        dark = (36, 36, 36)  # #242424

        # Blue gradient color
        blue = (27, 73, 110)

        # Width of blue glow
        glow_width = int(width * 0.30)

        # =====================================================
        # DRAW SMOOTH GRADIENT
        # =====================================================

        for x in range(width):

            if x < glow_width:

                ratio = x / glow_width

                # Smooth fade curve
                fade = (1 - ratio) ** 2.8

                r = int(
                    dark[0] +
                    (blue[0] - dark[0]) * fade
                )

                g = int(
                    dark[1] +
                    (blue[1] - dark[1]) * fade
                )

                b = int(
                    dark[2] +
                    (blue[2] - dark[2]) * fade
                )

            else:

                r, g, b = dark

            color = f"#{r:02x}{g:02x}{b:02x}"

            canvas.create_line(
                x,
                0,
                x,
                height,
                fill=color
            )

        # Draw actual CyberSentry PNG
        self.draw_png_logo(
            canvas,
            width,
            height
        )


    # =========================================================
    # DRAW PNG LOGO
    # =========================================================

    def draw_png_logo(
        self,
        canvas,
        canvas_width,
        canvas_height
    ):

        if self.original_logo is None:
            return

        # =====================================================
        # LOGO SIZE
        # =====================================================

        # The PNG will use 88% of the left panel width
        logo_width = int(canvas_width * 0.88)

        # Preserve aspect ratio
        original_width, original_height = self.original_logo.size

        aspect_ratio = original_height / original_width

        logo_height = int(
            logo_width * aspect_ratio
        )

        # =====================================================
        # RESIZE IMAGE
        # =====================================================

        resized_logo = self.original_logo.resize(
            (
                logo_width,
                logo_height
            ),
            Image.Resampling.LANCZOS
        )

        # Convert image for Tkinter
        self.logo_image = ImageTk.PhotoImage(
            resized_logo
        )

        # =====================================================
        # CENTER IMAGE
        # =====================================================

        logo_x = canvas_width // 2
        logo_y = canvas_height // 2

        canvas.create_image(
            logo_x,
            logo_y,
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

        # =====================================================
        # LOGIN FRAME
        # =====================================================

        self.login_frame = tk.Frame(
            self.right_panel,
            bg="#f1f1f3"
        )

        self.login_frame.place(
            relx=0.5,
            rely=0.52,
            anchor="center"
        )

        # =====================================================
        # WELCOME
        # =====================================================

        welcome = tk.Label(
            self.login_frame,
            text="Welcome!",
            font=("Oswald", 44, "bold"),
            fg="#294a6a",
            bg="#f1f1f3"
        )

        welcome.pack(
            anchor="w",
            pady=(0, 40)
        )

        # =====================================================
        # USERNAME LABEL
        # =====================================================

        username_label = tk.Label(
            self.login_frame,
            text="Username",
            font=("Oswald", 20),
            fg="#363b47",
            bg="#f1f1f3"
        )

        username_label.pack(
            anchor="w",
            pady=(0, 8)
        )

        # =====================================================
        # USERNAME ENTRY
        # =====================================================

        self.username_entry = self.create_rounded_entry(
            self.login_frame
        )

        self.username_entry["frame"].pack(
            pady=(0, 30)
        )

        # =====================================================
        # PASSWORD LABEL
        # =====================================================

        password_label = tk.Label(
            self.login_frame,
            text="Password",
            font=("Oswald", 20),
            fg="#363b47",
            bg="#f1f1f3"
        )

        password_label.pack(
            anchor="w",
            pady=(0, 8)
        )

        # =====================================================
        # PASSWORD ENTRY
        # =====================================================

        self.password_entry = self.create_rounded_entry(
            self.login_frame,
            show="*"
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


    # =========================================================
    # CREATE ROUNDED ENTRY
    # =========================================================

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

        # =====================================================
        # FRAME
        # =====================================================

        frame = tk.Frame(
            parent,
            bg=background,
            width=width,
            height=height
        )

        frame.pack_propagate(False)

        # =====================================================
        # CANVAS
        # =====================================================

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

        # Draw rounded border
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

        # =====================================================
        # FUNCTIONAL ENTRY
        # =====================================================

        entry = tk.Entry(
            frame,
            font=("Arial", 16),
            bg=background,
            fg="#222222",
            relief="flat",
            bd=0,
            highlightthickness=0,
            insertbackground="#222222"
        )

        if show:
            entry.configure(show=show)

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


    # =========================================================
    # ROUNDED RECTANGLE
    # =========================================================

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

        # =====================================================
        # FILL
        # =====================================================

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

        # Corners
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

        # =====================================================
        # BORDER
        # =====================================================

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

        # Rounded corners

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


    # =========================================================
    # SUBMIT BUTTON
    # =========================================================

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

        # Draw button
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

        # Button text
        self.button_canvas.create_text(
            width // 2,
            height // 2,
            text="SUBMIT",
            fill="#eeeeee",
            font=("Oswald", 17, "bold")
        )

        # Click event
        self.button_canvas.bind(
            "<Button-1>",
            lambda event: self.login()
        )


    # =========================================================
    # LOGIN FUNCTION
    # =========================================================

    def login(self):

        username = self.username_entry["entry"].get().strip()
        password = self.password_entry["entry"].get().strip()

        ok, message, account = authenticate(username, password)
        if ok:
            print(f"[+] Login successful for user '{username}'. Opening dashboard...")
            self.account = account
            self.open_dashboard()
        else:
            print(f"[-] Invalid credentials for user '{username}'.")
            messagebox.showerror(
                "Login failed",
                message,
                parent=self.root
            )

    def open_dashboard(self):

        # Close the login window; the entry point below opens the
        # dashboard in this same process once mainloop() returns.
        # (Launching dashboard.py as a separate process meant VS Code's
        # debugger killed it as soon as login.py exited.)
        self.authenticated = True
        self.root.destroy()


def launch_dashboard(account=None):
    """Open dashboard.py's app directly on the dashboard page, signed in as `account`."""

    frontend_dir = os.path.dirname(os.path.abspath(__file__))
    if frontend_dir not in sys.path:
        sys.path.insert(0, frontend_dir)

    # Importing dashboard also sets up the backend/project paths.
    import dashboard

    # Random test feed only on request (--simulated-feed); labelled SIMULATED.
    if dashboard.simulated_feed_enabled():
        threading.Thread(target=dashboard.run_test_writer, daemon=True).start()

    # The user already logged in here, so skip dashboard.py's login page.
    app = dashboard.CyberSentryApp(start_page="dashboard", current_user=account)
    app.run()


# =============================================================
# ENTRY POINT
# Run login.py directly to log in and open the dashboard
# =============================================================

if __name__ == "__main__":

    root = tk.Tk()

    app = CyberSentryLogin(root)

    root.mainloop()

    if app.authenticated:
        launch_dashboard(getattr(app, "account", None))