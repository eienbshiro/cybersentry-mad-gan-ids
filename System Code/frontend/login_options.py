"""
login_options.py - "Forgot Password?" and "Create New Account" for the login screens of dashboard.py,
CyberSentry_single.py and login.py (2026-12-10). Dialogs only; every rule is in backend/account_store.py,
the single source of truth for accounts.

  Create New Account   -> registration form; the account is always a Standard User.
  Forgot Password?     -> administrator-assisted recovery: enter the single-use recovery code an
                          Administrator issued on the Accounts page and choose a new password. An
                          Administrator who forgot their own password is told about the local recovery
                          command. No password or hash is ever shown, and refusals are generic.
"""
import tkinter as tk

try:
    import account_store as S
except ImportError:  # pragma: no cover
    S = None

LIGHT = {"BG": "#f1f1f3", "PANEL": "#ffffff", "TEXT": "#1E2A38", "MUTED": "#5B6B7C", "ACCENT": "#164979",
         "ERROR": "#B3261E", "OK": "#1B7F3B"}


def _dialog(parent, title, colors):
    c = colors or LIGHT
    win = tk.Toplevel(parent)
    win.title(title)
    win.configure(bg=c["BG"])
    win.transient(parent.winfo_toplevel())
    win.resizable(False, False)
    return win, c


def _field(win, c, row, label, secret=False):
    tk.Label(win, text=label, bg=c["BG"], fg=c["TEXT"], font=("Roboto Condensed", 11)).grid(
        row=row, column=0, sticky="w", padx=(20, 10), pady=5)
    e = tk.Entry(win, show="*" if secret else "", font=("Roboto Condensed", 12), width=26, relief="solid", bd=1)
    e.grid(row=row, column=1, sticky="w", padx=(0, 20), pady=5)
    return e


def _buttons(win, c, row, ok_text, on_ok):
    bar = tk.Frame(win, bg=c["BG"])
    bar.grid(row=row, column=0, columnspan=2, sticky="e", padx=20, pady=(8, 16))
    tk.Button(bar, text="Back to login", command=win.destroy, width=13).pack(side="right", padx=(6, 0))
    tk.Button(bar, text=ok_text, command=on_ok, width=16, bg=c["ACCENT"], fg="white",
              activebackground="#2385C6", activeforeground="white").pack(side="right")
    win.bind("<Return>", lambda e: on_ok())
    win.bind("<Escape>", lambda e: win.destroy())


def open_registration(parent, colors=None, on_registered=None):
    """Create a Standard User account. on_registered(username) is called after success."""
    win, c = _dialog(parent, "CyberSentry - Create new account", colors)
    tk.Label(win, text="Create a new account", bg=c["BG"], fg=c["TEXT"],
             font=("Roboto Condensed", 16, "bold")).grid(row=0, column=0, columnspan=2, sticky="w",
                                                         padx=20, pady=(16, 2))
    tk.Label(win, text="New accounts are Standard Users: they can monitor, view alerts and generate reports. "
                       "Only an Administrator can grant administrator rights.",
             bg=c["BG"], fg=c["MUTED"], font=("Roboto Condensed", 10), wraplength=400, justify="left").grid(
        row=1, column=0, columnspan=2, sticky="w", padx=20, pady=(0, 8))
    user = _field(win, c, 2, "Username")
    pw = _field(win, c, 3, "Password", True)
    pw2 = _field(win, c, 4, "Confirm password", True)
    tk.Label(win, text=f"Username: 3-32 letters, digits, '.', '_' or '-'. Password: at least "
                       f"{getattr(S, 'MIN_PASSWORD_LENGTH', 8)} characters, not the same as the username.",
             bg=c["BG"], fg=c["MUTED"], font=("Roboto Condensed", 9), wraplength=400, justify="left").grid(
        row=5, column=0, columnspan=2, sticky="w", padx=20)
    msg = tk.Label(win, text="", bg=c["BG"], fg=c["ERROR"], font=("Roboto Condensed", 10), wraplength=400,
                   justify="left")
    msg.grid(row=6, column=0, columnspan=2, sticky="w", padx=20, pady=(6, 0))
    result = {"username": None}

    def submit():
        if S is None:
            msg.config(text="Account storage is unavailable (backend/account_store.py not found).")
            return
        try:
            view = S.register_account(user.get(), pw.get(), pw2.get())
        except (S.AccountError, S.StorageError, OSError) as exc:
            msg.config(text=str(exc), fg=c["ERROR"])
            return
        result["username"] = view["username"]
        win.destroy()
        if on_registered is not None:
            on_registered(view["username"])

    _buttons(win, c, 7, "Create account", submit)
    user.focus_set()
    win.result = result
    return win


def open_recovery(parent, colors=None, on_recovered=None):
    """Reset a password with an administrator-issued recovery code."""
    win, c = _dialog(parent, "CyberSentry - Forgot password", colors)
    tk.Label(win, text="Forgot your password?", bg=c["BG"], fg=c["TEXT"],
             font=("Roboto Condensed", 16, "bold")).grid(row=0, column=0, columnspan=2, sticky="w",
                                                         padx=20, pady=(16, 2))
    steps = ("CyberSentry keeps accounts on this computer only and cannot show your old password.\n"
             "1. Ask a CyberSentry Administrator for a recovery code. They create it on the Accounts page "
             "(select your account, then Issue recovery code). It works once, for 30 minutes.\n"
             "2. Enter your username, the code and a new password below.\n"
             "Administrators who forgot their own password: on this PC run  .\\run_cybersentry.ps1 set-password")
    tk.Label(win, text=steps, bg=c["BG"], fg=c["MUTED"], font=("Roboto Condensed", 10), wraplength=420,
             justify="left").grid(row=1, column=0, columnspan=2, sticky="w", padx=20, pady=(0, 8))
    user = _field(win, c, 2, "Username")
    code = _field(win, c, 3, "Recovery code")
    pw = _field(win, c, 4, "New password", True)
    pw2 = _field(win, c, 5, "Confirm new password", True)
    msg = tk.Label(win, text="", bg=c["BG"], fg=c["ERROR"], font=("Roboto Condensed", 10), wraplength=420,
                   justify="left")
    msg.grid(row=6, column=0, columnspan=2, sticky="w", padx=20, pady=(6, 0))
    result = {"username": None}

    def submit():
        if S is None:
            msg.config(text="Account storage is unavailable (backend/account_store.py not found).")
            return
        try:
            view = S.recover_with_code(user.get(), code.get(), pw.get(), pw2.get())
        except (S.AccountError, S.StorageError, OSError) as exc:
            msg.config(text=str(exc), fg=c["ERROR"])
            return
        result["username"] = view["username"]
        win.destroy()
        if on_recovered is not None:
            on_recovered(view["username"])

    _buttons(win, c, 7, "Set new password", submit)
    user.focus_set()
    win.result = result
    return win


def add_login_links(parent, on_message=None, colors=None, bg="#f1f1f3", fg="#164979", font_size=11):
    """'Forgot Password?' and 'Create New Account' links (a frame for the login form to pack or place).
    on_message(text) shows a short confirmation on the login screen after success."""
    frame = tk.Frame(parent, bg=bg)

    def done(text):
        if on_message is not None:
            on_message(text)

    forgot = tk.Label(frame, text="Forgot Password?", bg=bg, fg=fg, cursor="hand2",
                      font=("Roboto Condensed", font_size, "underline"))
    forgot.pack(side="left")
    tk.Label(frame, text="   |   ", bg=bg, fg="#8A97A6", font=("Roboto Condensed", font_size)).pack(side="left")
    new = tk.Label(frame, text="Create New Account", bg=bg, fg=fg, cursor="hand2",
                   font=("Roboto Condensed", font_size, "underline"))
    new.pack(side="left")
    def open_forgot():
        return open_recovery(parent, colors, on_recovered=lambda u: done(
            f"Password changed for '{u}'. Sign in with the new password."))

    def open_new():
        return open_registration(parent, colors, on_registered=lambda u: done(
            f"Account '{u}' created (Standard User). You can sign in now."))
    forgot.bind("<Button-1>", lambda e: open_forgot())
    new.bind("<Button-1>", lambda e: open_new())
    frame.forgot_link, frame.new_user_link = forgot, new
    frame.open_forgot, frame.open_new = open_forgot, open_new
    return frame
