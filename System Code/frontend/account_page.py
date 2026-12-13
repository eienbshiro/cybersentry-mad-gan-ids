"""
account_page.py - the Accounts page body, shared by dashboard.py and CyberSentry_single.py
(panel recommendation 1). Each app keeps its own thin page class (header + sidebar) and calls
build_account_panel(); all account rules live in backend/account_store.py.

Administrators: see every account; create accounts; reset passwords; change roles; enable/disable;
delete (the store refuses anything that would remove the last active Administrator or the
signed-in account). Standard users: see their own account and change their own password.
Everyone: sign out.
"""
import tkinter as tk
from tkinter import messagebox, ttk

try:
    import account_store as S
except ImportError:          # the page then explains that account management is unavailable
    S = None


def _user(app):
    return getattr(app, "current_user", None) or {}


def is_admin(app):
    return S is not None and _user(app).get("role") == S.ADMIN


def build_account_panel(parent, app, colors, fonts, on_sign_out=None):
    bg, panel_bg, text, muted = colors["BG"], colors["PANEL"], colors["TEXT"], colors.get("MUTED", "#AFC3D6")
    frame = tk.Frame(parent, bg=bg)

    tk.Label(frame, text="Accounts", font=fonts["title"], bg=bg, fg=text, anchor="w").pack(fill="x")
    intro = tk.Label(frame, bg=bg, fg=muted, font=fonts["small"], justify="left", anchor="w", wraplength=1040,
                     text="Local CyberSentry accounts. Passwords are stored only as salted PBKDF2-SHA256 hashes in "
                          "System Code\\config\\accounts.json. Administrators manage accounts; Standard Users monitor, "
                          "view alerts and generate reports.")
    intro.pack(fill="x", pady=(2, 10))
    intro.bind("<Configure>", lambda e: e.widget.configure(wraplength=max(e.width - 8, 200)), add="+")

    who = tk.Label(frame, bg=panel_bg, fg=text, font=fonts["text"], anchor="w", padx=14, pady=8)
    who.pack(fill="x")

    style = ttk.Style(frame)
    style.configure("Accounts.Treeview", background="#0A192F", fieldbackground="#0A192F", foreground=text,
                    rowheight=30, font=("Roboto Condensed", 11))
    style.configure("Accounts.Treeview.Heading", background=panel_bg, foreground=text,
                    font=("Roboto Condensed", 11, "bold"))
    style.map("Accounts.Treeview", background=[("selected", "#2385C6")], foreground=[("selected", "#061425")])

    table_box = tk.Frame(frame, bg=panel_bg)
    table_box.pack(fill="x", pady=(10, 0))
    cols = ("username", "role", "status", "created", "last_login", "origin")
    heads = ("Username", "Role", "Status", "Created", "Last login", "Origin")
    widths = (120, 115, 70, 140, 140, 170)       # minimums fit a 1100 px window; extra width is shared
    tree = ttk.Treeview(table_box, columns=cols, show="headings", height=10, style="Accounts.Treeview",
                        selectmode="browse")
    for c, h, w in zip(cols, heads, widths):
        tree.heading(c, text=h)
        tree.column(c, width=w, minwidth=60, anchor="w", stretch=True)
    sb = ttk.Scrollbar(table_box, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="x", expand=True, anchor="n", padx=(8, 0), pady=8)   # height follows the rows
    sb.pack(side="right", fill="y", pady=8)

    message = tk.Label(frame, bg=bg, fg="#FFB347", font=fonts["small"], anchor="w", justify="left", wraplength=1040)
    message.pack(fill="x", pady=(6, 0))

    buttons = tk.Frame(frame, bg=bg)
    buttons.pack(fill="x", pady=(8, 0))

    def selected_username():
        sel = tree.selection()
        return tree.item(sel[0], "values")[0] if sel else None

    def say(msg, ok=False):
        message.config(text=msg, fg="#7CFC9A" if ok else "#FFB347")

    def refresh():
        tree.delete(*tree.get_children())
        if S is None:
            who.config(text="Account management is unavailable (backend/account_store.py not found).")
            return
        accounts, err = S.list_accounts()
        user = _user(app)
        # keep the signed-in view in step with the store (e.g. an administrator changed their own role)
        mine = next((a for a in accounts
                     if a["username"].lower() == str(user.get("username", "")).lower()), None)
        if mine is not None and user and (mine["role"] != user.get("role") or mine["status"] != user.get("status")):
            user.update({"role": mine["role"], "status": mine["status"]})
            refresh_labels = getattr(app, "refresh_user_labels", None)
            if refresh_labels is not None:
                refresh_labels()
        role = user.get("role", "-")
        who.config(text=f"Signed in as  {user.get('username', '-')}   ·   Role: {role}"
                        + ("   ·   You can manage all accounts" if is_admin(app) else
                           "   ·   You can change your own password"))
        if err:
            say(f"Account storage problem: {err}. Accounts cannot be changed until the file is repaired "
                f"(restore it from the backup, or run .\\run_cybersentry.ps1 set-password after moving it aside).")
        elif user.get("storage_warning"):
            say(f"Signed in with the legacy auth.json account: {user['storage_warning']}")
        for a in accounts:
            if is_admin(app) or a["username"].lower() == str(user.get("username", "")).lower():
                tree.insert("", "end", values=tuple(a.get(c, "") or "-" for c in cols))
        tree.configure(height=max(1, min(len(tree.get_children()), 12)))
        for b, admin_only in action_buttons:
            b.configure(state="normal" if (is_admin(app) or not admin_only) and not err else "disabled")

    def run(action, success):
        try:
            action()
        except Exception as exc:              # AccountError / StorageError / OSError: shown, never fatal
            say(str(exc))
            return
        say(success, ok=True)
        refresh()

    # ---------------------------------------------------------------- dialogs
    def form(title, fields, role_choice=False):
        """Small modal form. fields: [(label, key, secret)]. Returns dict or None."""
        win = tk.Toplevel(frame)
        win.title(title)
        win.configure(bg=bg)
        win.transient(frame.winfo_toplevel())
        win.resizable(False, False)
        entries, result = {}, {}
        tk.Label(win, text=title, font=fonts["text"], bg=bg, fg=text).grid(row=0, column=0, columnspan=2,
                                                                           sticky="w", padx=16, pady=(14, 8))
        r = 1
        for label, key, secret in fields:
            tk.Label(win, text=label, bg=bg, fg=text, font=fonts["small"]).grid(row=r, column=0, sticky="w",
                                                                                padx=16, pady=4)
            e = tk.Entry(win, show="*" if secret else "", font=fonts["small"], width=28)
            e.grid(row=r, column=1, sticky="w", padx=(0, 16), pady=4)
            entries[key] = e
            r += 1
        role_var = tk.StringVar(value=S.STANDARD)
        if role_choice:
            tk.Label(win, text="Role", bg=bg, fg=text, font=fonts["small"]).grid(row=r, column=0, sticky="w",
                                                                               padx=16, pady=4)
            ttk.Combobox(win, textvariable=role_var, values=S.ROLES, state="readonly", width=25).grid(
                row=r, column=1, sticky="w", padx=(0, 16), pady=4)
            r += 1
        tk.Label(win, text=f"Passwords: at least {S.MIN_PASSWORD_LENGTH} characters, not the same as the username.",
                 bg=bg, fg=muted, font=("Roboto Condensed", 10)).grid(row=r, column=0, columnspan=2, sticky="w",
                                                                     padx=16, pady=(6, 0))

        def ok():
            result.update({k: e.get() for k, e in entries.items()})
            result["role"] = role_var.get()
            win.destroy()

        bar = tk.Frame(win, bg=bg)
        bar.grid(row=r + 1, column=0, columnspan=2, sticky="e", padx=16, pady=14)
        tk.Button(bar, text="Cancel", command=win.destroy, width=10).pack(side="right", padx=(6, 0))
        tk.Button(bar, text="Save", command=ok, width=10).pack(side="right")
        win.bind("<Return>", lambda e: ok())
        win.bind("<Escape>", lambda e: win.destroy())
        if entries:
            next(iter(entries.values())).focus_set()
        win.grab_set()
        frame.wait_window(win)
        return result or None

    def create():
        d = form("Create account", [("Username", "username", False), ("Password", "password", True),
                                    ("Confirm password", "confirm", True)], role_choice=True)
        if d:
            run(lambda: S.create_account(_user(app), d["username"], d["password"], d["confirm"], d["role"]),
                f"Account '{d['username'].strip()}' created ({d['role']}).")

    def reset_password():
        name = selected_username()
        if not name:
            say("Select an account first.")
            return
        d = form(f"Reset password: {name}", [("New password", "password", True),
                                             ("Confirm password", "confirm", True)])
        if d:
            run(lambda: S.change_password(_user(app), name, d["password"], d["confirm"]),
                f"Password of '{name}' changed.")

    def own_password():
        name = _user(app).get("username", "")
        d = form("Change my password", [("Current password", "current", True), ("New password", "password", True),
                                        ("Confirm password", "confirm", True)])
        if d:
            run(lambda: S.change_password(_user(app), name, d["password"], d["confirm"], d["current"]),
                "Your password was changed.")

    def toggle_role():
        name = selected_username()
        if not name:
            say("Select an account first.")
            return
        current = tree.item(tree.selection()[0], "values")[1]
        new = S.STANDARD if current == S.ADMIN else S.ADMIN
        if messagebox.askyesno("Change role", f"Change '{name}' from {current} to {new}?", parent=frame):
            run(lambda: S.set_role(_user(app), name, new), f"'{name}' is now {new}.")

    def toggle_status():
        name = selected_username()
        if not name:
            say("Select an account first.")
            return
        current = tree.item(tree.selection()[0], "values")[2]
        new = S.ACTIVE if current == S.DISABLED else S.DISABLED
        verb = "Enable" if new == S.ACTIVE else "Disable"
        if messagebox.askyesno(f"{verb} account", f"{verb} the account '{name}'?", parent=frame):
            run(lambda: S.set_status(_user(app), name, new), f"'{name}' is now {new}.")

    def delete():
        name = selected_username()
        if not name:
            say("Select an account first.")
            return
        if messagebox.askyesno("Delete account", f"Permanently delete the account '{name}'?\n"
                                                 "This cannot be undone.", icon="warning", parent=frame):
            run(lambda: S.delete_account(_user(app), name), f"Account '{name}' deleted.")

    def issue_code():
        """Forgot-password support: a single-use, 30-minute recovery code for the selected account."""
        name = selected_username()
        if not name:
            say("Select an account first.")
            return
        if not messagebox.askyesno("Issue recovery code",
                                   f"Create a one-time recovery code for '{name}'?\n\nGive it to that user in "
                                   f"person. It works once, for 30 minutes, on the login screen "
                                   f"(Forgot Password?). Any earlier code for this account stops working.",
                                   parent=frame):
            return
        try:
            code, expires = S.issue_recovery_code(_user(app), name)
        except Exception as exc:
            say(str(exc))
            return
        refresh()
        say(f"Recovery code for '{name}' issued (valid until {expires}, single use).", ok=True)
        messagebox.showinfo("Recovery code", f"Recovery code for '{name}':\n\n{code}\n\nValid once, until "
                                             f"{expires}. It is not stored and will not be shown again.",
                            parent=frame)

    def sign_out():
        if on_sign_out is not None:
            on_sign_out()

    action_buttons = []
    # two rows so nothing is cut off at narrow window widths
    own_row = tk.Frame(frame, bg=bg)
    own_row.pack(fill="x", pady=(8, 0))
    for label, cmd, admin_only, row in (("Create account", create, True, buttons),
                                        ("Reset password", reset_password, True, buttons),
                                        ("Change role", toggle_role, True, buttons),
                                        ("Enable / disable", toggle_status, True, buttons),
                                        ("Delete account", delete, True, buttons),
                                        ("Issue recovery code", issue_code, True, own_row),
                                        ("Change my password", own_password, False, own_row)):
        b = tk.Button(row, text=label, command=cmd, font=fonts["small"],
                      bg=panel_bg, fg=text,
                      activebackground="#2385C6", disabledforeground="#5F7A93", bd=0, padx=14, pady=6,
                      cursor="hand2")
        b.pack(side="left", padx=(0, 8))
        action_buttons.append((b, admin_only))
    tk.Button(own_row, text="Sign out", command=sign_out, font=fonts["small"], bg="#8B1E1E", fg="white",
              activebackground="#B22222", bd=0, padx=14, pady=6, cursor="hand2").pack(side="right")

    frame.refresh = refresh
    refresh()
    return frame
