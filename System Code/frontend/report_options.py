"""
report_options.py - "choose what to include" dialog shown before a PDF or CSV report is generated
(panel recommendation 5). Shared by dashboard.py and CyberSentry_single.py; each app passes its own
section list because the two apps' reports are built from different data.

ask_sections(parent, kind, sections) -> list of selected keys, or None when cancelled.
  sections: [(key, label, available, default_on, note)]
  * sections without data (available=False) are shown greyed out with the reason and cannot be selected,
    so a report never contains an empty section;
  * Select all / Clear all; Generate is disabled while nothing is selected.
"""
import tkinter as tk


def ask_sections(parent, kind, sections, colors=None):
    c = colors or {"BG": "#011425", "PANEL": "#164979", "TEXT": "#D6DCE2"}
    bg, panel, text = c["BG"], c["PANEL"], c["TEXT"]
    win = tk.Toplevel(parent)
    win.title(f"Report contents ({kind.upper()})")
    win.configure(bg=bg)
    win.transient(parent.winfo_toplevel())
    win.resizable(False, False)

    tk.Label(win, text=f"Choose what to include in the {kind.upper()} report", bg=bg, fg=text,
             font=("Roboto Condensed", 15, "bold")).pack(anchor="w", padx=18, pady=(16, 2))
    tk.Label(win, text="Live-session data and the offline TON_IoT evaluation are kept in separate, labelled "
                       "sections. Greyed-out sections have no data in this session.",
             bg=bg, fg="#AFC3D6", font=("Roboto Condensed", 10), wraplength=560, justify="left").pack(
        anchor="w", padx=18, pady=(0, 8))

    box = tk.Frame(win, bg=panel)
    box.pack(fill="both", padx=18, pady=4)
    variables = {}
    for key, label, available, default_on, note in sections:
        var = tk.BooleanVar(value=bool(available and default_on))
        row = tk.Frame(box, bg=panel)
        row.pack(fill="x", padx=10, pady=1)
        cb = tk.Checkbutton(row, text=label, variable=var, bg=panel, fg=text, selectcolor="#0A192F",
                            activebackground=panel, activeforeground=text, font=("Roboto Condensed", 11),
                            anchor="w", disabledforeground="#6F8AA3", command=lambda: update_buttons())
        cb.pack(side="left")
        if not available:
            cb.configure(state="disabled")
        if note:
            tk.Label(row, text=note, bg=panel, fg="#AFC3D6" if available else "#6F8AA3",
                     font=("Roboto Condensed", 9)).pack(side="left", padx=(6, 0))
        variables[key] = (var, available)

    result = {"keys": None}
    bar = tk.Frame(win, bg=bg)
    bar.pack(fill="x", padx=18, pady=14)

    def set_all(on):
        for var, available in variables.values():
            var.set(bool(on and available))
        update_buttons()

    def generate():
        result["keys"] = [k for k, (var, _) in variables.items() if var.get()]
        win.destroy()

    tk.Button(bar, text="Select all", command=lambda: set_all(True), width=11).pack(side="left")
    tk.Button(bar, text="Clear all", command=lambda: set_all(False), width=11).pack(side="left", padx=6)
    tk.Button(bar, text="Cancel", command=win.destroy, width=11).pack(side="right")
    gen = tk.Button(bar, text="Generate", command=generate, width=11)
    gen.pack(side="right", padx=6)

    def update_buttons():
        gen.configure(state="normal" if any(v.get() for v, _ in variables.values()) else "disabled")

    update_buttons()
    win.bind("<Escape>", lambda e: win.destroy())
    win.grab_set()
    parent.wait_window(win)
    return result["keys"]
