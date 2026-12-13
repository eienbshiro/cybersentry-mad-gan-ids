"""
detail_sections.py - summary-first dashboard: a "View More Details" button that reveals the secondary
dashboard information, grouped into collapsible sections (Traffic Analysis, Detection Details, System
Health). Shared by dashboard.py and CyberSentry_single.py; each app passes its own grid parent and
builds its own existing panels inside the returned group frames, so no panel is removed or rebuilt.

Presentation only: hidden panels keep existing and keep being refreshed by their app.
"""
import tkinter as tk

VIEW_MORE = "View More Details"
HIDE = "Hide Additional Details"


class DetailsArea:
    """Toggle bar at grid `row` of `parent` (3 columns) and a collapsible container below it."""

    def __init__(self, parent, row, colors, font, start_open=False, on_change=None):
        self.colors = colors
        self.font = font
        self.on_change = on_change
        bg, panel, text = colors["BG"], colors["PANEL"], colors["TEXT"]
        self.bar = tk.Frame(parent, bg=bg)
        self.bar.grid(row=row, column=0, columnspan=3, sticky="ew", padx=6, pady=(8, 4))
        self.button = tk.Button(self.bar, text=VIEW_MORE, command=self.toggle, bg=panel, fg=text,
                                activebackground="#2385C6", activeforeground=text, bd=0, padx=14, pady=5,
                                cursor="hand2", font=("Roboto Condensed", 11, "bold"))
        self.button.pack(side="left")
        self.hint = tk.Label(self.bar, bg=bg, fg="#AFC3D6", font=("Roboto Condensed", 10),
                             text="Traffic analysis, detection details and system health")
        self.hint.pack(side="left", padx=10)
        self.container = tk.Frame(parent, bg=bg)
        self.container.grid(row=row + 1, column=0, columnspan=3, sticky="nsew")
        for c in range(3):
            self.container.grid_columnconfigure(c, weight=1, uniform="details")
        self.groups = {}
        self._next_row = 0
        self.expanded = True
        if not start_open:
            self.collapse()

    def add_group(self, title, start_open=True):
        """A titled, collapsible group; returns the body frame (3 uniform grid columns, own rows)."""
        bg, text = self.colors["BG"], self.colors["TEXT"]
        head = tk.Label(self.container, text="", bg=bg, fg="#7FC4F0", anchor="w", cursor="hand2",
                        font=("Roboto Condensed", 13, "bold"))
        head.grid(row=self._next_row, column=0, columnspan=3, sticky="ew", padx=8, pady=(8, 0))
        body = tk.Frame(self.container, bg=bg)
        body.grid(row=self._next_row + 1, column=0, columnspan=3, sticky="nsew")
        for c in range(3):
            body.grid_columnconfigure(c, weight=1, uniform=f"group-{self._next_row}")
        self._next_row += 2
        group = {"head": head, "body": body, "open": True, "title": title}
        self.groups[title] = group
        head.bind("<Button-1>", lambda e, t=title: self.toggle_group(t))
        self._label(group)
        if not start_open:
            self.toggle_group(title)
        return body

    def _label(self, group):
        group["head"].config(text=("▾ " if group["open"] else "▸ ") + group["title"])

    def toggle_group(self, title):
        g = self.groups[title]
        g["open"] = not g["open"]
        if g["open"]:
            g["body"].grid()
        else:
            g["body"].grid_remove()
        self._label(g)
        self._changed()

    def expand(self):
        self.container.grid()
        self.expanded = True
        self.button.config(text=HIDE)
        self._changed()

    def collapse(self):
        self.container.grid_remove()
        self.expanded = False
        self.button.config(text=VIEW_MORE)
        self._changed()

    def toggle(self):
        self.collapse() if self.expanded else self.expand()

    def _changed(self):
        if self.on_change is not None:
            try:
                self.on_change(self)
            except tk.TclError:
                pass

    def visible_bottom(self, page):
        """Bottom of the last visible part (bar or container), in `page` coordinates."""
        page.update_idletasks()
        widget = self.container if self.expanded else self.bar
        return widget.winfo_rooty() - page.winfo_rooty() + widget.winfo_height()
