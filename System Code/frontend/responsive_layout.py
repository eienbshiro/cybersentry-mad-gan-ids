"""Helpers for keeping the fixed-design Tkinter pages usable at any desktop size."""

import tkinter as tk


class ResponsiveLayout:
    """Scale ``place``-managed widgets with their containing desktop page.

    The existing pages were designed on a 1440 x 1024 artboard.  This class
    records that placement once and expresses it as a proportion of each
    parent, so the layout grows and shrinks with the application window
    without changing widget behaviour or event handlers.
    """

    def __init__(self, page, design_width=1440, design_height=1024):
        self.page = page
        self.design_width = design_width
        self.design_height = design_height
        self._widgets = []

        page.update_idletasks()
        self._record_children(page, design_width, design_height)
        # Header (top band) and sidebar (left column) stay in view while the page scrolls
        # (assessor feedback 2026-11-24). Identified by their design position.
        self._pinned = [c for c, relx, rely, _w, _h in self._widgets
                        if c.master is page and (rely * design_height < 100 or relx * design_width < 300)]
        for c in self._pinned:
            c.is_pinned = True
        page.bind("<Configure>", self._resize, add="+")
        # Apply the proportional placement now. The page's first <Configure>
        # usually fires during update_idletasks() above, before this binding
        # exists, so without this call a page built in an already-maximised
        # window kept its fixed 1440 px layout (header bar stopping short,
        # content cut off on screens narrower than 1440 px).
        self._resize()

    def _record_children(self, parent, reference_width, reference_height):
        for child in parent.winfo_children():
            if child.winfo_manager() == "place":
                info = child.place_info()
                x = float(info.get("x", 0) or 0)
                y = float(info.get("y", 0) or 0)
                width = float(info.get("width", 0) or 0)
                height = float(info.get("height", 0) or 0)

                # Widgets already using relative placement are intentionally
                # left alone; Tkinter already keeps those responsive.
                if not any(float(info.get(key, 0) or 0) for key in ("relx", "rely", "relwidth", "relheight")):
                    self._widgets.append((child, x / reference_width, y / reference_height,
                                          width / reference_width if width else None,
                                          height / reference_height if height else None))

            width = max(child.winfo_width(), 1)
            height = max(child.winfo_height(), 1)
            self._record_children(child, width, height)

    def _resize(self, _event=None):
        for child, relx, rely, relwidth, relheight in self._widgets:
            if not child.winfo_exists():
                continue
            options = {"relx": relx, "rely": rely, "x": 0, "y": 0}
            if relwidth is not None:
                options.update(relwidth=relwidth, width=0)
            if relheight is not None:
                options.update(relheight=relheight, height=0)
            child.place_configure(**options)
        self.apply_pins()

    def apply_pins(self):
        """Keep the pinned widgets at the top of the visible part of the scrolled page."""
        canvas = getattr(self.page, "scroll_canvas", None)
        offset = int(canvas.canvasy(0)) if canvas is not None and canvas.winfo_exists() else 0
        for child in getattr(self, "_pinned", ()):
            if child.winfo_exists():
                child.place_configure(y=offset)
                child.lift()


def set_scroll_limit(page, height=None):
    """Limit how far a scrollable page scrolls (None = its full design height)."""
    page.scroll_limit = height
    update = getattr(page, "update_scroll_region", None)
    if update is not None:
        update()
        canvas = getattr(page, "scroll_canvas", None)
        if canvas is not None and height is not None:
            first, last = canvas.yview()
            if last >= 1.0 and first > 0:
                canvas.yview_moveto(max(0.0, 1.0 - (last - first)))


def make_responsive(page, design_width=1440, design_height=1024):
    """Attach and retain responsive layout handling for a completed page."""
    page.responsive_layout = ResponsiveLayout(page, design_width, design_height)
    return page.responsive_layout


def create_scrollable_page(parent, background, design_height=1024):
    """Create a full-page vertical scrolling viewport and its content frame."""
    viewport = tk.Frame(parent, bg=background)
    viewport.place(x=0, y=0, relwidth=1, relheight=1)

    canvas = tk.Canvas(viewport, bg=background, highlightthickness=0, bd=0)
    scrollbar = tk.Scrollbar(viewport, orient="vertical", command=canvas.yview)

    def on_scroll(first, last):
        scrollbar.set(first, last)
        layout = getattr(page, "responsive_layout", None)    # page is defined below
        if layout is not None:
            layout.apply_pins()                               # header and sidebar stay put
    canvas.configure(yscrollcommand=on_scroll)

    scrollbar.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)

    page = tk.Frame(canvas, bg=background, height=design_height)
    page.pack_propagate(False)
    page_window = canvas.create_window((0, 0), window=page, anchor="nw")

    def update_scroll_region(_event=None):
        # scroll_limit: a shorter scrollable height while part of the page is collapsed
        limit = getattr(page, "scroll_limit", None)
        canvas.configure(scrollregion=(0, 0, page.winfo_width(), min(limit or design_height, design_height)))
    page.update_scroll_region = update_scroll_region

    def fit_page_width(event):
        canvas.itemconfigure(page_window, width=event.width)
        update_scroll_region()

    page.bind("<Configure>", update_scroll_region)
    canvas.bind("<Configure>", fit_page_width)
    # Mouse wheel / touchpad: one application-wide handler (install_wheel_scrolling) scrolls
    # the page under the pointer, wherever the pointer is on that page.
    canvas.is_page_scroller = True
    install_wheel_scrolling(canvas)

    # Keep these references alive and available for page teardown if needed.
    page.scroll_viewport = viewport
    page.scroll_canvas = canvas
    page.scrollbar = scrollbar
    return page


# ---------------------------------------------------------------- natural scrolling
_WHEEL_UNIT = 120          # one notch of a Windows mouse wheel


def _scrolls_itself(widget):
    """True for widgets with their own vertical scrolling that currently have something to
    scroll (alert table canvas, Treeview, Listbox, Text). They keep the wheel."""
    if getattr(widget, "is_page_scroller", False):
        return False
    try:
        if not widget.cget("yscrollcommand"):
            return False
        first, last = widget.yview()
        return first > 0.0 or last < 1.0
    except (tk.TclError, AttributeError, ValueError):
        return False


def _scroll_target_for(widget):
    """What the wheel should scroll: the innermost widget under the pointer that has its own
    overflowing content (e.g. the alert table), otherwise the page canvas it sits on."""
    while widget is not None:
        if getattr(widget, "is_pinned", False):
            return None                      # over the fixed header or sidebar: don't scroll the page
        if getattr(widget, "is_page_scroller", False):
            return widget
        if _scrolls_itself(widget):
            return widget
        widget = getattr(widget, "master", None)
    return None


def _on_wheel(event):
    try:
        widget = event.widget.winfo_containing(event.x_root, event.y_root)
    except (tk.TclError, AttributeError, KeyError):
        return
    canvas = _scroll_target_for(widget)
    if canvas is None or not canvas.winfo_ismapped():
        return
    if not getattr(canvas, "is_page_scroller", False) and canvas.winfo_class() != "Canvas":
        return    # Treeview / Listbox / Text scroll themselves with Tk's own wheel bindings
    try:
        first, last = canvas.yview()
    except tk.TclError:
        return
    if first <= 0.0 and last >= 1.0:
        return                               # page fits in the window: nothing to scroll
    # Precision touchpads send small deltas; accumulate them into whole steps.
    acc = getattr(canvas, "_wheel_acc", 0) + event.delta
    steps = int(acc / _WHEEL_UNIT)
    canvas._wheel_acc = acc - steps * _WHEEL_UNIT
    if steps:
        canvas.yview_scroll(-steps * 2, "units")


def install_wheel_scrolling(any_widget):
    """Install the wheel handler once per Tk application (both apps share this module)."""
    root = any_widget.winfo_toplevel()._root()
    if getattr(root, "_cs_wheel_installed", False):
        return
    root.bind_all("<MouseWheel>", _on_wheel, add="+")
    root._cs_wheel_installed = True

