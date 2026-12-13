"""
environment_tab.py - the content of the "Detection Environment" tab.

Shared drawing code only (like responsive_layout.py): dashboard.py and CyberSentry_single.py
each have their own page class (header, sidebar, colours) and call build_environment_panel().

The panel never touches detection. It shows:
  * Normal Monitoring  - the default: real traffic only, after On; nothing generated here.
  * Heavy Network Environment - optional, disabled by default; Enable/Disable drive
    backend/environment_service.HeavyEnvironmentService, and the state shown is read
    from that service (the real generator process), never from the buttons.
"""
import tkinter as tk

from environment_service import (DISABLED, FAILED, FINISHED, INTENSITIES, RUNNING, STARTING, STOPPING,
                                 format_stats)

STATE_COLORS = {DISABLED: "#9AA5B1", STARTING: "#FFC107", RUNNING: "#FF6B6B", STOPPING: "#FFC107",
                FINISHED: "#4CAF50", FAILED: "#FF5555"}
STATE_TEXT = {
    DISABLED: "DISABLED - no traffic is being generated",
    STARTING: "STARTING - launching the traffic generator",
    RUNNING: "RUNNING - generating test traffic to this PC (127.0.0.1)",
    STOPPING: "STOPPING - the generator is finishing and saving its log",
    FINISHED: "FINISHED - the scenario ended; click Disable to clear",
    FAILED: "FAILED - see the reason below; click Disable to clear",
}


def _is_loopback(interface):
    return "loopback" in str(interface or "").lower()


def build_environment_panel(parent, app, service, colors, fonts, poll_ms=1000):
    """Draw the tab content into `parent` (a frame). Returns the frame holding the panel.

    app      : the app object; only .selected_interface and .control_state are read
    service  : HeavyEnvironmentService
    colors   : dict with BG, PANEL, TEXT, MUTED, ACCENT
    fonts    : dict with title, text, small
    """
    c, f = colors, fonts
    root = tk.Frame(parent, bg=c["BG"])

    # ---------------------------------------------------------------- Normal Monitoring
    normal = tk.Frame(root, bg=c["PANEL"], padx=18, pady=12)
    normal.pack(fill="x", pady=(0, 14))
    tk.Label(normal, text="Normal Monitoring  (default operating mode)", bg=c["PANEL"], fg=c["TEXT"],
             font=f["title"], anchor="w").pack(fill="x")
    tk.Label(normal, bg=c["PANEL"], fg=c["TEXT"], font=f["small"], justify="left", anchor="w", wraplength=1000,
             text=("CyberSentry captures only real traffic on the interface selected on the Dashboard, and only "
                   "after you click On. Nothing is generated in this mode. Every decision comes from the original "
                   "MAD-GAN with its trained threshold; the same detector is used in both modes, and alerts are "
                   "never filtered, suppressed or relabelled.")).pack(fill="x", pady=(6, 4))
    monitoring_label = tk.Label(normal, bg=c["PANEL"], fg=c["MUTED"], font=f["small"], anchor="w")
    monitoring_label.pack(fill="x")

    # ---------------------------------------------------------------- Heavy Network Environment
    heavy = tk.Frame(root, bg=c["PANEL"], padx=18, pady=12)
    heavy.pack(fill="x")
    tk.Label(heavy, text="Heavy Network Environment  (optional, disabled by default)", bg=c["PANEL"],
             fg=c["TEXT"], font=f["title"], anchor="w").pack(fill="x")
    tk.Label(heavy, bg=c["PANEL"], fg=c["TEXT"], font=f["small"], justify="left", anchor="w", wraplength=1000,
             text=("Runs the existing Live Simulation mixed scenario (normal background traffic plus timed "
                   "suspicious events) as a separate program, sending bounded test traffic to this PC "
                   "(127.0.0.1) only. CyberSentry sees it only by capturing it: select \"Loopback "
                   "Pseudo-Interface 1\" on the Dashboard and click On. Ground truth stays with the simulator "
                   "(Live_simulation/logs) and is never sent to the detector. This does not change detection "
                   "and does not reduce false alerts on ordinary traffic.")).pack(fill="x", pady=(6, 10))

    controls = tk.Frame(heavy, bg=c["PANEL"])
    controls.pack(fill="x", pady=(0, 10))
    tk.Label(controls, text="Intensity:", bg=c["PANEL"], fg=c["TEXT"], font=f["text"]).pack(side="left")
    intensity = tk.StringVar(value="Low")
    radios = []
    for name, info in zip(INTENSITIES, ("180 s, 5 events", "240 s, 6 events", "300 s, 7 events")):
        rb = tk.Radiobutton(controls, text=f"{name} ({info})", value=name, variable=intensity, bg=c["PANEL"],
                            fg=c["TEXT"], selectcolor=c["BG"], activebackground=c["PANEL"],
                            activeforeground=c["TEXT"], font=f["small"])
        rb.pack(side="left", padx=(12, 0))
        radios.append(rb)

    buttons = tk.Frame(heavy, bg=c["PANEL"])
    buttons.pack(fill="x", pady=(0, 10))
    message = tk.Label(heavy, bg=c["PANEL"], fg=c["MUTED"], font=f["small"], anchor="w")

    def on_enable():
        ok, msg = service.enable(intensity.get())
        message.config(text=msg, fg=c["TEXT"] if ok else STATE_COLORS[FAILED])
        refresh(reschedule=False)

    def on_disable():
        ok, msg = service.disable()
        message.config(text=msg, fg=c["TEXT"])
        refresh(reschedule=False)

    enable_btn = tk.Button(buttons, text="Enable", font=f["text"], bg="#1F8A4C", fg="white", bd=0,
                           activebackground="#27A65C", cursor="hand2", width=12, command=on_enable)
    disable_btn = tk.Button(buttons, text="Disable", font=f["text"], bg="#B03A3A", fg="white", bd=0,
                            activebackground="#D04848", cursor="hand2", width=12, command=on_disable)
    enable_btn.pack(side="left")
    disable_btn.pack(side="left", padx=(12, 0))
    message.pack(fill="x", pady=(0, 6))

    state_label = tk.Label(heavy, bg=c["PANEL"], font=f["title"], anchor="w")
    state_label.pack(fill="x")
    detail_label = tk.Label(heavy, bg=c["PANEL"], fg=c["TEXT"], font=f["small"], anchor="w", justify="left")
    detail_label.pack(fill="x", pady=(4, 0))
    stats_label = tk.Label(heavy, bg=c["PANEL"], fg=c["TEXT"], font=f["small"], anchor="w", justify="left",
                           wraplength=1000)
    stats_label.pack(fill="x", pady=(4, 0))
    truth_label = tk.Label(heavy, bg=c["PANEL"], fg=c["MUTED"], font=f["small"], anchor="w", justify="left",
                           wraplength=1000)
    truth_label.pack(fill="x", pady=(4, 0))
    warning_label = tk.Label(heavy, bg=c["PANEL"], fg="#FFC107", font=f["small"], anchor="w", justify="left",
                             wraplength=1000)
    warning_label.pack(fill="x", pady=(6, 0))

    def refresh(reschedule=True):
        if not root.winfo_exists():
            return
        st = service.state()
        state = st["state"]
        iface = getattr(app, "selected_interface", "")
        monitoring = getattr(app, "control_state", "Off")
        monitoring_label.config(text=f"Current monitoring: interface \"{iface}\", state {monitoring}.")

        state_label.config(text=f"State: {STATE_TEXT[state]}", fg=STATE_COLORS[state])
        active = st["running"]
        enable_btn.config(state="disabled" if active else "normal")
        disable_btn.config(state="normal" if (active or state in (FINISHED, FAILED)) else "disabled")
        for rb in radios:
            rb.config(state="disabled" if active else "normal")

        if state == DISABLED:
            detail_label.config(text="Generator process: none.")
        else:
            dur = st.get("duration_s")
            detail_label.config(text=(
                f"Generator process: {'pid ' + str(st['pid']) if st['pid'] else 'ended'}  |  intensity "
                f"{st['intensity']}  |  target {st['target']}  |  elapsed {st.get('elapsed_s') or 0:.0f} s"
                + (f" of {dur:.0f} s" if dur else "")
                + (f"  |  result: {st['result_status']}" if st.get("result_status") else "")))
        stats_label.config(text="Generated traffic: " + format_stats(st) if state != DISABLED or st["stats"]
                           else "Generated traffic: none in this session.")
        if st.get("error"):
            truth_label.config(text=f"Reason: {st['error']}", fg=STATE_COLORS[FAILED])
        elif st.get("ground_truth"):
            truth_label.config(text=f"Ground truth saved by the simulator: {st['ground_truth']}", fg=c["MUTED"])
        else:
            truth_label.config(text="Suspicious events come from 127.0.0.66; the simulator keeps the ground "
                                    "truth for comparison after the run.", fg=c["MUTED"])

        if active and not _is_loopback(iface):
            warning_label.config(text=(f"Capture interface is \"{iface}\": traffic generated to 127.0.0.1 is NOT "
                                       "visible there. Select \"Loopback Pseudo-Interface 1\" on the Dashboard "
                                       "(click Off first if monitoring is on) to observe it."))
        elif active and monitoring != "Active":
            warning_label.config(text="Monitoring is not On: the generated traffic is not being captured. "
                                      "Click On on the Dashboard to observe it.")
        else:
            warning_label.config(text="")
        if reschedule:
            root.after(poll_ms, refresh)

    refresh()
    return root
