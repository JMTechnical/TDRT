"""Graphical interface (Tk).

A view over the same engine the command line uses: every long operation is
``tdrt.workflow.run_workflow`` or ``tdrt.workflow.acquire_image`` on a worker thread, and every
list or chart is read from the case database. Nothing is decided here that the CLI does not also do.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Optional

from .. import __version__
from ..acquisition import devices as devmod
from ..acquisition.imager import IMAGE_SUFFIXES, ImagingError
from ..decryption.keys import AuthError, normalise_token, token_minutes_left, token_problem
from ..engine import Case
from ..recordio import plaintext_path
from ..tesla import CAMERAS
from ..timeline.index import build as build_timeline
from ..util import RateMeter, human_duration, human_size, mask_vin, parse_when, setup_logging
from ..video import ffmpeg
from ..workflow import STEP_LABELS, STEPS, Cancelled, WorkflowOptions, acquire_image, run_workflow

log = logging.getLogger("tdrt.gui")

STATUSES = ("confirmed", "partial", "unverified", "unrecoverable")
ROW_COLOUR = {"confirmed": "#e3f4e3", "partial": "#fff3cc", "unverified": "#e2ebff", "unrecoverable": "#f9dcdc"}
BAR_COLOUR = {"confirmed": "#3a9d3a", "partial": "#e0a100", "unverified": "#4a78d0", "unrecoverable": "#c0392b"}
STATUS_HELP = ("confirmed: content verified   partial: some content missing or failing validation   "
               "unverified: located, content not verifiable (e.g. still encrypted)   "
               "unrecoverable: existed, content no longer on the medium")
WRITE_BLOCK_NOTE = ("TDRT opens sources read-only and never writes to them. For formal forensic work attach the "
                    "device through a hardware write blocker and work from an image, not the device.")
NO_EVIDENCE_NOTE = ("A gap, a missing camera or an absent recording means only that no recoverable trace was found "
                    "on this medium. It is not evidence that nothing was recorded or that anything was deleted "
                    "deliberately.")


def open_path(path) -> None:
    """Open a file or folder with the operating system's default application."""
    path = str(path)
    if sys.platform == "win32":
        os.startfile(path)  # noqa: S606 - user-initiated open of a file inside the case
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", path])


def confidence_dots(value: Optional[float]) -> str:
    n = round(max(0.0, min(1.0, value or 0.0)) * 5)
    return "\u25cf" * n + "\u25cb" * (5 - n)


class App(tk.Tk):
    def __init__(self, case_dir: Optional[str] = None, interactive: bool = True):
        super().__init__()
        self.title(f"Tesla Dashcam Recovery Toolkit {__version__}")
        self.geometry("1240x800")
        self.minsize(1000, 640)
        self.interactive = interactive
        self.case: Optional[Case] = None
        self.events: queue.Queue = queue.Queue()
        self.worker: Optional[threading.Thread] = None
        self.cancel_flag = threading.Event()
        self.entries: list[dict] = []
        self.visible: list[dict] = []
        self.records: dict[int, dict] = {}
        self.last_result = None
        self.last_error: Optional[str] = None
        self._meter: Optional[RateMeter] = None
        self._done: Optional[Callable[[object], None]] = None
        self._dev_paths: dict[str, str] = {}
        self._photo = None
        self._build()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(100, self._pump)
        if case_dir:
            self.open_case(case_dir)

    # --- layout ------------------------------------------------------------------------------
    def _build(self) -> None:
        top = ttk.Frame(self, padding=(8, 6))
        top.pack(fill="x")
        self.case_var, self.source_var = tk.StringVar(), tk.StringVar()
        ttk.Label(top, text="Case folder").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Entry(top, textvariable=self.case_var, state="readonly").grid(row=0, column=1, sticky="ew")
        ttk.Button(top, text="Open / create\u2026", command=self.choose_case).grid(row=0, column=2, padx=4)
        ttk.Label(top, text="Source").grid(row=1, column=0, sticky="w", padx=(0, 6), pady=(4, 0))
        ttk.Entry(top, textvariable=self.source_var).grid(row=1, column=1, sticky="ew", pady=(4, 0))
        ttk.Button(top, text="Image file\u2026", command=self.choose_image).grid(row=1, column=2, padx=4, pady=(4, 0))
        top.columnconfigure(1, weight=1)

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=8)
        for title, builder in (("Devices & imaging", self._tab_acquire), ("Recover", self._tab_recover),
                               ("Recordings", self._tab_recordings), ("Timeline", self._tab_timeline),
                               ("Telemetry & map", self._tab_telemetry), ("Export & report", self._tab_export)):
            frame = ttk.Frame(self.tabs, padding=8)
            self.tabs.add(frame, text=title)
            builder(frame)

        bar = ttk.Frame(self, padding=(8, 4))
        bar.pack(fill="x")
        self.status_var = tk.StringVar(value="Open or create a case folder to begin.")
        ttk.Label(bar, textvariable=self.status_var).pack(side="left", fill="x", expand=True)
        self.cancel_btn = ttk.Button(bar, text="Cancel", command=self.cancel, state="disabled")
        self.cancel_btn.pack(side="right")
        self.progress = ttk.Progressbar(bar, length=260, maximum=1000)
        self.progress.pack(side="right", padx=8)

    def _tab_acquire(self, f: ttk.Frame) -> None:
        ttk.Label(f, text=WRITE_BLOCK_NOTE, wraplength=1100, foreground="#555").pack(anchor="w")
        row = ttk.Frame(f)
        row.pack(fill="x", pady=6)
        self.all_devices = tk.BooleanVar(value=False)
        ttk.Button(row, text="Refresh devices", command=self.refresh_devices).pack(side="left")
        ttk.Checkbutton(row, text="include non-removable disks", variable=self.all_devices).pack(side="left", padx=8)
        ttk.Button(row, text="Use selected as source", command=self.use_device).pack(side="left", padx=8)
        ttk.Button(row, text="Create forensic image\u2026", command=self.image_device).pack(side="left")
        self.verify_image = tk.BooleanVar(value=True)
        ttk.Checkbutton(row, text="verify image against source", variable=self.verify_image).pack(side="left", padx=8)
        cols = ("size", "bus", "sector", "fs", "label", "note")
        self.dev_tree = ttk.Treeview(f, columns=cols, height=10)
        self.dev_tree.heading("#0", text="Device / partition")
        self.dev_tree.column("#0", width=300)
        for c, w in zip(cols, (110, 70, 70, 80, 140, 220)):
            self.dev_tree.heading(c, text=c.capitalize())
            self.dev_tree.column(c, width=w, anchor="w")
        self.dev_tree.pack(fill="both", expand=True)
        self.acq_text = tk.Text(f, height=8, wrap="word", state="disabled")
        self.acq_text.pack(fill="x", pady=(6, 0))

    def _tab_recover(self, f: ttk.Frame) -> None:
        steps = ttk.LabelFrame(f, text="Steps", padding=6)
        steps.grid(row=0, column=0, sticky="nw")
        self.step_vars = {s: tk.BooleanVar(value=True) for s in STEPS}
        for i, s in enumerate(STEPS):
            ttk.Checkbutton(steps, text=STEP_LABELS[s], variable=self.step_vars[s]).grid(row=i, column=0, sticky="w")

        opts = ttk.LabelFrame(f, text="Options", padding=6)
        opts.grid(row=0, column=1, sticky="nwe", padx=8)
        self.unalloc_var, self.deep_var = tk.BooleanVar(value=False), tk.BooleanVar(value=True)
        self.decode_var, self.thumbs_var = tk.BooleanVar(value=False), tk.BooleanVar(value=ffmpeg.available())
        self.workers_var = tk.IntVar(value=min(8, os.cpu_count() or 4))
        ttk.Checkbutton(opts, text="Scan unallocated space only (faster; live files come from the filesystem)",
                        variable=self.unalloc_var).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Checkbutton(opts, text="Deep scan for headless video fragments", variable=self.deep_var).grid(
            row=1, column=0, columnspan=3, sticky="w")
        ttk.Checkbutton(opts, text="Decode-test every clip with FFmpeg", variable=self.decode_var).grid(
            row=2, column=0, columnspan=3, sticky="w")
        ttk.Checkbutton(opts, text="Extract preview thumbnails", variable=self.thumbs_var).grid(
            row=3, column=0, columnspan=3, sticky="w")
        ttk.Label(opts, text="Parallel workers").grid(row=4, column=0, sticky="w", pady=(4, 0))
        ttk.Spinbox(opts, from_=1, to=32, width=5, textvariable=self.workers_var).grid(row=4, column=1, sticky="w", pady=(4, 0))
        ttk.Label(opts, text="FFmpeg: " + (ffmpeg.version() or "not found (decode tests, thumbnails and remuxing "
                                           "are skipped)"), foreground="#555").grid(row=5, column=0, columnspan=3, sticky="w", pady=(4, 0))

        dec = ttk.LabelFrame(f, text="Decryption (encrypted recordings, firmware 2026.20+)", padding=6)
        dec.grid(row=1, column=0, columnspan=2, sticky="we", pady=8)
        self.token_var, self.vin_var, self.keys_var = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.keys_only_var = tk.BooleanVar(value=False)
        ttk.Label(dec, text="Tesla access token").grid(row=0, column=0, sticky="w")
        ttk.Entry(dec, textvariable=self.token_var, show="\u2022", width=50).grid(row=0, column=1, sticky="we", padx=6)
        acts = ttk.Frame(dec)
        acts.grid(row=0, column=2, sticky="w")
        ttk.Button(acts, text="Sign in to Tesla\u2026", command=self.signin_clicked).pack(side="left")
        ttk.Label(acts, text="or paste a token. Kept in memory only; cleared after the run; never logged",
                  foreground="#555").pack(side="left", padx=6)
        ttk.Label(dec, text="VIN (only if unreadable)").grid(row=1, column=0, sticky="w", pady=(4, 0))
        ttk.Entry(dec, textvariable=self.vin_var, width=24).grid(row=1, column=1, sticky="w", padx=6, pady=(4, 0))
        ttk.Label(dec, text="Import keys (JSON)").grid(row=2, column=0, sticky="w", pady=(4, 0))
        ttk.Entry(dec, textvariable=self.keys_var).grid(row=2, column=1, sticky="we", padx=6, pady=(4, 0))
        ttk.Button(dec, text="Browse\u2026", command=lambda: self._browse_into(
            self.keys_var, [("JSON", "*.json"), ("All files", "*.*")])).grid(row=2, column=2, sticky="w", pady=(4, 0))
        ttk.Checkbutton(dec, text="Fetch and store keys only; decrypt in a later run (which then needs no token)",
                        variable=self.keys_only_var).grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 0))
        ttk.Label(dec, text="'Sign in to Tesla' opens Tesla's own sign-in page in a separate browser window with a "
                            "temporary profile; your password goes only to Tesla. Keys are requested only from "
                            "https://dashcam.tesla.com; only header metadata is sent, never video. Without a token, "
                            "stored or imported keys are used.",
                  wraplength=1050, foreground="#555").grid(row=4, column=0, columnspan=3, sticky="w", pady=(4, 0))
        dec.columnconfigure(1, weight=1)

        run = ttk.Frame(f)
        run.grid(row=2, column=0, columnspan=2, sticky="we")
        self.run_btn = ttk.Button(run, text="Run selected steps", command=self.run_clicked)
        self.run_btn.pack(side="left")
        self.step_var = tk.StringVar()
        ttk.Label(run, textvariable=self.step_var).pack(side="left", padx=12)
        self.log_text = tk.Text(f, height=14, wrap="word", state="disabled")
        self.log_text.grid(row=3, column=0, columnspan=2, sticky="nsew", pady=(6, 0))
        f.columnconfigure(1, weight=1)
        f.rowconfigure(3, weight=1)

    def _tab_recordings(self, f: ttk.Frame) -> None:
        flt = ttk.Frame(f)
        flt.pack(fill="x")
        self.from_var, self.to_var = tk.StringVar(), tk.StringVar()
        ttk.Label(flt, text="From").pack(side="left")
        ttk.Entry(flt, textvariable=self.from_var, width=19).pack(side="left", padx=(4, 8))
        ttk.Label(flt, text="To").pack(side="left")
        ttk.Entry(flt, textvariable=self.to_var, width=19).pack(side="left", padx=(4, 8))
        ttk.Label(flt, text="(vehicle local time, e.g. 2026-11-03 10:05)", foreground="#555").pack(side="left")
        ttk.Button(flt, text="Apply", command=self.apply_filter).pack(side="left", padx=8)
        ttk.Button(flt, text="Clear", command=self.clear_filter).pack(side="left")
        ttk.Button(flt, text="Reload", command=self.refresh).pack(side="right")

        flt2 = ttk.Frame(f)
        flt2.pack(fill="x", pady=4)
        self.camera_vars = {c: tk.BooleanVar(value=True) for c in CAMERAS + ("unresolved",)}
        ttk.Label(flt2, text="Cameras").pack(side="left")
        for c, v in self.camera_vars.items():
            ttk.Checkbutton(flt2, text=c, variable=v, command=self.apply_filter).pack(side="left", padx=2)
        flt3 = ttk.Frame(f)
        flt3.pack(fill="x")
        self.status_vars = {s: tk.BooleanVar(value=True) for s in STATUSES}
        ttk.Label(flt3, text="Classification").pack(side="left")
        for s, v in self.status_vars.items():
            tk.Checkbutton(flt3, text=s, variable=v, command=self.apply_filter, background=ROW_COLOUR[s]).pack(
                side="left", padx=2)
        self.unresolved_var, self.dups_var = tk.BooleanVar(value=True), tk.BooleanVar(value=False)
        ttk.Checkbutton(flt3, text="keep time-unresolved candidates when filtering by time",
                        variable=self.unresolved_var, command=self.apply_filter).pack(side="left", padx=10)
        ttk.Checkbutton(flt3, text="show duplicates", variable=self.dups_var, command=self.refresh).pack(side="left")
        ttk.Label(f, text=STATUS_HELP, foreground="#555", wraplength=1150).pack(anchor="w", pady=(2, 4))

        panes = ttk.PanedWindow(f, orient="horizontal")
        panes.pack(fill="both", expand=True)
        left = ttk.Frame(panes)
        cols = ("conf", "id", "start", "dur", "camera", "status", "origin", "enc", "video", "name")
        self.rec_tree = ttk.Treeview(left, columns=cols, show="headings", selectmode="browse")
        for c, text, w in zip(cols, ("Confidence", "#", "Start (local)", "s", "Camera", "Class", "Origin", "Encryption",
                                     "Video", "Original name / path"), (80, 45, 135, 40, 105, 85, 95, 110, 75, 330)):
            self.rec_tree.heading(c, text=text)
            self.rec_tree.column(c, width=w, anchor="w", stretch=c == "name")
        for s, colour in ROW_COLOUR.items():
            self.rec_tree.tag_configure(s, background=colour)
        scroll = ttk.Scrollbar(left, orient="vertical", command=self.rec_tree.yview)
        self.rec_tree.configure(yscrollcommand=scroll.set)
        self.rec_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.rec_tree.bind("<<TreeviewSelect>>", lambda e: self._show_selected())
        panes.add(left, weight=3)

        right = ttk.Frame(panes, padding=(8, 0))
        self.preview = ttk.Label(right, text="No preview", anchor="center", relief="groove")
        self.preview.pack(fill="x", ipady=40)
        btns = ttk.Frame(right)
        btns.pack(fill="x", pady=4)
        ttk.Button(btns, text="Play", command=self.play_selected).pack(side="left")
        ttk.Button(btns, text="Make preview", command=self.make_preview).pack(side="left", padx=4)
        ttk.Button(btns, text="Show telemetry", command=self.show_telemetry).pack(side="left")
        self.detail = tk.Text(right, width=52, wrap="word", state="disabled")
        self.detail.pack(fill="both", expand=True)
        panes.add(right, weight=2)
        self.count_var = tk.StringVar()
        ttk.Label(f, textvariable=self.count_var).pack(anchor="w", pady=(4, 0))

    def _tab_timeline(self, f: ttk.Frame) -> None:
        ttk.Label(f, text="Recordings matching the filter on the Recordings tab, one lane per camera. "
                          "Click a bar to select it. " + NO_EVIDENCE_NOTE, wraplength=1150,
                  foreground="#555").pack(anchor="w")
        self.tl_canvas = tk.Canvas(f, background="white", height=380, highlightthickness=1,
                                   highlightbackground="#bbb")
        xs = ttk.Scrollbar(f, orient="horizontal", command=self.tl_canvas.xview)
        self.tl_canvas.configure(xscrollcommand=xs.set)
        self.tl_canvas.pack(fill="both", expand=True, pady=(6, 0))
        xs.pack(fill="x")
        self.tl_info = tk.StringVar()
        ttk.Label(f, textvariable=self.tl_info, wraplength=1150).pack(anchor="w", pady=4)

    def _tab_telemetry(self, f: ttk.Frame) -> None:
        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Button(row, text="Selected recording", command=self.show_telemetry).pack(side="left")
        ttk.Button(row, text="All GPS tracks", command=self.show_all_tracks).pack(side="left", padx=6)
        ttk.Button(row, text="Open map in browser", command=lambda: self._open_case_file("telemetry/map.html")).pack(side="left")
        ttk.Button(row, text="Open telemetry folder", command=lambda: self._open_case_file("telemetry")).pack(side="left", padx=6)
        self.tm_info = tk.StringVar(value="Run the 'Extracting telemetry' step, then select a recording.")
        ttk.Label(f, textvariable=self.tm_info, wraplength=1150).pack(anchor="w", pady=4)
        body = ttk.Frame(f)
        body.pack(fill="both", expand=True)
        self.map_canvas = tk.Canvas(body, background="#f6f6f2", highlightthickness=1, highlightbackground="#bbb")
        self.map_canvas.pack(side="left", fill="both", expand=True)
        self.speed_canvas = tk.Canvas(body, background="white", width=460, highlightthickness=1,
                                      highlightbackground="#bbb")
        self.speed_canvas.pack(side="left", fill="y", padx=(8, 0))

    def _tab_export(self, f: ttk.Frame) -> None:
        box = ttk.LabelFrame(f, text="Export recordings", padding=6)
        box.pack(fill="x")
        self.layout_var, self.dest_var = tk.StringVar(value="tesla"), tk.StringVar()
        self.link_var, self.allenc_var, self.grid_var = tk.BooleanVar(), tk.BooleanVar(), tk.BooleanVar()
        for i, (value, text) in enumerate((("tesla", "Tesla-compatible folders (TeslaCam/\u2026)"),
                                           ("chrono", "By date"), ("flat", "Flat list"))):
            ttk.Radiobutton(box, text=text, value=value, variable=self.layout_var).grid(row=0, column=i, sticky="w", padx=4)
        ttk.Label(box, text="Destination").grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(box, textvariable=self.dest_var).grid(row=1, column=1, columnspan=2, sticky="we", pady=(6, 0))
        ttk.Button(box, text="Browse\u2026", command=self._browse_dest).grid(row=1, column=3, padx=4, pady=(6, 0))
        ttk.Label(box, text="(empty: <case>/export/<layout>)", foreground="#555").grid(row=1, column=4, sticky="w", pady=(6, 0))
        ttk.Checkbutton(box, text="Hard-link instead of copying", variable=self.link_var).grid(row=2, column=0, sticky="w")
        ttk.Checkbutton(box, text="Also copy encrypted containers still only in the source",
                        variable=self.allenc_var).grid(row=2, column=1, sticky="w")
        ttk.Checkbutton(box, text="Render synchronised multi-camera layouts (FFmpeg)",
                        variable=self.grid_var).grid(row=2, column=2, sticky="w")
        ttk.Label(box, text="The time window on the Recordings tab limits what is exported. Unknown folders, times "
                            "and cameras go under Unresolved/; damaged recordings under Partial/. In-car playback of "
                            "an exported tree is not tested by this tool.", wraplength=1100,
                  foreground="#555").grid(row=3, column=0, columnspan=5, sticky="w", pady=(4, 0))
        box.columnconfigure(2, weight=1)
        row = ttk.Frame(f)
        row.pack(fill="x", pady=8)
        ttk.Button(row, text="Export", command=self.export_clicked).pack(side="left")
        ttk.Button(row, text="Write reports + audit", command=self.report_clicked).pack(side="left", padx=6)
        ttk.Button(row, text="Open HTML report", command=lambda: self._open_case_file("reports/report.html")).pack(side="left")
        ttk.Button(row, text="Open case folder", command=lambda: self._open_case_file(".")).pack(side="left", padx=6)
        self.showvin_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text="show VINs in full in reports", variable=self.showvin_var).pack(side="left", padx=6)
        self.exp_text = tk.Text(f, wrap="word", state="disabled")
        self.exp_text.pack(fill="both", expand=True)

    # --- small helpers -----------------------------------------------------------------------
    @staticmethod
    def _append(widget: tk.Text, text: str, clear: bool = False) -> None:
        widget.configure(state="normal")
        if clear:
            widget.delete("1.0", "end")
        widget.insert("end", text + "\n")
        widget.see("end")
        widget.configure(state="disabled")

    def alert(self, text: str, error: bool = False) -> None:
        self.status_var.set(text.splitlines()[0][:200])
        if error:
            self.last_error = text
        if self.interactive:
            (messagebox.showerror if error else messagebox.showinfo)("TDRT", text, parent=self)

    def _browse_into(self, var: tk.StringVar, types: list) -> None:
        path = filedialog.askopenfilename(parent=self, filetypes=types)
        if path:
            var.set(path)

    def _browse_dest(self) -> None:
        path = filedialog.askdirectory(parent=self, title="Export destination")
        if path:
            self.dest_var.set(path)

    def _open_case_file(self, rel: str) -> None:
        if not self.case:
            return self.alert("Open a case first.")
        p = self.case.dir / rel
        if not p.exists():
            return self.alert(f"{p} does not exist yet; run the step that creates it.")
        open_path(p)

    def window(self) -> tuple[Optional[datetime], Optional[datetime]]:
        return parse_when(self.from_var.get()), parse_when(self.to_var.get(), end=True)

    # --- case and source -----------------------------------------------------------------------
    def choose_case(self) -> None:
        path = filedialog.askdirectory(parent=self, title="Case folder (created if empty)")
        if path:
            self.open_case(path)

    def choose_image(self) -> None:
        path = filedialog.askopenfilename(parent=self, title="Disk image", filetypes=[
            ("Disk images", "*.dd *.raw *.img *.bin *.001"), ("All files", "*.*")])
        if path:
            self.source_var.set(path)

    def open_case(self, path) -> None:
        if self.is_busy:
            return self.alert("Wait for the running operation to finish first.")
        if self.case:
            self.case.close()
        self.case = Case(path)
        setup_logging(False, self.case.dir / "logs" / "tdrt.log")
        self.case_var.set(str(self.case.dir))
        row = self.case.db.get_source()
        if row:
            self.source_var.set(row["path"])
        self.status_var.set(f"Case {self.case.dir}" + (f" - source {row['path']}" if row else " - no source yet"))
        self.refresh()

    def _ready(self, need_source: bool = True) -> bool:
        if self.is_busy:
            self.alert("Another operation is still running.")
            return False
        if not self.case:
            self.alert("Open or create a case folder first.")
            return False
        if need_source and not self.source_var.get().strip() and not self.case.db.get_source():
            self.alert("Choose a source: a disk image file, or a device on the 'Devices & imaging' tab.")
            return False
        return True

    def _open_source(self) -> bool:
        """Open the case's registered source on the GUI thread so lists can be read; False if unavailable."""
        if not self.case:
            return False
        try:
            self.case.open_source()
            return True
        except (OSError, RuntimeError) as e:
            self.status_var.set(f"source not available: {e}")
            return False

    # --- worker ----------------------------------------------------------------------------------
    @property
    def is_busy(self) -> bool:
        return bool(self.worker and self.worker.is_alive())

    def start(self, label: str, job: Callable[[], object], done: Optional[Callable[[object], None]] = None) -> None:
        self.cancel_flag.clear()
        self.last_error = None
        self._meter = None
        self._done = done
        self.status_var.set(f"{label}\u2026")
        self.cancel_btn.configure(state="normal")
        self.run_btn.configure(state="disabled")

        def run() -> None:
            try:
                self.events.put(("done", label, job()))
            except (Cancelled, ImagingError, AuthError) as e:
                self.events.put(("stopped", label, str(e)))
            except Exception as e:  # worker boundary: report in the UI, keep the trace in the case log
                log.debug("%s failed", label, exc_info=True)
                self.events.put(("error", label, f"{type(e).__name__}: {e}"))
        self.worker = threading.Thread(target=run, daemon=True, name=f"tdrt-{label}")
        self.worker.start()

    def cancel(self) -> None:
        self.cancel_flag.set()
        self.status_var.set("Cancelling at the next safe point\u2026")

    def _pump(self) -> None:
        try:
            while True:
                kind, *args = self.events.get_nowait()
                getattr(self, f"_on_{kind}")(*args)
        except queue.Empty:
            pass
        self.after(100, self._pump)

    def _on_step(self, step: str, n: int, total: int) -> None:
        self._meter = None
        self.progress.configure(value=0)
        if step != "done":
            self.step_var.set(f"Step {n + 1} of {total}: {STEP_LABELS[step]}")
            self._append(self.log_text, f"[{n + 1}/{total}] {STEP_LABELS[step]}")

    def _on_msg(self, text: str) -> None:
        self._append(self.log_text, f"    {text}")

    def _on_bytes(self, label: str, done: int, total: int) -> None:
        if self._meter is None or self._meter.total != total:
            self._meter = RateMeter(total)
        self._meter.update(done)
        self.progress.configure(value=1000 * done / total if total else 0)
        self.status_var.set(f"{label}: {human_size(done)} of {human_size(total)}  "
                            f"{human_size(self._meter.speed)}/s  about {human_duration(self._meter.eta)} left")

    def _finish(self) -> None:
        self.cancel_btn.configure(state="disabled")
        self.run_btn.configure(state="normal")
        self.progress.configure(value=0)
        self.step_var.set("")

    def _on_done(self, label: str, result) -> None:
        self._finish()
        self.last_result = result
        self.status_var.set(f"{label}: finished")
        if self._done:
            self._done(result)

    def _on_stopped(self, label: str, text: str) -> None:
        self._finish()
        self._append(self.log_text, f"stopped: {text}")
        self.alert(f"{label} stopped: {text}")
        self.refresh()

    def _on_error(self, label: str, text: str) -> None:
        self._finish()
        self._append(self.log_text, f"ERROR {text}")
        self.alert(f"{label} failed.\n\n{text}\n\nDetails are in the case log (logs/tdrt.log).", error=True)

    def _on_thumb(self, rec_id: int, ok: bool) -> None:
        sel = self.selected_id()
        if sel == rec_id:
            self._show_selected()
        if not ok:
            self.status_var.set("no preview could be extracted from this recording")

    # --- devices and imaging -----------------------------------------------------------------
    def refresh_devices(self) -> None:
        if self.is_busy:
            return self.alert("Another operation is still running.")
        only_removable = not self.all_devices.get()
        self.start("Listing devices", lambda: devmod.list_devices(removable_only=only_removable), self._fill_devices)

    def _fill_devices(self, devs: list) -> None:
        self.dev_tree.delete(*self.dev_tree.get_children())
        self._dev_paths.clear()
        for d in devs:
            node = self.dev_tree.insert("", "end", text=f"{d.source_path}  {d.name}", open=True, values=(
                human_size(d.size), d.bus or "", d.sector_size or "", "", "",
                ("read-only " if d.read_only else "") + (d.partition_style or "")))
            self._dev_paths[node] = d.source_path
            for p in d.partitions:
                item = self.dev_tree.insert(node, "end", values=(human_size(p.size), "", "", p.filesystem or "?",
                                                                 p.label or "", p.mount or ""),
                                            text=f"partition {p.index}  {p.source_path or '(no volume path)'}")
                if p.source_path:
                    self._dev_paths[item] = p.source_path
        if not devs:
            self._append(self.acq_text, "No removable storage devices found. Tick 'include non-removable disks' to "
                                        "list every disk. Whole-disk access usually needs administrator/root rights.")

    def selected_device(self) -> Optional[str]:
        sel = self.dev_tree.selection()
        return self._dev_paths.get(sel[0]) if sel else None

    def use_device(self) -> None:
        path = self.selected_device()
        if not path:
            return self.alert("Select a device or a partition with a volume path first.")
        self.source_var.set(path)
        self.status_var.set(f"Source set to {path}. Imaging it first is strongly recommended.")

    def image_device(self) -> None:
        source = self.selected_device() or self.source_var.get().strip()
        if not source:
            return self.alert("Select a device to image first.")
        if not self._ready(need_source=False):
            return
        dest = filedialog.asksaveasfilename(parent=self, title="Save forensic image as", defaultextension=".dd",
                                            filetypes=[("Raw image", " ".join("*" + s for s in IMAGE_SUFFIXES))])
        if dest:
            self.start_imaging(source, dest)

    def start_imaging(self, source: str, dest: str) -> None:
        case_dir, verify = self.case.dir, self.verify_image.get()
        self._append(self.acq_text, f"imaging {source} -> {dest}", clear=True)

        def job():
            return acquire_image(source, dest, case_dir=case_dir, verify=verify, cancel=self.cancel_flag.is_set,
                                 on_bytes=lambda phase, d, t: self.events.put(("bytes", phase, d, t)))

        def done(res) -> None:
            v = res.verification or {}
            self._append(self.acq_text, f"SHA-256 {res.sha256}\nsize {res.size} bytes, "
                                        f"{len(res.bad_ranges)} unreadable range(s)"
                         + (f"\nimage matches source on re-read: {v.get('image_matches_source')}" if v else
                            "\nnot verified against the source"))
            for off, n, _ in res.bad_ranges[:20]:
                self._append(self.acq_text, f"  unreadable: offset {off}, {n} bytes (zero-filled in the image)")
            self.source_var.set(str(dest))
            self.status_var.set("Image created and registered as the case source.")
        self.start("Imaging", job, done)

    # --- workflow --------------------------------------------------------------------------------
    def options(self) -> WorkflowOptions:
        start, end = self.window()
        return WorkflowOptions(
            source=self.source_var.get().strip() or None,
            steps=tuple(s for s in STEPS if self.step_vars[s].get()),
            unallocated_only=self.unalloc_var.get(), deep=self.deep_var.get(), workers=int(self.workers_var.get()),
            token=normalise_token(self.token_var.get()), vin=self.vin_var.get().strip().upper() or None,
            import_keys=self.keys_var.get().strip() or None, keys_only=self.keys_only_var.get(),
            decode=self.decode_var.get(),
            thumbs=self.thumbs_var.get(), start=start, end=end, layout=self.layout_var.get(),
            export_dest=self.dest_var.get().strip() or None, link=self.link_var.get(), grid=self.grid_var.get(),
            mask_vin=not self.showvin_var.get())

    def run_clicked(self) -> None:
        if not self._ready():
            return
        try:
            opts = self.options()
        except ValueError as e:
            return self.alert(str(e), error=True)
        if not opts.steps:
            return self.alert("Tick at least one step.")
        problem = token_problem(opts.token) if opts.token and "decrypt" in opts.steps else None
        if problem:
            return self.alert(f"The Tesla token cannot be used: {problem}.", error=True)
        self.start_workflow(opts)

    def signin_clicked(self) -> None:
        """Open Tesla's sign-in page in its own browser window; put the resulting token in the token box."""
        if self.is_busy:
            return self.alert("Another operation is still running.")

        def job():
            from ..decryption.signin import sign_in
            return sign_in(cancel=self.cancel_flag.is_set, on_status=lambda m: self.events.put(("msg", m)))

        def done(token: str) -> None:
            self.token_var.set(token)
            left = token_minutes_left(token)
            self.status_var.set("Signed in to Tesla." + (f" The token is valid for about {left // 60} h {left % 60} min."
                                                         if left is not None else "") +
                                " It is held in memory only. Now run the Decrypting step.")
        self.start("Tesla sign-in", job, done)

    def start_workflow(self, opts: WorkflowOptions) -> None:
        case = self.case
        self._append(self.log_text, f"--- {datetime.now():%Y-%m-%d %H:%M:%S} ---", clear=True)

        def job():
            return run_workflow(case, opts, cancel=self.cancel_flag.is_set,
                                on_step=lambda s, n, t: self.events.put(("step", s, n, t)),
                                on_message=lambda m: self.events.put(("msg", m)),
                                on_bytes=lambda d, t: self.events.put(("bytes", "progress", d, t)))

        def done(res: dict) -> None:
            self.token_var.set("")
            for line in summarise(res):
                self._append(self.log_text, line)
            self.refresh()
        self.start("Workflow", job, done)

    def export_clicked(self) -> None:
        if not self._ready():
            return
        try:
            opts = self.options()
        except ValueError as e:
            return self.alert(str(e), error=True)
        case, all_enc = self.case, self.allenc_var.get()

        def job():
            from ..export.exporter import export_case
            case.open_source(opts.source)
            return export_case(case, opts.export_dest, layout=opts.layout, link=opts.link, all_encrypted=all_enc,
                               start=opts.start, end=opts.end, grid=opts.grid,
                               progress=lambda m: self.events.put(("msg", m)))

        def done(s: dict) -> None:
            self._append(self.exp_text, f"Exported {s['files']} files ({human_size(s['bytes'])}) to {s['dest']}\n"
                         f"  intact viewable clips {s['viewable']}, damaged clips as found {s['partial']}, encrypted "
                         f"originals {s['encrypted_originals']}, repaired {s['repaired']}, event/thumbnail files "
                         f"{s['metadata_files']}, multi-camera layouts {s['grids']}\n"
                         f"  {s['unresolved']} under Unresolved/; {s['skipped_still_on_source']} encrypted recordings "
                         f"left in the source only\n  manifest.csv / manifest.json list every file with its "
                         f"provenance and SHA-256.", clear=True)
        self.start("Export", job, done)

    def report_clicked(self) -> None:
        if not self._ready():
            return
        case, mask = self.case, not self.showvin_var.get()
        source = self.source_var.get().strip() or None

        def job():
            from ..reporting.report import audit, write_reports
            case.open_source(source)
            rep = write_reports(case, mask=mask)
            return rep, audit(case)

        def done(result) -> None:
            rep, a = result
            lines = [f"Reports for {rep['recordings']} recordings written to {rep['dir']}: {', '.join(rep['files'])}",
                     f"Audit: {a['files_ok']} of {a['files_checked']} stored files match their recorded SHA-256; "
                     f"{a['keys_in_keystore']} keys in the key store; key material found elsewhere: "
                     f"{a['key_material_outside_keystore']}"]
            lines += [f"  note: {w}" for w in a["warnings"]] + [f"  PROBLEM: {p}" for p in a["problems"]]
            lines += ["Audit result: " + ("OK" if a["ok"] else "PROBLEMS FOUND"), "", rep["summary"]["disclaimer"]]
            self._append(self.exp_text, "\n".join(lines), clear=True)
        self.start("Reports", job, done)

    # --- recordings ----------------------------------------------------------------------------
    def refresh(self) -> None:
        """Reload recordings from the case database."""
        self.entries, self.records = [], {}
        if self.case and not self.is_busy and self.case.db.get_source() and self._open_source():
            self.entries = build_timeline(self.case, include_duplicates=self.dups_var.get())
            self.records = {r["id"]: r for r in self.case.db.query(
                "SELECT * FROM recordings WHERE source_id=?", (self.case.source_id,))}
        self.apply_filter()

    def clear_filter(self) -> None:
        self.from_var.set("")
        self.to_var.set("")
        self.apply_filter()

    def apply_filter(self) -> None:
        try:
            start, end = self.window()
        except ValueError as e:
            return self.alert(str(e), error=True)
        cams = {c for c, v in self.camera_vars.items() if v.get()}
        stats = {s for s, v in self.status_vars.items() if v.get()}
        out = []
        for e in self.entries:
            if e["camera"] not in cams or e["status"] not in stats:
                continue
            if start or end:
                if e["start_local"] is None:
                    if not self.unresolved_var.get():
                        continue
                else:
                    s, f = datetime.fromisoformat(e["start_local"]), datetime.fromisoformat(e["end_local"])
                    if (end and s > end) or (start and f < start):
                        continue
            out.append(e)
        self.visible = out
        self.rec_tree.delete(*self.rec_tree.get_children())
        for e in out:
            enc = "plain" if e["encrypted"] == 0 else "unknown" if e["encrypted"] is None else \
                ("decrypted" if (e["decrypt_status"] or "") == "ok" else
                 "partly decrypted" if (e["decrypt_status"] or "").startswith("partial") else "encrypted")
            rec = self.records.get(e["id"], {})
            video = (rec.get("validation") or {}).get("status", "") if isinstance(rec.get("validation"), dict) else ""
            self.rec_tree.insert("", "end", iid=str(e["id"]), tags=(e["status"],), values=(
                confidence_dots(e["confidence"]), e["id"], (e["start_local"] or "unresolved").replace("T", " "),
                f"{e['duration_s']:.0f}", e["camera"], e["status"], e["origin"], enc, video, e["path"] or e["name"]))
        by = {s: sum(1 for e in out if e["status"] == s) for s in STATUSES}
        self.count_var.set(f"{len(out)} of {len(self.entries)} recordings shown: " +
                           ", ".join(f"{n} {s}" for s, n in by.items() if n) +
                           f"; {sum(1 for e in out if e['start_local'] is None)} with unresolved time")
        self.draw_timeline()

    def selected_id(self) -> Optional[int]:
        sel = self.rec_tree.selection()
        return int(sel[0]) if sel else None

    def select_recording(self, rec_id: int) -> None:
        if self.rec_tree.exists(str(rec_id)):
            self.rec_tree.selection_set(str(rec_id))
            self.rec_tree.see(str(rec_id))

    def _show_selected(self) -> None:
        rec_id = self.selected_id()
        rec = self.records.get(rec_id) if rec_id is not None else None
        entry = next((e for e in self.entries if e["id"] == rec_id), None)
        if not rec or not entry:
            return
        self._append(self.detail, describe(rec, entry), clear=True)
        self._photo = None
        thumb = self.case.dir / "thumbs" / f"{rec_id:06d}.jpg"
        if thumb.exists():
            try:
                from PIL import Image, ImageTk
                img = Image.open(thumb)
                img.thumbnail((420, 320))
                self._photo = ImageTk.PhotoImage(img)
            except Exception as e:  # preview is optional; Pillow may be missing or the image damaged
                self.preview.configure(image="", text=f"preview unavailable ({type(e).__name__}); install Pillow")
                return
        self.preview.configure(image=self._photo or "", text="" if self._photo else
                               "No preview (use 'Make preview'; needs FFmpeg)")

    def _viewable_file(self, rec: dict) -> Optional[Path]:
        """Best playable file for a recording: a repaired MP4 if one exists, else its plain/decrypted copy."""
        rep = rec.get("repair") if isinstance(rec.get("repair"), dict) else None
        for out in (rep or {}).get("outputs", []):
            if out.endswith(".mp4") and (self.case.dir / out).exists() and rep.get("playable_output"):
                return self.case.dir / out
        if rec["status"] == "confirmed" or not rep:
            p = plaintext_path(self.case.dir, rec)
            if p is None and not rec.get("encrypted") and rec.get("extents"):
                from ..video.pipeline import ensure_file
                p = ensure_file(self.case, rec)
            return p
        return None

    def play_selected(self) -> None:
        rec = self.records.get(self.selected_id() or -1)
        if not rec:
            return self.alert("Select a recording first.")
        if self.is_busy:
            return self.alert("Wait for the running operation to finish first.")
        path = self._viewable_file(rec)
        if not path:
            reason = "it is still encrypted (no key yet)" if rec.get("encrypted") and not rec.get("decrypted_path") \
                else "no playable video could be recovered from it"
            return self.alert(f"Recording #{rec['id']} cannot be played: {reason}.")
        open_path(path)

    def make_preview(self) -> None:
        rec = self.records.get(self.selected_id() or -1)
        if not rec:
            return self.alert("Select a recording first.")
        if not ffmpeg.available():
            return self.alert("FFmpeg was not found; previews need it (install FFmpeg or 'pip install tdrt[ffmpeg]').")
        if self.is_busy:
            return self.alert("Wait for the running operation to finish first.")
        path = self._viewable_file(rec)
        if not path:
            return self.alert("There is no viewable video for this recording.")
        dest, rec_id = self.case.dir / "thumbs" / f"{rec['id']:06d}.jpg", rec["id"]
        threading.Thread(target=lambda: self.events.put(("thumb", rec_id, ffmpeg.thumbnail(path, dest))),
                         daemon=True).start()

    # --- timeline --------------------------------------------------------------------------------
    def draw_timeline(self) -> None:
        c = self.tl_canvas
        c.delete("all")
        timed = [e for e in self.visible if e["start_local"]]
        untimed = [e for e in self.visible if not e["start_local"]]
        lanes = [cam for cam in CAMERAS + ("unresolved",) if any(e["camera"] == cam for e in self.visible)]
        if not self.visible:
            c.create_text(20, 20, anchor="nw", text="No recordings match the current filter.", fill="#666")
            self.tl_info.set("")
            return
        left, lane_h, top = 120, 34, 30
        for i, cam in enumerate(lanes):
            y = top + i * lane_h
            c.create_text(8, y + lane_h / 2, anchor="w", text=cam)
            c.create_line(left, y + lane_h, 20000, y + lane_h, fill="#eee")
        width = left + 400
        if timed:
            t0 = min(datetime.fromisoformat(e["start_local"]) for e in timed)
            t1 = max(datetime.fromisoformat(e["end_local"]) for e in timed)
            span = max((t1 - t0).total_seconds(), 60.0)
            px = max(0.25, min(8.0, 2400 / span))  # pixels per second
            width = left + span * px + 60
            step = next(s for s in (60, 300, 600, 1800, 3600, 7200, 21600, 86400) if s * px >= 70 or s == 86400)
            tick = t0.replace(second=0, microsecond=0)
            while (tick - t0).total_seconds() <= span:
                x = left + (tick - t0).total_seconds() * px
                if x >= left:
                    c.create_line(x, top - 6, x, top + len(lanes) * lane_h, fill="#ddd")
                    c.create_text(x + 2, 4, anchor="nw", text=tick.strftime("%H:%M" if span < 86400 else "%d %H:%M"),
                                  fill="#444")
                tick = datetime.fromtimestamp(tick.timestamp() + step)
            for e in timed:
                s = datetime.fromisoformat(e["start_local"])
                x0 = left + (s - t0).total_seconds() * px
                x1 = max(x0 + 3, x0 + e["duration_s"] * px - 1)
                y = top + lanes.index(e["camera"]) * lane_h
                item = c.create_rectangle(x0, y + 5, x1, y + lane_h - 5, fill=BAR_COLOUR[e["status"]],
                                          outline="#b00" if e["discrepancies"] else "",
                                          dash=(3, 2) if e["start_basis"] != "filename" else None,
                                          tags=("rec", f"rec{e['id']}"))
                c.tag_bind(item, "<Button-1>", lambda ev, i=e["id"]: self._timeline_click(i))
        c.configure(scrollregion=(0, 0, width, top + len(lanes) * lane_h + 20))
        self.tl_info.set(f"{len(timed)} recordings placed; {len(untimed)} with no usable time are not drawn (they are "
                         f"listed on the Recordings tab as 'unresolved'). Dashed bars: start time estimated from "
                         f"metadata other than the file name. Red outline: timestamp sources disagree.")

    def _timeline_click(self, rec_id: int) -> None:
        self.select_recording(rec_id)
        self.tabs.select(2)

    # --- telemetry -----------------------------------------------------------------------------
    def _frames(self, rec: dict) -> list:
        tel = rec.get("telemetry") if isinstance(rec.get("telemetry"), dict) else None
        if not tel or not tel.get("json") or not (self.case.dir / tel["json"]).exists():
            return []
        return json.loads((self.case.dir / tel["json"]).read_text(encoding="utf-8"))["frames"]

    def show_telemetry(self) -> None:
        rec = self.records.get(self.selected_id() or -1)
        if not rec:
            return self.alert("Select a recording on the Recordings tab first.")
        if rec.get("duplicate_of") and rec["duplicate_of"] in self.records:
            rec = self.records[rec["duplicate_of"]]
        frames = self._frames(rec)
        self.tabs.select(4)
        if not frames:
            self.map_canvas.delete("all")
            self.speed_canvas.delete("all")
            why = "it is still encrypted" if rec.get("encrypted") and not rec.get("decrypted_path") else \
                "none was found in it (Tesla documents telemetry for firmware 2025.44.25+ on HW3 and later, and " \
                "it may be absent while parked), or the telemetry step has not been run"
            return self.tm_info.set(f"Recording #{rec['id']}: no telemetry - {why}. No values are inferred.")
        tel = rec["telemetry"]
        self.tm_info.set(f"Recording #{rec['id']} {rec['original_name']}: {len(frames)} frames with telemetry, "
                         f"{tel.get('gps_points', 0)} GPS points, fields: {', '.join(tel.get('fields_seen', []))}")
        self.draw_tracks([(rec["original_name"] or f"#{rec['id']}", frames)])
        self.draw_speed(frames)

    def show_all_tracks(self) -> None:
        tracks = [(r["original_name"] or f"#{i}", self._frames(r)) for i, r in sorted(self.records.items())
                  if isinstance(r.get("telemetry"), dict) and r["telemetry"].get("gps_points")]
        tracks = [(n, f) for n, f in tracks if f]
        self.tabs.select(4)
        self.speed_canvas.delete("all")
        self.tm_info.set(f"{len(tracks)} recordings with GPS positions." if tracks else
                         "No recording with GPS telemetry in this case (run the telemetry step first).")
        self.draw_tracks(tracks)

    def draw_tracks(self, tracks: list) -> None:
        c = self.map_canvas
        c.delete("all")
        c.update_idletasks()
        pts = [(f["latitude_deg"], f["longitude_deg"]) for _, frames in tracks for f in frames
               if f.get("latitude_deg") and f.get("longitude_deg")]
        if not pts:
            c.create_text(20, 20, anchor="nw", text="No GPS positions in the selected telemetry.", fill="#666")
            return
        w, h = max(c.winfo_width(), 300), max(c.winfo_height(), 300)
        lat0, lat1 = min(p[0] for p in pts), max(p[0] for p in pts)
        lon0, lon1 = min(p[1] for p in pts), max(p[1] for p in pts)
        import math
        k = math.cos(math.radians((lat0 + lat1) / 2)) or 1e-6
        span = max((lat1 - lat0), (lon1 - lon0) * k, 1e-5)
        scale = (min(w, h) - 60) / span

        def xy(lat: float, lon: float) -> tuple[float, float]:
            return 30 + (lon - lon0) * k * scale, h - 30 - (lat - lat0) * scale
        palette = ("#d62728", "#1f77b4", "#2ca02c", "#ff7f0e", "#9467bd", "#8c564b")
        for i, (name, frames) in enumerate(tracks):
            line = [v for f in frames if f.get("latitude_deg") and f.get("longitude_deg")
                    for v in xy(f["latitude_deg"], f["longitude_deg"])]
            if len(line) >= 4:
                c.create_line(*line, fill=palette[i % len(palette)], width=3)
            if line:
                c.create_oval(line[0] - 4, line[1] - 4, line[0] + 4, line[1] + 4, fill="white",
                              outline=palette[i % len(palette)], width=2)
        c.create_text(8, 8, anchor="nw", fill="#444",
                      text=f"lat {lat0:.5f}..{lat1:.5f}  lon {lon0:.5f}..{lon1:.5f}   circle = first position   "
                           f"(schematic; use 'Open map in browser' for a street map)")

    def draw_speed(self, frames: list) -> None:
        c = self.speed_canvas
        c.delete("all")
        c.update_idletasks()
        w, h = max(c.winfo_width(), 300), max(c.winfo_height(), 300)
        series = (("vehicle_speed_mps", "speed km/h", 3.6, "#1f77b4"), ("steering_wheel_angle", "steering deg", 1.0, "#2ca02c"),
                  ("accelerator_pedal_position", "accelerator %", 1.0, "#ff7f0e"))
        xs = [f["t"] if f.get("t") is not None else i for i, f in enumerate(frames)]
        x0, x1 = min(xs), max(xs) or 1
        band = (h - 40) / len(series)
        for n, (key, label, mult, colour) in enumerate(series):
            vals = [(x, f[key] * mult) for x, f in zip(xs, frames) if key in f]
            top = 20 + n * band
            c.create_text(8, top, anchor="nw", text=label if vals else f"{label}: not present", fill=colour)
            if len(vals) < 2:
                continue
            lo, hi = min(v for _, v in vals), max(v for _, v in vals)
            rng = (hi - lo) or 1.0
            pts = [p for x, v in vals for p in (40 + (x - x0) / ((x1 - x0) or 1) * (w - 60),
                                                top + band - 12 - (v - lo) / rng * (band - 34))]
            c.create_line(*pts, fill=colour, width=2)
            c.create_text(w - 8, top, anchor="ne", text=f"{lo:.1f} .. {hi:.1f}", fill="#444")
        brake = [x for x, f in zip(xs, frames) if f.get("brake_applied")]
        for x in brake:
            px = 40 + (x - x0) / ((x1 - x0) or 1) * (w - 60)
            c.create_line(px, h - 14, px, h - 6, fill="#c0392b", width=2)
        c.create_text(8, h - 18, anchor="nw", fill="#c0392b", text="brake" if brake else "")
        timed = frames[0].get("t") is not None
        c.create_text(w - 8, h - 18, anchor="ne", fill="#444",
                      text="x: seconds from clip start" if timed else "x: frame order (timing not available)")

    # --- shutdown ------------------------------------------------------------------------------
    def on_close(self) -> None:
        if self.is_busy:
            if self.interactive and not messagebox.askyesno(
                    "TDRT", "An operation is still running. Cancel it and close?\n\nImaging and scanning can be "
                    "resumed later.", parent=self):
                return
            self.cancel_flag.set()
            self.worker.join(timeout=15)
        if self.case and not self.is_busy:
            self.case.close()
        self.token_var.set("")
        self.destroy()


def summarise(res: dict) -> list[str]:
    out = [""]
    if "recover" in res:
        r = res["recover"]
        out.append(f"Recordings: {r['active']} active, {r['deleted']} deleted, {r['orphan_dirent']} from orphaned "
                   f"entries, {r['carved']} carved")
    if "decrypt" in res and res["decrypt"].get("keys_only"):
        d = res["decrypt"]
        out.append(f"Encrypted: {d['encrypted_recordings']}. Keys stored for {d['keys_available']} recordings "
                   f"({d['keys_fetched']} fetched now); {d['keys_unavailable']} unavailable, {d['keys_not_requested']} "
                   f"not requested, {d['vehicle_only']} in-vehicle only. Decryption not run (keys only): untick "
                   "that option and run the Decrypting step again; no token is needed.")
        if d.get("key_service_error"):
            out.append(f"Key service: {d['key_service_error']}")
    elif "decrypt" in res:
        d = res["decrypt"]
        out.append(f"Encrypted: {d['encrypted_recordings']}. Keys: {d['keys_already_stored'] + d['keys_fetched']} "
                   f"available, {d['keys_unavailable']} unavailable, {d['keys_not_requested']} not requested, "
                   f"{d['vehicle_only']} in-vehicle only. Decryption: {d['decrypted_ok']} complete, "
                   f"{d['decrypted_partial']} partial, {d['decrypt_failed']} failed. Validation: "
                   f"{d['validated_ok']} valid.")
        if d.get("key_service_error"):
            out.append(f"Key service: {d['key_service_error']}")
    if "validate" in res:
        v = res["validate"]
        out.append(f"Video: {v['valid']} of {v['checked']} viewable clips structurally valid")
    if "repair" in res:
        r = res["repair"]
        out.append(f"Repair: {r['repaired_playable']} playable, {r['stream_only']} stream only, "
                   f"{r['nothing_salvaged']} nothing salvageable")
    if "metadata" in res:
        m = res["metadata"]
        out.append(f"Telemetry: {m['clips_with_telemetry']} clips, {m['gps_points']} GPS points")
    if "export" in res:
        out.append(f"Export: {res['export']['files']} files in {res['export']['dest']}")
    if "report" in res:
        a = res["report"]["audit"]
        out.append(f"Reports: {res['report']['dir']}; audit " + ("OK" if a["ok"] else "found problems: " +
                                                                    "; ".join(a["problems"])))
    return out


def describe(rec: dict, entry: dict) -> str:
    """Provenance of one recording as plain text (the same facts the reports carry)."""
    c = rec["container"] if isinstance(rec.get("container"), dict) else {}
    v = rec["validation"] if isinstance(rec.get("validation"), dict) else {}
    rep = rec["repair"] if isinstance(rec.get("repair"), dict) else {}
    tel = rec["telemetry"] if isinstance(rec.get("telemetry"), dict) else {}
    missing = rec.get("missing") or []
    lines = [
        f"#{rec['id']}  {rec['status'].upper()}  confidence {rec['confidence'] or 0:.2f}",
        rec["original_path"] or rec["original_name"] or "(no name)",
        "",
        f"Origin: {rec['origin']}   method: {rec['method']}",
        f"Physical offset: {rec['offset']}   size: {rec['size']} bytes   extents: {len(rec.get('extents') or [])}",
        f"Camera: {rec['camera'] or 'unresolved'}   folder: {rec['folder_kind'] or 'unresolved'}"
        + (f" / {rec['event_folder']}" if rec["event_folder"] else ""),
        "",
        "Time sources",
        f"  start (best estimate): {entry['start_local'] or 'unresolved'}  [{entry['start_basis']}, "
        f"confidence {entry['start_confidence']:.1f}]",
        f"  file name (local): {entry['recording_start_name'] or '-'}",
        f"  event folder (local): {entry['event_time_folder'] or '-'}",
        f"  filesystem created: {entry['fs_created'] or '-'}",
        f"  filesystem modified: {entry['fs_modified'] or '-'}",
        f"  container key block (UTC): {entry['container_utc'] or '-'}",
        f"  MP4 creation (UTC): {entry['mp4_creation_utc'] or '-'}",
        f"  duration: {entry['duration_s']:.1f} s [{entry['duration_basis']}]",
    ]
    lines += [f"  ! {d}" for d in entry["discrepancies"]]
    enc = {None: "unknown", 0: "not encrypted", 1: "encrypted"}[rec["encrypted"]]
    lines += ["", f"Encryption: {enc}"]
    if rec["encrypted"]:
        lines += [f"  VIN: {mask_vin(c.get('vin')) or 'not readable'}", f"  key: {rec['key_status'] or '-'}",
                  f"  decryption: {rec['decrypt_status'] or 'not attempted'}"]
    lines.append(f"Video validation: {v.get('status', 'not run')}")
    lines += [f"  {p}" for p in v.get("problems", [])]
    if isinstance(v.get("decode"), dict) and v["decode"].get("available"):
        lines.append(f"  decode test: {v['decode'].get('frames_decoded')} frames, {v['decode'].get('errors')} errors")
    if missing:
        lines.append(f"Missing / overwritten: {sum(m[1] for m in missing)} bytes in {len(missing)} range(s) "
                     "(zero-filled, never replaced with other data)")
    if rep.get("operations"):
        lines.append("Repair operations (outputs are separate files; the original is unchanged):")
        lines += [f"  {o['operation']}: {o['detail']}" for o in rep["operations"]]
        if rep.get("timing_basis"):
            lines.append(f"  timing: {rep['timing_basis']}")
    if tel:
        lines.append(f"Telemetry: {tel.get('frames_with_telemetry', 0)} frames, {tel.get('gps_points', 0)} GPS points")
    if rec.get("duplicate_of"):
        lines.append(f"Duplicate of recording #{rec['duplicate_of']}")
    for label, key in (("Recovered copy", "recovered"), ("Decrypted copy", "decrypted")):
        if rec.get(f"{key}_path"):
            lines += [f"{label}: {rec[f'{key}_path']}", f"  SHA-256 {rec[f'{key}_sha256']}"]
    if rec.get("notes"):
        lines += ["", f"Notes: {rec['notes']}"]
    return "\n".join(lines)


def main(case_dir: Optional[str] = None) -> int:
    try:
        app = App(case_dir)
    except tk.TclError as e:
        print(f"cannot open a window: {e}", file=sys.stderr)
        return 1
    app.mainloop()
    return 0
