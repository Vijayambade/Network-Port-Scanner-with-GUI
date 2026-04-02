#!/usr/bin/env python3
"""
Network Port Scanner — GUI Frontend
Wraps Scanner.py with a dark terminal-inspired tkinter interface.
Place this file in the same directory as Scanner.py and run:
    python Scanner_GUI.py
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import queue
import sys
import io
import os
import time
from datetime import datetime

# ── Patch sys.path so Scanner.py is importable ──────────────────────────────
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

try:
    import Scanner as scanner_core
except ImportError:
    messagebox.showerror(
        "Import Error",
        "Cannot find Scanner.py.\n"
        "Make sure Scanner_GUI.py is in the same folder as Scanner.py.",
    )
    sys.exit(1)

import ipaddress

# ── Palette ──────────────────────────────────────────────────────────────────
BG        = "#0d1117"
BG2       = "#161b22"
BG3       = "#21262d"
BORDER    = "#30363d"
FG        = "#e6edf3"
FG_DIM    = "#8b949e"
ACCENT    = "#58a6ff"
GREEN     = "#3fb950"
YELLOW    = "#d29922"
RED       = "#f85149"
CYAN      = "#39c5cf"
PURPLE    = "#bc8cff"
FONT_MONO = ("Cascadia Code", 10) if sys.platform == "win32" else ("Menlo", 10)
FONT_UI   = ("Segoe UI", 10) if sys.platform == "win32" else ("SF Pro Display", 10)


# ─────────────────────────────────────────────────────────────────────────────
#  Redirect stdout/stderr into a Queue so the GUI thread can display it
# ─────────────────────────────────────────────────────────────────────────────

class QueueWriter(io.TextIOBase):
    """Write all output into a queue; strips ANSI escape codes."""
    import re
    _ANSI = re.compile(r"\x1b\[[0-9;]*m")

    def __init__(self, q: queue.Queue):
        self._q = q

    def write(self, text: str) -> int:
        clean = self._ANSI.sub("", text)
        if clean:
            self._q.put(("log", clean))
        return len(text)

    def flush(self):
        pass


# ─────────────────────────────────────────────────────────────────────────────
#  Main Application
# ─────────────────────────────────────────────────────────────────────────────

class ScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Network Port Scanner")
        self.configure(bg=BG)
        self.resizable(True, True)
        self.minsize(920, 640)
        self.geometry("1080x740")

        self._q: queue.Queue = queue.Queue()
        self._scan_thread: threading.Thread | None = None
        self._scan_running = False
        self._results: list[scanner_core.PortResult] = []

        self._build_ui()
        self._poll_queue()

        # Redirect stdout / stderr
        self._orig_stdout = sys.stdout
        self._orig_stderr = sys.stderr
        sys.stdout = QueueWriter(self._q)
        sys.stderr = QueueWriter(self._q)

        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ── UI construction ───────────────────────────────────────────────────────

    def _build_ui(self):
        # ── Header ───────────────────────────────────────────────────────────
        hdr = tk.Frame(self, bg=BG, pady=12)
        hdr.pack(fill="x", padx=20)

        tk.Label(
            hdr, text="⬡  NETWORK PORT SCANNER",
            font=("Courier New", 16, "bold") if sys.platform == "win32" else ("Menlo", 15, "bold"),
            fg=CYAN, bg=BG,
        ).pack(side="left")

        self._status_lbl = tk.Label(hdr, text="● IDLE", font=FONT_UI, fg=FG_DIM, bg=BG)
        self._status_lbl.pack(side="right", padx=4)

        ttk.Separator(self, orient="horizontal").pack(fill="x", padx=20)

        # ── Body split: left = config, right = log ────────────────────────────
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20, pady=(10, 0))

        left  = tk.Frame(body, bg=BG, width=340)
        left.pack(side="left", fill="y", padx=(0, 14))
        left.pack_propagate(False)

        right = tk.Frame(body, bg=BG)
        right.pack(side="left", fill="both", expand=True)

        self._build_config(left)
        self._build_log(right)

        # ── Results table ─────────────────────────────────────────────────────
        self._build_results_table()

        # ── Footer / action bar ───────────────────────────────────────────────
        self._build_footer()

    def _section(self, parent, title):
        f = tk.LabelFrame(
            parent, text=f"  {title}  ",
            fg=ACCENT, bg=BG2, bd=1,
            font=(FONT_UI[0], 9, "bold"),
            relief="flat",
            highlightbackground=BORDER, highlightthickness=1,
        )
        f.pack(fill="x", pady=(0, 10), ipadx=8, ipady=6)
        return f

    def _row(self, parent, label, widget_fn, **kw):
        row = tk.Frame(parent, bg=BG2)
        row.pack(fill="x", pady=3, padx=6)
        tk.Label(row, text=label, width=14, anchor="w",
                 fg=FG_DIM, bg=BG2, font=FONT_UI).pack(side="left")
        w = widget_fn(row, **kw)
        w.pack(side="left", fill="x", expand=True)
        return w

    def _entry(self, parent, textvariable, **kw):
        return tk.Entry(
            parent, textvariable=textvariable,
            bg=BG3, fg=FG, insertbackground=FG, relief="flat",
            font=FONT_MONO, bd=0, highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=ACCENT, **kw
        )

    def _build_config(self, parent):
        # ── Target ────────────────────────────────────────────────────────────
        sf = self._section(parent, "TARGET")
        self._var_target = tk.StringVar(value="scanme.nmap.org")
        self._row(sf, "Host / IP", self._entry, textvariable=self._var_target)

        # ── Ports ─────────────────────────────────────────────────────────────
        pf = self._section(parent, "PORTS")
        self._var_ports = tk.StringVar(value="common")
        self._row(pf, "Port spec", self._entry, textvariable=self._var_ports)
        tk.Label(
            pf, text='  "common" | "1-1024" | "22,80,443"',
            fg=FG_DIM, bg=BG2, font=(FONT_UI[0], 8), anchor="w",
        ).pack(fill="x", padx=6)

        # ── Protocol ──────────────────────────────────────────────────────────
        prf = self._section(parent, "PROTOCOL")
        self._var_tcp = tk.BooleanVar(value=True)
        self._var_udp = tk.BooleanVar(value=False)
        row_p = tk.Frame(prf, bg=BG2)
        row_p.pack(fill="x", padx=6, pady=2)
        tk.Checkbutton(row_p, text=" TCP", variable=self._var_tcp,
                       fg=GREEN, bg=BG2, selectcolor=BG3, activebackground=BG2,
                       font=FONT_UI).pack(side="left", padx=(0, 20))
        tk.Checkbutton(row_p, text=" UDP", variable=self._var_udp,
                       fg=YELLOW, bg=BG2, selectcolor=BG3, activebackground=BG2,
                       font=FONT_UI).pack(side="left")

        # ── Options ───────────────────────────────────────────────────────────
        opf = self._section(parent, "OPTIONS")
        self._var_banners  = tk.BooleanVar(value=False)
        self._var_closed   = tk.BooleanVar(value=False)
        self._var_timeout  = tk.StringVar(value="1.0")
        self._var_threads  = tk.StringVar(value="100")

        opt_row = tk.Frame(opf, bg=BG2)
        opt_row.pack(fill="x", padx=6, pady=2)
        tk.Checkbutton(opt_row, text=" Grab banners", variable=self._var_banners,
                       fg=FG, bg=BG2, selectcolor=BG3, activebackground=BG2,
                       font=FONT_UI).pack(side="left", padx=(0, 14))
        tk.Checkbutton(opt_row, text=" Show closed", variable=self._var_closed,
                       fg=FG, bg=BG2, selectcolor=BG3, activebackground=BG2,
                       font=FONT_UI).pack(side="left")

        self._row(opf, "Timeout (s)", self._entry, textvariable=self._var_timeout, width=6)
        self._row(opf, "Threads",     self._entry, textvariable=self._var_threads, width=6)

        # ── Export ────────────────────────────────────────────────────────────
        ef = self._section(parent, "EXPORT")
        self._var_json = tk.StringVar(value="")
        self._var_csv  = tk.StringVar(value="")

        def _pick(var, ext):
            p = filedialog.asksaveasfilename(
                defaultextension=ext,
                filetypes=[(ext.upper() + " files", f"*{ext}"), ("All files", "*.*")],
            )
            if p:
                var.set(p)

        jrow = tk.Frame(ef, bg=BG2); jrow.pack(fill="x", padx=6, pady=2)
        tk.Label(jrow, text="JSON output", width=14, anchor="w", fg=FG_DIM, bg=BG2, font=FONT_UI).pack(side="left")
        tk.Entry(jrow, textvariable=self._var_json, bg=BG3, fg=FG, insertbackground=FG,
                 relief="flat", font=FONT_MONO, bd=0, highlightthickness=1,
                 highlightbackground=BORDER).pack(side="left", fill="x", expand=True)
        tk.Button(jrow, text="…", command=lambda: _pick(self._var_json, ".json"),
                  bg=BG3, fg=ACCENT, relief="flat", font=FONT_UI, cursor="hand2").pack(side="left", padx=(4,0))

        crow = tk.Frame(ef, bg=BG2); crow.pack(fill="x", padx=6, pady=2)
        tk.Label(crow, text="CSV output",  width=14, anchor="w", fg=FG_DIM, bg=BG2, font=FONT_UI).pack(side="left")
        tk.Entry(crow, textvariable=self._var_csv, bg=BG3, fg=FG, insertbackground=FG,
                 relief="flat", font=FONT_MONO, bd=0, highlightthickness=1,
                 highlightbackground=BORDER).pack(side="left", fill="x", expand=True)
        tk.Button(crow, text="…", command=lambda: _pick(self._var_csv, ".csv"),
                  bg=BG3, fg=ACCENT, relief="flat", font=FONT_UI, cursor="hand2").pack(side="left", padx=(4,0))

    def _build_log(self, parent):
        lf = tk.LabelFrame(
            parent, text="  CONSOLE OUTPUT  ",
            fg=ACCENT, bg=BG2, bd=1,
            font=(FONT_UI[0], 9, "bold"),
            relief="flat",
            highlightbackground=BORDER, highlightthickness=1,
        )
        lf.pack(fill="both", expand=True)

        self._log = tk.Text(
            lf, bg="#090d13", fg=FG, insertbackground=FG,
            font=FONT_MONO, bd=0, relief="flat",
            wrap="word", state="disabled",
            selectbackground=BG3,
        )
        sb = ttk.Scrollbar(lf, orient="vertical", command=self._log.yview)
        self._log.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._log.pack(fill="both", expand=True, padx=4, pady=4)

        # Tag colours
        self._log.tag_config("cyan",   foreground=CYAN)
        self._log.tag_config("green",  foreground=GREEN)
        self._log.tag_config("yellow", foreground=YELLOW)
        self._log.tag_config("red",    foreground=RED)
        self._log.tag_config("dim",    foreground=FG_DIM)

        self._progress_var = tk.DoubleVar(value=0)

    def _build_results_table(self):
        tf = tk.LabelFrame(
            self, text="  RESULTS  ",
            fg=ACCENT, bg=BG2, bd=1,
            font=(FONT_UI[0], 9, "bold"),
            relief="flat",
            highlightbackground=BORDER, highlightthickness=1,
        )
        tf.pack(fill="x", padx=20, pady=(10, 0))

        cols = ("Port", "Protocol", "State", "Service", "Latency (ms)", "Banner")
        self._tree = ttk.Treeview(tf, columns=cols, show="headings", height=8,
                                  style="Scanner.Treeview")
        for col, width in zip(cols, (70, 80, 110, 120, 100, 380)):
            self._tree.heading(col, text=col)
            self._tree.column(col, width=width, anchor="center" if col != "Banner" else "w")

        sb2 = ttk.Scrollbar(tf, orient="vertical",   command=self._tree.yview)
        sb3 = ttk.Scrollbar(tf, orient="horizontal",  command=self._tree.xview)
        self._tree.configure(yscrollcommand=sb2.set, xscrollcommand=sb3.set)
        sb2.pack(side="right",  fill="y")
        sb3.pack(side="bottom", fill="x")
        self._tree.pack(fill="x", padx=4, pady=4)

        # Tags
        self._tree.tag_configure("open",         foreground=GREEN)
        self._tree.tag_configure("open|filtered", foreground=YELLOW)
        self._tree.tag_configure("filtered",     foreground=YELLOW)
        self._tree.tag_configure("closed",       foreground=FG_DIM)

        # Style
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Scanner.Treeview",
                        background=BG3, foreground=FG,
                        fieldbackground=BG3, bordercolor=BORDER,
                        rowheight=22, font=FONT_MONO)
        style.configure("Scanner.Treeview.Heading",
                        background=BG2, foreground=ACCENT,
                        font=(FONT_UI[0], 9, "bold"), relief="flat")
        style.map("Scanner.Treeview",
                  background=[("selected", "#1f6feb")],
                  foreground=[("selected", FG)])

    def _build_footer(self):
        bar = tk.Frame(self, bg=BG, pady=10)
        bar.pack(fill="x", padx=20)

        self._prog = ttk.Progressbar(bar, variable=self._progress_var,
                                     maximum=100, length=260, mode="determinate",
                                     style="Scanner.Horizontal.TProgressbar")
        ttk.Style().configure("Scanner.Horizontal.TProgressbar",
                              troughcolor=BG3, background=ACCENT,
                              thickness=6)
        self._prog.pack(side="left", padx=(0, 16))

        self._prog_lbl = tk.Label(bar, text="", fg=FG_DIM, bg=BG, font=FONT_UI, width=22, anchor="w")
        self._prog_lbl.pack(side="left")

        self._scan_btn = tk.Button(
            bar, text="▶  START SCAN",
            command=self._start_scan,
            bg=ACCENT, fg=BG, relief="flat",
            font=(FONT_UI[0], 10, "bold"),
            activebackground="#79c0ff", activeforeground=BG,
            cursor="hand2", padx=18, pady=6,
        )
        self._scan_btn.pack(side="right", padx=(8, 0))

        self._stop_btn = tk.Button(
            bar, text="■  STOP",
            command=self._stop_scan,
            bg=RED, fg=FG, relief="flat",
            font=(FONT_UI[0], 10, "bold"),
            activebackground="#ff7b72", activeforeground=FG,
            cursor="hand2", padx=18, pady=6, state="disabled",
        )
        self._stop_btn.pack(side="right")

        tk.Button(
            bar, text="Clear log",
            command=self._clear_log,
            bg=BG3, fg=FG_DIM, relief="flat",
            font=FONT_UI, cursor="hand2", padx=10, pady=6,
        ).pack(side="right", padx=(0, 8))

    # ── Log helpers ───────────────────────────────────────────────────────────

    def _log_write(self, text: str):
        self._log.configure(state="normal")
        # Colour-code key tokens
        tag = ""
        tl = text.lower()
        if "open" in tl and "filter" not in tl and "error" not in tl:
            tag = "green"
        elif "open|filtered" in tl or "filtered" in tl:
            tag = "yellow"
        elif "error" in tl or "fail" in tl or "[✗]" in tl:
            tag = "red"
        elif any(k in tl for k in ("scan complete", "duration", "scanned", "╔", "╚", "╗", "║")):
            tag = "cyan"
        elif text.startswith("  [") or "saved" in tl:
            tag = "green"
        else:
            tag = ""
        self._log.insert("end", text, tag)
        self._log.see("end")
        self._log.configure(state="disabled")

    def _clear_log(self):
        self._log.configure(state="normal")
        self._log.delete("1.0", "end")
        self._log.configure(state="disabled")

    # ── Queue polling ─────────────────────────────────────────────────────────

    def _poll_queue(self):
        try:
            while True:
                msg = self._q.get_nowait()
                kind, data = msg
                if kind == "log":
                    self._log_write(data)
                    # Parse progress from the bar line
                    if "%" in data and "█" in data:
                        try:
                            pct = float(data.split("%")[0].split()[-1])
                            self._progress_var.set(pct)
                            self._prog_lbl.config(text=f"{pct:.1f}%  complete")
                        except Exception:
                            pass
                elif kind == "result":
                    self._populate_table(data)
                elif kind == "done":
                    self._on_scan_done()
        except queue.Empty:
            pass
        self.after(80, self._poll_queue)

    # ── Scan lifecycle ────────────────────────────────────────────────────────

    def _validate_inputs(self) -> dict | None:
        target  = self._var_target.get().strip()
        ports_s = self._var_ports.get().strip()
        try:
            timeout = float(self._var_timeout.get())
        except ValueError:
            messagebox.showerror("Error", "Timeout must be a number."); return None
        try:
            threads = int(self._var_threads.get())
        except ValueError:
            messagebox.showerror("Error", "Threads must be an integer."); return None
        if not target:
            messagebox.showerror("Error", "Please enter a target."); return None
        if not self._var_tcp.get() and not self._var_udp.get():
            messagebox.showerror("Error", "Select at least one protocol."); return None

        protocols = []
        if self._var_tcp.get(): protocols.append("TCP")
        if self._var_udp.get(): protocols.append("UDP")

        if ports_s == "common":
            tcp_p = scanner_core.COMMON_TCP_PORTS if "TCP" in protocols else []
            udp_p = scanner_core.COMMON_UDP_PORTS if "UDP" in protocols else []
            ports = sorted(set(tcp_p + udp_p))
        else:
            try:
                ports = scanner_core.parse_port_range(ports_s)
            except Exception:
                messagebox.showerror("Error", f"Invalid port spec: {ports_s}"); return None

        # CIDR range
        try:
            network = ipaddress.ip_network(target, strict=False)
            if network.num_addresses > 256:
                hosts = list(network.hosts())[:256]
            else:
                hosts = list(network.hosts()) or [network.network_address]
            targets = [str(h) for h in hosts]
        except ValueError:
            targets = [target]

        return dict(
            targets=targets, ports=ports, protocols=protocols,
            timeout=timeout, threads=threads,
            grab_banners=self._var_banners.get(),
            show_closed=self._var_closed.get(),
            export_json_path=self._var_json.get().strip() or None,
            export_csv_path=self._var_csv.get().strip() or None,
        )

    def _start_scan(self):
        cfg = self._validate_inputs()
        if cfg is None:
            return
        self._clear_log()
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._progress_var.set(0)
        self._prog_lbl.config(text="")
        self._scan_running = True
        self._scan_btn.config(state="disabled")
        self._stop_btn.config(state="normal")
        self._status_lbl.config(text="● SCANNING", fg=GREEN)
        self._scan_thread = threading.Thread(target=self._run_scan_thread, args=(cfg,), daemon=True)
        self._scan_thread.start()

    def _stop_scan(self):
        # Tkinter threads can't be killed cleanly; mark flag and inform user
        self._scan_running = False
        self._q.put(("log", "\n  [!] Stop requested — waiting for active threads to finish...\n"))
        self._on_scan_done()

    def _on_scan_done(self):
        self._scan_running = False
        self._scan_btn.config(state="normal")
        self._stop_btn.config(state="disabled")
        self._status_lbl.config(text="● IDLE", fg=FG_DIM)
        self._progress_var.set(100)
        self._prog_lbl.config(text="Done")

    def _run_scan_thread(self, cfg: dict):
        try:
            for i, target in enumerate(cfg["targets"]):
                if not self._scan_running:
                    break
                if len(cfg["targets"]) > 1:
                    sys.stdout.write(f"\n{'═'*60}\n")
                result = scanner_core.run_scan(
                    target=target,
                    ports=cfg["ports"],
                    protocols=cfg["protocols"],
                    timeout=cfg["timeout"],
                    threads=cfg["threads"],
                    grab_banners=cfg["grab_banners"],
                    show_closed=cfg["show_closed"],
                    export_json_path=cfg["export_json_path"],
                    export_csv_path=cfg["export_csv_path"],
                )
                self._q.put(("result", result))
        except Exception as e:
            self._q.put(("log", f"\n  [ERROR] {e}\n"))
        finally:
            self._q.put(("done", None))

    # ── Populate results table ────────────────────────────────────────────────

    def _populate_table(self, result: scanner_core.ScanResult):
        show_closed = self._var_closed.get()
        for r in result.results:
            state = r["state"]
            if not show_closed and state == "closed":
                continue
            banner_short = (r["banner"][:60] + "…") if len(r["banner"]) > 60 else r["banner"]
            tag = state if state in ("open", "open|filtered", "filtered", "closed") else ""
            self._tree.insert("", "end", values=(
                r["port"], r["protocol"], state,
                r["service"], f"{r['latency_ms']:.1f}", banner_short,
            ), tags=(tag,))

    # ── Cleanup ───────────────────────────────────────────────────────────────

    def _on_close(self):
        sys.stdout = self._orig_stdout
        sys.stderr = self._orig_stderr
        self.destroy()


# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app = ScannerGUI()
    app.mainloop()  