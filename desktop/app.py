#!/usr/bin/env python3
"""
CyberSentinel desktop app
=========================

A small Windows/Linux/macOS window (Tkinter, standard library only) that wraps
the agent: pick a folder, press Scan, see the findings, quarantine a file.

It uses the same scoring rules as the browser (desktop/agent.py) and the same
numbers as src/engines/malware.js. It reads file metadata only - it never runs
a file.

Run:      python app.py
Build .exe:  pyinstaller --onefile --windowed --name CyberSentinel app.py
"""

from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
import tkinter as tk

# the rules live in agent.py so the terminal agent and the window never disagree
sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent import QUARANTINE_FROM_SCORE, score_file  # noqa: E402
from extras import (  # noqa: E402
    detect_bulk_copy,
    scan_browser_downloads,
    scan_data_breach,
    scan_email,
    set_autostart,
)

COLOURS = {
    "critical": "#b91c1c",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#15803d",
}

DEFENDER = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Windows Defender" / "MpCmdRun.exe"


class CyberSentinelApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("CyberSentinel")
        self.root.geometry("900x560")
        self.root.configure(bg="#0b1220")

        self.results: list[dict] = []
        self.queue: "queue.Queue[tuple]" = queue.Queue()
        self.scanning = False

        self._build_ui()
        self.root.after(100, self._drain_queue)

    # ------------------------------------------------------------------ ui
    def _build_ui(self) -> None:
        header = tk.Frame(self.root, bg="#0b1220")
        header.pack(fill="x", padx=16, pady=(14, 6))
        tk.Label(header, text="CyberSentinel", font=("Segoe UI", 20, "bold"),
                 fg="#22d3ee", bg="#0b1220").pack(side="left")
        tk.Label(header, text="  malware scan of a folder (metadata only)",
                 font=("Segoe UI", 10), fg="#8b9db8", bg="#0b1220").pack(side="left", pady=(8, 0))

        row = tk.Frame(self.root, bg="#0b1220")
        row.pack(fill="x", padx=16, pady=6)
        tk.Label(row, text="Folder:", fg="#e6edf7", bg="#0b1220").pack(side="left")
        self.folder_var = tk.StringVar()
        tk.Entry(row, textvariable=self.folder_var, width=62).pack(side="left", padx=8)
        tk.Button(row, text="Browse", command=self.browse).pack(side="left")
        self.scan_button = tk.Button(row, text="Scan now", bg="#22d3ee", fg="#04121a",
                                     font=("Segoe UI", 10, "bold"), command=self.start_scan)
        self.scan_button.pack(side="left", padx=8)

        opts = tk.Frame(self.root, bg="#0b1220")
        opts.pack(fill="x", padx=16)
        self.auto_quarantine = tk.BooleanVar(value=False)
        tk.Checkbutton(opts, text="Quarantine High/Critical files automatically",
                       variable=self.auto_quarantine, fg="#8b9db8", bg="#0b1220",
                       selectcolor="#0b1220", activebackground="#0b1220").pack(side="left")

        extras_row = tk.Frame(self.root, bg="#0b1220")
        extras_row.pack(fill="x", padx=16, pady=(4, 0))
        tk.Button(extras_row, text="Check email (Gmail IMAP)", command=self.check_email).pack(side="left")
        tk.Button(extras_row, text="Browser downloads", command=self.check_downloads).pack(side="left", padx=8)
        tk.Button(extras_row, text="Data breach check", command=self.check_breach).pack(side="left", padx=8)
        self.autostart = tk.BooleanVar(value=False)
        tk.Checkbutton(extras_row, text="Start with Windows", variable=self.autostart,
                       command=self.toggle_autostart, fg="#8b9db8", bg="#0b1220",
                       selectcolor="#0b1220", activebackground="#0b1220").pack(side="left")

        columns = ("severity", "score", "file", "reason")
        self.tree = ttk.Treeview(self.root, columns=columns, show="headings", height=16)
        for col, width, text in (
            ("severity", 90, "Severity"),
            ("score", 60, "Score"),
            ("file", 360, "File"),
            ("reason", 340, "Why"),
        ):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=16, pady=8)
        for name, colour in COLOURS.items():
            self.tree.tag_configure(name, foreground=colour)

        bottom = tk.Frame(self.root, bg="#0b1220")
        bottom.pack(fill="x", padx=16, pady=(0, 12))
        self.status = tk.Label(bottom, text="Pick a folder and press Scan now.",
                               fg="#8b9db8", bg="#0b1220")
        self.status.pack(side="left")
        tk.Button(bottom, text="Quarantine selected", command=self.quarantine_selected).pack(side="right")
        tk.Button(bottom, text="Defender scan (selected)", command=self.defender_scan).pack(side="right", padx=8)

    # -------------------------------------------------------------- actions
    def browse(self) -> None:
        chosen = filedialog.askdirectory(title="Choose a folder to scan")
        if chosen:
            self.folder_var.set(chosen)

    def start_scan(self) -> None:
        folder = Path(self.folder_var.get().strip())
        if not folder.is_dir():
            messagebox.showwarning("CyberSentinel", "Choose a folder first.")
            return
        if self.scanning:
            return

        self.scanning = True
        self.scan_button.config(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.results.clear()
        self.status.config(text="Scanning...")
        threading.Thread(target=self._scan_worker, args=(folder,), daemon=True).start()

    def _scan_worker(self, folder: Path) -> None:
        count = 0
        for path in folder.rglob("*"):
            try:
                if not path.is_file():
                    continue
                count += 1
                result = score_file(path)
            except OSError:
                continue
            if result:
                result["path"] = str(path)
                self.queue.put(("hit", result))
        self.queue.put(("done", count))

    def _drain_queue(self) -> None:
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "hit":
                    self._add_result(payload)
                elif kind == "done":
                    self._finish(payload)
        except queue.Empty:
            pass
        self.root.after(120, self._drain_queue)

    def _add_result(self, result: dict) -> None:
        self.results.append(result)
        self.tree.insert(
            "",
            "end",
            values=(
                result["severity"].upper(),
                result["score"],
                Path(result["path"]).name,
                result["reasons"][0] if result["reasons"] else "",
            ),
            tags=(result["severity"],),
        )
        if self.auto_quarantine.get() and result["score"] >= QUARANTINE_FROM_SCORE:
            self._move_to_quarantine(Path(result["path"]))

    def _finish(self, scanned: int) -> None:
        self.scanning = False
        self.scan_button.config(state="normal")
        critical = sum(1 for r in self.results if r["severity"] == "critical")
        self.status.config(
            text=f"Scanned {scanned} files · {len(self.results)} alerts · {critical} critical"
        )
        if critical:
            try:
                import winsound
                winsound.MessageBeep()
            except Exception:  # noqa: BLE001
                pass
            names = ", ".join(Path(r["path"]).name for r in self.results if r["severity"] == "critical")[:200]
            messagebox.showwarning("CyberSentinel - critical alert", f"{critical} critical file(s):\n{names}")

    def _selected_result(self) -> dict | None:
        item = self.tree.selection()
        if not item:
            return None
        index = self.tree.index(item[0])
        return self.results[index] if index < len(self.results) else None

    def _move_to_quarantine(self, path: Path) -> None:
        try:
            target_dir = Path.home() / "CyberSentinel-quarantine"
            target_dir.mkdir(exist_ok=True)
            target = target_dir / f"{int(time.time())}-{path.name}"
            shutil.move(str(path), str(target))
            self.status.config(text=f"Quarantined {path.name}")
        except OSError as exc:
            messagebox.showerror("CyberSentinel", f"Could not quarantine: {exc}")

    def quarantine_selected(self) -> None:
        result = self._selected_result()
        if not result:
            messagebox.showinfo("CyberSentinel", "Select an alert first.")
            return
        self._move_to_quarantine(Path(result["path"]))

    def defender_scan(self) -> None:
        result = self._selected_result()
        if not result:
            messagebox.showinfo("CyberSentinel", "Select an alert first.")
            return
        if not DEFENDER.exists():
            messagebox.showinfo("CyberSentinel", "Windows Defender command line not found on this PC.")
            return
        try:
            completed = subprocess.run(
                [str(DEFENDER), "-Scan", "-ScanType", "3", "-File", result["path"]],
                capture_output=True, text=True, timeout=300,
            )
            messagebox.showinfo("Defender", (completed.stdout or completed.stderr or "done")[-600:])
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Defender", str(exc))

    # ------------------------------------------------------- desktop extras
    def check_email(self) -> None:
        address = simpledialog.askstring("CyberSentinel", "Gmail address:", parent=self.root)
        if not address:
            return
        password = simpledialog.askstring(
            "CyberSentinel", "Gmail app password (not your normal password):",
            parent=self.root, show="*",
        )
        if not password:
            return
        self.status.config(text="Reading the last 25 emails...")

        def worker() -> None:
            try:
                hits = scan_email(address, password, limit=25)
                if hits:
                    lines = [f"{h['attachment']} - {h['reason']}  (from {h['from']})" for h in hits[:15]]
                    text = "Dangerous attachments found:\n\n" + "\n".join(lines)
                else:
                    text = "No dangerous attachments in the last 25 emails."
            except Exception as exc:  # noqa: BLE001
                text = f"Could not read the mailbox: {exc}"
            self.root.after(0, lambda: messagebox.showinfo("CyberSentinel - email scan", text))
            self.root.after(0, lambda: self.status.config(text="Email scan finished"))

        threading.Thread(target=worker, daemon=True).start()

    def check_downloads(self) -> None:
        hits = scan_browser_downloads()
        if hits:
            lines = [f"{h['browser']}: {h['file']} - {h['reason']}" for h in hits[:20]]
            messagebox.showinfo("CyberSentinel - browser downloads", "\n".join(lines))
        else:
            messagebox.showinfo("CyberSentinel - browser downloads",
                                "No dangerous files in Chrome/Edge downloads.")

    def toggle_autostart(self) -> None:
        ok = set_autostart(self.autostart.get())
        if not ok:
            self.autostart.set(False)
            messagebox.showinfo("CyberSentinel", "Start-with-Windows works on Windows only.")

    def check_breach(self) -> None:
        folder = Path(self.folder_var.get().strip())
        if not folder.is_dir():
            messagebox.showwarning("CyberSentinel", "Choose a folder first.")
            return
        self.status.config(text="Checking for data that could leak...")

        def worker() -> None:
            hits = scan_data_breach(folder)
            bulk = detect_bulk_copy(folder)
            lines = [f"{Path(h['file']).name} - {h['reason']}" for h in hits[:20]]
            text = "Data breach risks:\n\n" + ("\n".join(lines) if lines else "No credential files or secrets found.")
            if bulk:
                text += f"\n\nBulk copy warning: {bulk} files changed in the last 10 minutes."
            self.root.after(0, lambda: messagebox.showinfo("CyberSentinel - data breach check", text))
            self.root.after(0, lambda: self.status.config(text="Data breach check finished"))

        threading.Thread(target=worker, daemon=True).start()


def main() -> None:
    root = tk.Tk()
    CyberSentinelApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
