#!/usr/bin/env python3
"""
CyberSentinel desktop app (v2) - dark sidebar UI.

Pages: Dashboard · Scan · Alerts · Email · Permissions · Settings

Uses the same scoring rules as the browser (desktop/agent.py) and reads file
metadata only - it never runs a file, never uploads anything.
"""

from __future__ import annotations

import json
import queue
import random
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent import QUARANTINE_FROM_SCORE, score_file  # noqa: E402
from assistant import ask as ask_assistant  # noqa: E402
from i18n import LANGUAGES, t as tr  # noqa: E402
from extras import (  # noqa: E402
    detect_bulk_copy,
    send_email_smtp,
    scan_browser_downloads,
    scan_data_breach,
    scan_email_all,
    defender_status,
    check_link,
    defender_scan,
    list_installed_apps,
    check_installed_apps,
    scan_failed_logins,
    set_autostart,
)

# ----------------------------------------------------------------- theme
BG = "#0b1220"
PANEL = "#131c2b"
LINE = "#233044"
INK = "#e6edf7"
MUTED = "#8b9db8"
CYAN = "#22d3ee"
SEV = {"critical": "#ef4444", "high": "#fb923c", "medium": "#fbbf24", "low": "#34d399"}
FONT = ("Segoe UI", 10)
FONT_B = ("Segoe UI", 10, "bold")
FONT_H = ("Segoe UI", 16, "bold")

CONFIG_PATH = Path.home() / ".cybersentinel-config.json"


def load_config() -> dict:
    defaults = {
        "email": "", "phone": "", "smtp_password": "",
        "language": "en", "assistant_key": "",
        "permissions": {"computer": True, "email": True, "scan": True},
    }
    try:
        if CONFIG_PATH.exists():
            saved = json.loads(CONFIG_PATH.read_text()) or {}
            saved_permissions = saved.pop("permissions", {}) or {}
            defaults.update(saved)
            defaults["permissions"].update(saved_permissions)
    except Exception:  # noqa: BLE001
        pass
    return defaults


def save_config(config: dict) -> None:
    try:
        CONFIG_PATH.write_text(json.dumps(config, indent=1))
    except Exception:  # noqa: BLE001
        pass


class App:
    def __init__(self, root: tk.Tk) -> None:
        global CURRENT_APP
        CURRENT_APP = self
        self.root = root
        self.root.title("CyberSentinel")
        self.root.geometry("1120x720")
        self.root.configure(bg=BG)

        self.config = load_config()
        self.lang = self.config.get("language", "en")
        self.results: list[dict] = []
        self.email_hits: list[dict] = []
        self.email_fraud: list[dict] = []
        self.scanned = 0
        self.scanning = False
        self.watching = False
        self.queue: "queue.Queue[tuple]" = queue.Queue()

        self._build_shell()
        self.show("dashboard")
        self.root.after(2000, self._clipboard_tick)
        self.root.after(100, self._drain)

    # ---------------------------------------------------------------- shell
    def _build_shell(self) -> None:
        self.side = tk.Frame(self.root, bg="#0a111c", width=190)
        self.side.pack(side="left", fill="y")
        self.side.pack_propagate(False)

        tk.Label(self.side, text="CyberSentinel", font=("Segoe UI", 15, "bold"),
                 fg=CYAN, bg="#0a111c").pack(pady=(18, 2))
        tk.Label(self.side, text="NIC 2.0", font=("Segoe UI", 9),
                 fg=MUTED, bg="#0a111c").pack(pady=(0, 16))

        self.nav_buttons: dict[str, tk.Button] = {}
        for key in ("dashboard", "scan", "alerts", "email", "apps", "antivirus", "links", "permissions", "settings", "assistant"):
            label = tr(self.lang, f"nav.{key}")
            button = tk.Button(self.side, text=label, anchor="w", padx=18, pady=8,
                               bd=0, bg="#0a111c", fg=INK, font=FONT,
                               activebackground="#16233a", activeforeground=CYAN,
                               command=lambda k=key: self.show(k))
            button.pack(fill="x")
            self.nav_buttons[key] = button

        self.main = tk.Frame(self.root, bg=BG)
        self.main.pack(side="left", fill="both", expand=True)

        self.pages = {key: tk.Frame(self.main, bg=BG) for key in self.nav_buttons}
        self._page_dashboard()
        self._page_scan()
        self._page_alerts()
        self._page_email()
        self._page_permissions()
        self._page_settings()
        self._page_apps()
        self._page_antivirus()
        self._page_links()
        self._page_assistant()

        self.status = tk.Label(self.main, text="Ready.", fg=MUTED, bg=BG, anchor="w")
        self.status.pack(side="bottom", fill="x", padx=16, pady=(0, 8))

    def show(self, key: str) -> None:
        for name, frame in self.pages.items():
            frame.pack_forget()
        self.pages[key].pack(fill="both", expand=True)
        for name, button in self.nav_buttons.items():
            button.config(fg=CYAN if name == key else INK, bg="#16233a" if name == key else "#0a111c")
        if key == "dashboard":
            self._refresh_dashboard()

    def set_status(self, text: str) -> None:
        self.status.config(text=text)

    # ------------------------------------------------------------ dashboard
    def _page_dashboard(self) -> None:
        page = self.pages["dashboard"]
        tk.Label(page, text=tr(self.lang, "dash.title"), font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 4))

        card = tk.Frame(page, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        card.pack(fill="x", padx=20, pady=10)
        tk.Label(card, text="Overall risk", fg=MUTED, bg=PANEL, font=FONT).pack(anchor="w", padx=16, pady=(12, 0))
        self.score_label = tk.Label(card, text="0 / 100", fg=CYAN, bg=PANEL, font=("Segoe UI", 40, "bold"))
        self.score_label.pack(anchor="w", padx=16)
        self.level_label = tk.Label(card, text="LOW", fg=MUTED, bg=PANEL, font=FONT_B)
        self.level_label.pack(anchor="w", padx=16, pady=(0, 14))

        stats = tk.Frame(page, bg=BG)
        stats.pack(fill="x", padx=20, pady=4)
        self.stat_labels = {}
        for key, label in (("scanned", "Files scanned"), ("alerts", "Alerts"), ("critical", "Critical"), ("email", "Email findings")):
            box = tk.Frame(stats, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
            box.pack(side="left", fill="x", expand=True, padx=4)
            value = tk.Label(box, text="0", fg=INK, bg=PANEL, font=("Segoe UI", 22, "bold"))
            value.pack(anchor="w", padx=14, pady=(10, 0))
            tk.Label(box, text=label, fg=MUTED, bg=PANEL, font=FONT).pack(anchor="w", padx=14, pady=(0, 10))
            self.stat_labels[key] = value

        tk.Label(page, text="Modules", font=FONT_B, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 2))
        for name, desc in (
            ("Malware File Detection", "File metadata only - extension, double extension, entropy, hash."),
            ("Data Breach Check", "Credential files, secrets in text, bulk-copy warning."),
            ("Email Check (Gmail IMAP)", "Dangerous attachment names in the last 25 emails."),
            ("Browser Downloads", "Chrome / Edge downloads with dangerous file types."),
        ):
            row = tk.Frame(page, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
            row.pack(fill="x", padx=20, pady=2)
            tk.Label(row, text=name, fg=INK, bg=PANEL, font=FONT_B).pack(anchor="w", padx=14, pady=(8, 0))
            tk.Label(row, text=desc, fg=MUTED, bg=PANEL, font=FONT).pack(anchor="w", padx=14, pady=(0, 8))

    def _refresh_dashboard(self) -> None:
        alerts = self.results + [{"score": 60, "severity": "high"} for _ in self.email_hits]
        score = 0
        if alerts:
            score = min(100, max(a["score"] for a in alerts) + 8 * (len({a.get("severity") for a in alerts}) - 1))
        level = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
        self.score_label.config(text=f"{score} / 100", fg=SEV[level])
        self.level_label.config(text=level.upper(), fg=SEV[level])
        critical = sum(1 for a in self.results if a["severity"] == "critical")
        self.stat_labels["scanned"].config(text=str(self.scanned))
        self.stat_labels["alerts"].config(text=str(len(self.results)))
        self.stat_labels["critical"].config(text=str(critical))
        self.stat_labels["email"].config(text=str(len(self.email_hits)))

    # ----------------------------------------------------------------- scan
    def _page_scan(self) -> None:
        page = self.pages["scan"]
        tk.Label(page, text=tr(self.lang, "scan.title"), font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 8))

        row = tk.Frame(page, bg=BG)
        row.pack(fill="x", padx=20)
        tk.Label(row, text="Folder:", fg=INK, bg=BG).pack(side="left")
        self.folder_var = tk.StringVar()
        tk.Entry(row, textvariable=self.folder_var, width=56, bg=PANEL, fg=INK,
                 insertbackground=INK, bd=0).pack(side="left", padx=8, ipady=5)
        tk.Button(row, text="Browse", command=self.browse, bg=PANEL, fg=INK, bd=0,
                  padx=12, pady=4).pack(side="left")
        self.scan_button = tk.Button(row, text="Scan now", command=self.start_scan, bg=CYAN,
                                     fg="#04121a", font=FONT_B, bd=0, padx=14, pady=5)
        self.scan_button.pack(side="left", padx=8)

        opts = tk.Frame(page, bg=BG)
        opts.pack(fill="x", padx=20, pady=6)
        self.auto_quarantine = tk.BooleanVar(value=False)
        tk.Checkbutton(opts, text="Quarantine High/Critical files automatically", variable=self.auto_quarantine,
                       fg=MUTED, bg=BG, selectcolor=BG, activebackground=BG).pack(side="left")
        self.watch_var = tk.BooleanVar(value=False)
        tk.Checkbutton(opts, text="Watch Downloads (new files)", variable=self.watch_var,
                       command=self.toggle_watch, fg=MUTED, bg=BG,
                       selectcolor=BG, activebackground=BG).pack(side="left", padx=10)

        columns = ("severity", "score", "file", "where", "reason")
        self.tree = ttk.Treeview(page, columns=columns, show="headings", height=15)
        for col, width, text in (("severity", 80, "Severity"), ("score", 50, "Score"),
                                 ("file", 220, "File"), ("where", 300, "Where"),
                                 ("reason", 330, "Why")):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=20, pady=8)
        for name, colour in SEV.items():
            self.tree.tag_configure(name, foreground=colour)

        bottom = tk.Frame(page, bg=BG)
        bottom.pack(fill="x", padx=20, pady=(0, 10))
        tk.Button(bottom, text="Quarantine selected", command=self.quarantine_selected,
                  bg=PANEL, fg=INK, bd=0, padx=10, pady=4).pack(side="right")
        tk.Button(bottom, text="Defender scan (selected)", command=self.defender_scan,
                  bg=PANEL, fg=INK, bd=0, padx=10, pady=4).pack(side="right", padx=8)
        tk.Button(bottom, text="Data breach check", command=self.check_breach,
                  bg=PANEL, fg=INK, bd=0, padx=10, pady=4).pack(side="left")
        tk.Button(bottom, text="Password attack check", command=self.check_passwords,
                  bg=PANEL, fg=INK, bd=0, padx=10, pady=4).pack(side="left", padx=8)


    def toggle_watch(self) -> None:
        """Watch the Downloads folder and scan every new file as it appears."""
        self.watching = bool(self.watch_var.get())
        if self.watching:
            threading.Thread(target=self._watch_worker, daemon=True).start()
            self.set_status("Watching Downloads - new files are scanned as they arrive.")

    def _watch_worker(self) -> None:
        downloads = Path.home() / "Downloads"
        seen: dict[str, float] = {}
        first_pass = True
        while self.watching:
            if first_pass:
                # remember what is already there - only NEW downloads are reported
                try:
                    for path in downloads.rglob("*"):
                        if path.is_file():
                            seen[str(path)] = path.stat().st_mtime
                except OSError:
                    pass
                first_pass = False
                time.sleep(10)
                continue

            new_criticals: list[dict] = []
            try:
                for path in downloads.rglob("*"):
                    try:
                        if not path.is_file():
                            continue
                        mtime = path.stat().st_mtime
                    except OSError:
                        continue
                    if seen.get(str(path)) == mtime:
                        continue
                    seen[str(path)] = mtime
                    result = score_file(path)
                    if result:
                        result["path"] = str(path)
                        self.queue.put(("hit", result))
                        if result["severity"] == "critical":
                            new_criticals.append(result)
            except OSError:
                pass

            # one warning per pass, never one dialog per file
            if new_criticals:
                self._notify_critical_batch(new_criticals)

            time.sleep(10)

    def _notify_critical_batch(self, criticals: list[dict]) -> None:
        """A single popup listing the new critical files (and one email)."""
        names = ", ".join(Path(r["path"]).name for r in criticals[:10])
        more = "" if len(criticals) <= 10 else f" (+{len(criticals) - 10} more)"
        text = f"{len(criticals)} new dangerous file(s) downloaded:\n\n{names}{more}"
        self.root.after(0, lambda: messagebox.showwarning("CyberSentinel - new dangerous files", text))

        if not self.config["permissions"].get("email", True):
            return
        address = self.config.get("email", "").strip()
        password = self.config.get("smtp_password", "").strip()
        if not address or not password:
            return

        notified = set(self.config.get("notified", []))
        fresh = [(f"{r['path']}|{r['score']}", r) for r in criticals
                 if f"{r['path']}|{r['score']}" not in notified]
        if not fresh:
            return

        body = "New dangerous downloads:\n\n" + "\n".join(
            f"{Path(r['path']).name} ({r['score']}/100)" for _, r in fresh)

        def worker() -> None:
            if send_email_smtp(address, password, address,
                               f"CyberSentinel: {len(fresh)} new dangerous download(s)", body):
                self.config["notified"] = sorted(notified | {k for k, _ in fresh})
                save_config(self.config)

        threading.Thread(target=worker, daemon=True).start()

    def browse(self) -> None:
        chosen = filedialog.askdirectory(title="Choose a folder to scan")
        if chosen:
            self.folder_var.set(chosen)

    def start_scan(self) -> None:
        if not self.config["permissions"].get("scan", True):
            messagebox.showwarning("CyberSentinel", "Scans are blocked in Permissions.")
            return
        if not self.config["permissions"].get("computer", True):
            messagebox.showwarning("CyberSentinel", "Computer files are blocked in Permissions.")
            return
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
        self.scanned = 0
        self.set_status("Scanning...")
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

    def _drain(self) -> None:
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "hit":
                    self._add_result(payload)
                elif kind == "done":
                    self._finish(payload)
        except queue.Empty:
            pass
        self.root.after(120, self._drain)

    def _add_result(self, result: dict) -> None:
        self.results.append(result)
        self.tree.insert("", "end", values=(
            result["severity"].upper(), result["score"], Path(result["path"]).name,
            str(Path(result["path"]).parent),
            result["reasons"][0] if result["reasons"] else "",
        ), tags=(result["severity"],))
        if self.auto_quarantine.get() and result["score"] >= QUARANTINE_FROM_SCORE:
            self._move_to_quarantine(Path(result["path"]))

    def _finish(self, scanned: int) -> None:
        self.scanning = False
        self.scanned = scanned
        self.scan_button.config(state="normal")
        critical = sum(1 for r in self.results if r["severity"] == "critical")
        self.set_status(f"Scanned {scanned} files · {len(self.results)} alerts · {critical} critical")
        self.refresh_alerts()
        if critical:
            self._email_critical(critical)
        if critical:
            try:
                import winsound
                winsound.MessageBeep()
            except Exception:  # noqa: BLE001
                pass
            messagebox.showwarning("CyberSentinel - critical alert",
                                   f"{critical} critical file(s) found. See the Alerts page.")

    def _email_critical(self, critical: int) -> None:
        """Email the saved address once per critical file (never twice for the same file)."""
        if not self.config["permissions"].get("email", True):
            return
        address = self.config.get("email", "").strip()
        password = self.config.get("smtp_password", "").strip()
        if not address or not password:
            return

        notified = set(self.config.get("notified", []))
        fresh = []
        for r in self.results:
            if r["severity"] != "critical":
                continue
            key = f"{r['path']}|{r['score']}"
            if key not in notified:
                fresh.append((key, r))
        if not fresh:
            return

        subject = f"CyberSentinel: {len(fresh)} critical alert(s)"
        body = "CyberSentinel found these critical files:\n\n" + "\n".join(
            f"- {Path(r['path']).name} | where: {Path(r['path']).parent} | score {r['score']}/100 | "
            f"{r['reasons'][0] if r.get('reasons') else ''}"
            for _, r in fresh)

        def worker() -> None:
            if send_email_smtp(address, password, address, subject, body):
                self.config["notified"] = sorted(notified | {k for k, _ in fresh})
                save_config(self.config)
                self.root.after(0, lambda: self.set_status("Critical alert emailed to " + address))

        threading.Thread(target=worker, daemon=True).start()

    def _move_to_quarantine(self, path: Path) -> None:
        try:
            target_dir = Path.home() / "CyberSentinel-quarantine"
            target_dir.mkdir(exist_ok=True)
            target = target_dir / f"{int(time.time())}-{path.name}"
            shutil.move(str(path), str(target))
            self.set_status(f"Quarantined {path.name}")
        except OSError as exc:
            messagebox.showerror("CyberSentinel", f"Could not quarantine: {exc}")

    def _selected_result(self) -> dict | None:
        item = self.tree.selection()
        if not item:
            return None
        index = self.tree.index(item[0])
        return self.results[index] if index < len(self.results) else None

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
        import os
        defender = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Windows Defender" / "MpCmdRun.exe"
        if not defender.exists():
            messagebox.showinfo("CyberSentinel", "Windows Defender command line not found on this PC.")
            return
        try:
            done = subprocess.run([str(defender), "-Scan", "-ScanType", "3", "-File", result["path"]],
                                  capture_output=True, text=True, timeout=300)
            messagebox.showinfo("Defender", (done.stdout or done.stderr or "done")[-600:])
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Defender", str(exc))

    def check_breach(self) -> None:
        folder = Path(self.folder_var.get().strip())
        if not folder.is_dir():
            messagebox.showwarning("CyberSentinel", "Choose a folder first.")
            return

        def worker() -> None:
            hits = scan_data_breach(folder)
            bulk = detect_bulk_copy(folder)
            lines = [f"{Path(h['file']).name} - {h['reason']}" for h in hits[:20]]
            text = "Data breach risks:\n\n" + ("\n".join(lines) if lines else "No credential files or secrets found.")
            if bulk:
                text += f"\n\nBulk copy warning: {bulk} files changed in the last 10 minutes."
            self.root.after(0, lambda: messagebox.showinfo("CyberSentinel - data breach check", text))

        threading.Thread(target=worker, daemon=True).start()

    # --------------------------------------------------------------- alerts

    def check_passwords(self) -> None:
        """Look for brute-force patterns in this computer's login log."""
        self.set_status("Checking the login log for repeated failed logins...")

        def worker() -> None:
            try:
                hits = scan_failed_logins()
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: messagebox.showerror("CyberSentinel", f"Could not read the login log: {e}"))
                return
            self.root.after(0, lambda: self._password_done(hits))

        threading.Thread(target=worker, daemon=True).start()

    def _password_done(self, hits: list[dict]) -> None:
        if not hits:
            messagebox.showinfo("CyberSentinel - password attack check",
                                "No repeated failed logins found (needs the login log / admin rights on Windows).")
            self.set_status("Password attack check finished: nothing found")
            return
        lines = [f"{h['reason']}" for h in hits[:15]]
        messagebox.showwarning("CyberSentinel - password attack check",
                               "Possible password attack:\n\n" + "\n".join(lines))
        self.set_status(f"Password attack check: {len(hits)} suspicious login source(s)")

        if self.config["permissions"].get("email", True):
            address = self.config.get("email", "").strip()
            password = self.config.get("smtp_password", "").strip()
            if address and password:
                body = "Possible password attack detected:\n\n" + "\n".join(lines)
                threading.Thread(
                    target=lambda: send_email_smtp(address, password, address,
                                                   "CyberSentinel: possible password attack", body),
                    daemon=True,
                ).start()

    def _page_alerts(self) -> None:
        page = self.pages["alerts"]
        tk.Label(page, text=tr(self.lang, "alerts.title"), font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 4))
        tk.Label(page, text="What · Where · What it could damage", fg=MUTED, bg=BG).pack(anchor="w", padx=20)

        self.alert_list = tk.Listbox(page, bg=PANEL, fg=INK, bd=0, height=14,
                                     selectbackground="#164e63", font=FONT)
        self.alert_list.pack(fill="both", expand=True, padx=20, pady=8)
        self.alert_list.bind("<<ListboxSelect>>", self._show_alert_detail)

        self.alert_detail = tk.Text(page, height=8, bg=PANEL, fg=INK, bd=0, wrap="word", font=FONT)
        self.alert_detail.pack(fill="x", padx=20, pady=(0, 10))
        self.alert_detail.config(state="disabled")

    def refresh_alerts(self) -> None:
        self.alert_list.delete(0, "end")
        for r in self.results:
            self.alert_list.insert("end", f"● {r['severity'].upper():8} {r['score']:3}  {Path(r['path']).name}")
            self.alert_list.itemconfig("end", fg=SEV.get(r["severity"], INK))
        for e in self.email_hits:
            self.alert_list.insert("end", f"● EMAIL     -   {e['attachment']}  ({e['from']})")
            self.alert_list.itemconfig("end", fg=SEV["high"])

    def _show_alert_detail(self, _event=None) -> None:
        sel = self.alert_list.curselection()
        if not sel:
            return
        index = sel[0]
        self.alert_detail.config(state="normal")
        self.alert_detail.delete("1.0", "end")
        if index < len(self.results):
            r = self.results[index]
            self.alert_detail.insert("end",
                f"What: a {r['severity']} risk file was found.\n"
                f"Where: {r['path']}\n"
                f"What it could damage: opening it can run code on this computer.\n\n"
                + "\n".join(f"- {reason}" for reason in r["reasons"]))
        else:
            e = self.email_hits[index - len(self.results)]
            self.alert_detail.insert("end",
                f"What: an email attachment looks dangerous.\n"
                f"Where: {e['attachment']}  (from {e['from']})\n"
                f"Subject: {e['subject']}\n"
                f"Why: {e['reason']}")
        self.alert_detail.config(state="disabled")

    # ---------------------------------------------------------------- email
    def _page_email(self) -> None:
        page = self.pages["email"]
        tk.Label(page, text=tr(self.lang, "email.title"), font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 4))
        tk.Label(page, text="Reads the last 25 emails and looks at attachment names only.", fg=MUTED, bg=BG).pack(anchor="w", padx=20)

        row = tk.Frame(page, bg=BG)
        row.pack(fill="x", padx=20, pady=10)
        tk.Button(row, text="Check email now", command=self.check_email, bg=CYAN, fg="#04121a",
                  font=FONT_B, bd=0, padx=14, pady=5).pack(side="left")
        tk.Label(row, text="  Uses the Gmail address + app password saved in Settings.",
                 fg=MUTED, bg=BG).pack(side="left")

        self.email_list = tk.Listbox(page, bg=PANEL, fg=INK, bd=0, height=16, font=FONT)
        self.email_list.pack(fill="both", expand=True, padx=20, pady=8)

    def check_email(self) -> None:
        if not self.config["permissions"].get("email", True):
            messagebox.showwarning("CyberSentinel", "Email is blocked in Permissions.")
            return
        address = self.config.get("email", "").strip()
        password = self.config.get("smtp_password", "").strip()
        if not address or not password:
            messagebox.showinfo("CyberSentinel", "Save your Gmail address and app password in Settings first.")
            return
        self.set_status("Reading the last 25 emails...")

        def worker() -> None:
            try:
                result = scan_email_all(address, password, limit=25)
                hits = result["attachments"]
                fraud = result["fraud"]
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: messagebox.showerror(
                    "CyberSentinel", f"Could not read the mailbox: {type(e).__name__}: {e}"))
                return
            self.root.after(0, lambda: self._email_done(hits, fraud))

        threading.Thread(target=worker, daemon=True).start()

    def _email_done(self, hits: list[dict], fraud: list[dict] | None = None) -> None:
        fraud = fraud or []
        self.email_hits = hits
        self.email_fraud = fraud
        self.email_list.delete(0, "end")
        if not hits:
            self.email_list.insert("end", "No dangerous attachments in the last 25 emails.")
        for h in hits:
            self.email_list.insert("end", f"{h['attachment']}  -  {h['reason']}  (from {h['from']})")
        if fraud:
            self.email_list.insert("end", "")
            self.email_list.insert("end", f"Fraud-looking emails ({len(fraud)}):")
            for f in fraud:
                self.email_list.insert("end", f"  {f['subject'][:60]}  -  {f['reason']}  (from {f['from']})")
        self.refresh_alerts()
        self.set_status(
            f"Email check finished: {len(hits)} suspicious attachment(s), {len(fraud)} fraud-looking email(s)")
        self._email_check_report(hits, fraud)

    def _email_check_report(self, hits: list[dict], fraud: list[dict] | None = None) -> None:
        """Email the result of the check - including 'nothing dangerous found'."""
        if not self.config["permissions"].get("email", True):
            return
        address = self.config.get("email", "").strip()
        password = self.config.get("smtp_password", "").strip()
        if not address or not password:
            return

        fraud = fraud or []
        lines = [f"{h['attachment']} - {h['reason']} (from {h['from']})" for h in hits]
        fraud_lines = [f"{f['subject']} - {f['reason']} (from {f['from']})" for f in fraud]
        if hits or fraud:
            parts = ["Email check finished."]
            if hits:
                parts.append("Dangerous attachments found:\n" + "\n".join(lines))
            if fraud:
                parts.append("Fraud-looking emails:\n" + "\n".join(fraud_lines))
            body = "\n\n".join(parts)
            subject = f"CyberSentinel: {len(hits)} dangerous attachment(s), {len(fraud)} fraud email(s)"
        else:
            body = "Email check finished. No dangerous attachments and no fraud-looking emails in the last 25 emails."
            subject = "CyberSentinel: no dangerous attachments found"

        def worker() -> None:
            if send_email_smtp(address, password, address, subject, body):
                self.root.after(0, lambda: self.set_status("Email check report sent to " + address))

        threading.Thread(target=worker, daemon=True).start()

    # ---------------------------------------------------------- permissions
    def _page_permissions(self) -> None:
        page = self.pages["permissions"]
        tk.Label(page, text=tr(self.lang, "perm.title"), font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 4))
        tk.Label(page, text="You decide what CyberSentinel may touch.", fg=MUTED, bg=BG).pack(anchor="w", padx=20)

        self.perm_vars: dict[str, tk.BooleanVar] = {}
        for key, label, desc in (
            ("computer", "Computer files", "Scan folders you pick."),
            ("email", "Email", "Read Gmail attachments and send notifications."),
            ("scan", "Scans", "Allow the Scan now button."),
        ):
            row = tk.Frame(page, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
            row.pack(fill="x", padx=20, pady=4)
            var = tk.BooleanVar(value=self.config["permissions"].get(key, True))
            self.perm_vars[key] = var
            tk.Checkbutton(row, text=label, variable=var, command=self.save_permissions,
                           fg=INK, bg=PANEL, selectcolor=PANEL, font=FONT_B,
                           activebackground=PANEL).pack(anchor="w", padx=12, pady=(8, 0))
            tk.Label(row, text=desc, fg=MUTED, bg=PANEL).pack(anchor="w", padx=36, pady=(0, 8))

    def save_permissions(self) -> None:
        for key, var in self.perm_vars.items():
            self.config["permissions"][key] = bool(var.get())
        save_config(self.config)
        self.set_status("Permissions saved.")

    # ------------------------------------------------------------- settings
    def _page_settings(self) -> None:
        page = self.pages["settings"]
        tk.Label(page, text=tr(self.lang, "settings.title"), font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 8))

        lang_row = tk.Frame(page, bg=BG)
        lang_row.pack(fill="x", padx=20, pady=(0, 8))
        tk.Label(lang_row, text=tr(self.lang, "settings.language"), fg=INK, bg=BG, width=18, anchor="w").pack(side="left")
        self.lang_var = tk.StringVar(value=self.lang)
        picker = tk.OptionMenu(lang_row, self.lang_var, *[code for code, _ in LANGUAGES],
                               command=self.change_language)
        picker.config(bg=PANEL, fg=INK, highlightthickness=0, bd=0)
        picker.pack(side="left")

        self.setting_vars: dict[str, tk.StringVar] = {}
        for key, label, hint in (
            ("email", "Email", "your Gmail address"),
            ("backup_email", "Backup email", "second address (OTP goes here too)"),
            ("phone", "Mobile number", "for notifications (saved)"),
            ("smtp_password", "Gmail app password", "16 letters, from Google Account -> Security"),
            ("assistant_key", "Assistant key", "OpenRouter API key (sk-or-...)"),
        ):
            row = tk.Frame(page, bg=BG)
            row.pack(fill="x", padx=20, pady=4)
            tk.Label(row, text=label, fg=INK, bg=BG, width=18, anchor="w").pack(side="left")
            var = tk.StringVar(value=self.config.get(key, ""))
            self.setting_vars[key] = var
            tk.Entry(row, textvariable=var, width=40, bg=PANEL, fg=INK, insertbackground=INK,
                     bd=0, show="*" if key == "smtp_password" else "").pack(side="left", ipady=5)
            tk.Label(row, text="  " + hint, fg=MUTED, bg=BG).pack(side="left")

        tk.Button(page, text="Save settings", command=self.save_settings, bg=CYAN, fg="#04121a",
                  font=FONT_B, bd=0, padx=14, pady=5).pack(anchor="w", padx=20, pady=12)

        self.autostart = tk.BooleanVar(value=False)
        tk.Checkbutton(page, text="Start with Windows", variable=self.autostart,
                       command=self.toggle_autostart, fg=MUTED, bg=BG,
                       selectcolor=BG, activebackground=BG).pack(anchor="w", padx=20)


    def change_language(self, code: str) -> None:
        self.config["language"] = code
        save_config(self.config)
        for child in self.root.winfo_children():
            child.destroy()
        App(self.root)


    # ----------------------------------------------------------------- apps
    def _page_apps(self) -> None:
        page = self.pages["apps"]
        tk.Label(page, text="Installed apps", font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 4))
        tk.Label(page, text="Programs installed on this PC (Windows registry) - suspicious names and unknown publishers are flagged.",
                 fg=MUTED, bg=BG).pack(anchor="w", padx=20)

        row = tk.Frame(page, bg=BG)
        row.pack(fill="x", padx=20, pady=8)
        tk.Button(row, text="Scan installed apps", command=self.check_apps, bg=CYAN, fg="#04121a",
                  font=FONT_B, bd=0, padx=14, pady=5).pack(side="left")

        self.apps_list = tk.Listbox(page, bg=PANEL, fg=INK, bd=0, height=18, font=FONT)
        self.apps_list.pack(fill="both", expand=True, padx=20, pady=8)

    def check_apps(self) -> None:
        self.set_status("Reading the installed programs...")

        def worker() -> None:
            apps = list_installed_apps()
            flags = check_installed_apps(apps)
            self.root.after(0, lambda: self._apps_done(apps, flags))

        threading.Thread(target=worker, daemon=True).start()

    def _apps_done(self, apps: list[dict], flags: list[dict]) -> None:
        self.apps_list.delete(0, "end")
        if not apps:
            self.apps_list.insert("end", "No installed programs found (this works on Windows).")
            return
        flagged = {f["name"]: f["reason"] for f in flags}
        self.apps_list.insert("end", f"{len(apps)} installed programs - {len(flags)} flagged")
        for app in sorted(apps, key=lambda a: a["name"].lower()):
            mark = "  !! " + flagged[app["name"]] if app["name"] in flagged else ""
            publisher = app.get("publisher") or "no publisher"
            self.apps_list.insert("end", f"{app['name']}  ({publisher}){mark}")
        self.set_status(f"Apps scan finished: {len(apps)} programs, {len(flags)} flagged")


    # ------------------------------------------------------------ antivirus
    def _page_antivirus(self) -> None:
        page = self.pages["antivirus"]
        tk.Label(page, text="Antivirus (Windows Defender)", font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 4))
        tk.Label(page, text="CyberSentinel uses the real antivirus that Windows already has. It can show its status and start a scan.",
                 fg=MUTED, bg=BG).pack(anchor="w", padx=20)

        self.defender_text = tk.Label(page, text="Press 'Check status'.", fg=INK, bg=BG, font=FONT)
        self.defender_text.pack(anchor="w", padx=20, pady=12)

        row = tk.Frame(page, bg=BG)
        row.pack(anchor="w", padx=20)
        tk.Button(row, text="Check status", command=self.check_defender, bg=PANEL, fg=INK, bd=0,
                  padx=12, pady=5).pack(side="left")
        tk.Button(row, text="Quick scan (Defender)", command=lambda: self.run_defender(1), bg=CYAN,
                  fg="#04121a", font=FONT_B, bd=0, padx=12, pady=5).pack(side="left", padx=8)
        tk.Button(row, text="Full scan (Defender)", command=lambda: self.run_defender(2), bg=PANEL, fg=INK,
                  bd=0, padx=12, pady=5).pack(side="left")

        self.defender_out = tk.Text(page, height=16, bg=PANEL, fg=INK, bd=0, wrap="word", font=FONT)
        self.defender_out.pack(fill="both", expand=True, padx=20, pady=12)
        self.defender_out.config(state="disabled")

    def check_defender(self) -> None:
        def worker() -> None:
            info = defender_status()
            if "error" in info:
                text = f"Could not read Windows Defender status: {info['error']}"
            else:
                text = (f"Antivirus enabled: {'yes' if info['antivirus'] else 'no'}\n"
                        f"Real-time protection: {'on' if info['realtime'] else 'off'}\n"
                        f"Signature version: {info['version'] or '-'}\n"
                        f"Last updated: {info['updated'] or '-'}")
            self.root.after(0, lambda: self.defender_text.config(text=text))
        threading.Thread(target=worker, daemon=True).start()

    def run_defender(self, scan_type: int) -> None:
        self.set_status("Windows Defender is scanning... this can take a few minutes.")
        self.defender_out.config(state="normal")
        self.defender_out.delete("1.0", "end")
        self.defender_out.insert("end", "Scanning with Windows Defender...\n")
        self.defender_out.config(state="disabled")

        def worker() -> None:
            result = defender_scan(scan_type)
            def show() -> None:
                self.defender_out.config(state="normal")
                self.defender_out.insert("end", result)
                self.defender_out.config(state="disabled")
                self.set_status("Defender scan finished.")
            self.root.after(0, show)
        threading.Thread(target=worker, daemon=True).start()


    # ------------------------------------------------------------ link guard
    def _page_links(self) -> None:
        page = self.pages["links"]
        tk.Label(page, text="Link guard", font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 4))
        tk.Label(page, text="Paste a link to check it, or let the app watch your clipboard and stop a fraud link.",
                 fg=MUTED, bg=BG).pack(anchor="w", padx=20)

        row = tk.Frame(page, bg=BG)
        row.pack(fill="x", padx=20, pady=10)
        self.link_var = tk.StringVar()
        tk.Entry(row, textvariable=self.link_var, bg=PANEL, fg=INK, bd=0, insertbackground=INK).pack(
            side="left", fill="x", expand=True, ipady=6)
        tk.Button(row, text="Check link", command=self.check_link_now, bg=CYAN, fg="#04121a",
                  font=FONT_B, bd=0, padx=12, pady=5).pack(side="left", padx=8)

        self.link_guard_var = tk.BooleanVar(value=False)
        tk.Checkbutton(page, text="Guard links (watch what I copy and stop a fraud link)",
                       variable=self.link_guard_var, command=self.toggle_link_guard,
                       fg=INK, bg=BG, selectcolor=BG, activebackground=BG).pack(anchor="w", padx=20)

        self.link_result = tk.Label(page, text="", fg=INK, bg=BG, font=FONT, justify="left", anchor="w")
        self.link_result.pack(anchor="w", padx=20, pady=14)

    def check_link_now(self) -> None:
        info = check_link(self.link_var.get())
        colour = {"danger": SEV["critical"], "suspicious": SEV["high"], "safe": SEV["low"]}[info["verdict"]]
        reasons = "\n".join("  - " + r for r in info["reasons"]) or "  nothing suspicious"
        self.link_result.config(
            text=f"{info['verdict'].upper()}  ({info['score']}/100)\n{reasons}", fg=colour)

    def toggle_link_guard(self) -> None:
        self.link_guard_on = bool(self.link_guard_var.get())
        if self.link_guard_on:
            self._clipboard_tick()
            self.set_status("Link guard is watching your clipboard.")
        else:
            self.set_status("Link guard is off.")

    def _clipboard_tick(self) -> None:
        """Every 2 s: if a fraud link was copied, stop it (clear the clipboard) and warn."""
        if getattr(self, "link_guard_on", False):
            try:
                text = self.root.clipboard_get()
            except Exception:  # noqa: BLE001
                text = ""
            text = (text or "").strip()
            if text and text != getattr(self, "last_clip", "") and ("." in text) and len(text) < 500:
                self.last_clip = text
                if text.lower().startswith(("http://", "https://", "www.")) or "." in text.split("/")[0]:
                    info = check_link(text)
                    if info["verdict"] == "danger":
                        try:
                            self.root.clipboard_clear()
                            self.root.clipboard_append(" ")
                        except Exception:  # noqa: BLE001
                            pass
                        reasons = "; ".join(info["reasons"][:3])
                        self.root.after(0, lambda: messagebox.showwarning(
                            "CyberSentinel - fraud link stopped",
                            f"That link looks like fraud and was removed from your clipboard:\n{text[:120]}\n\n{reasons}"))
        self.root.after(2000, self._clipboard_tick)

    # ------------------------------------------------------------- assistant
    def _page_assistant(self) -> None:
        page = self.pages["assistant"]
        tk.Label(page, text=tr(self.lang, "assist.title"), font=FONT_H, fg=INK, bg=BG).pack(anchor="w", padx=20, pady=(18, 8))
        tk.Label(page, text=tr(self.lang, "assist.empty"), fg=MUTED, bg=BG).pack(anchor="w", padx=20)

        self.chat = tk.Text(page, height=18, bg=PANEL, fg=INK, bd=0, wrap="word", font=FONT)
        self.chat.pack(fill="both", expand=True, padx=20, pady=8)
        self.chat.config(state="disabled")
        self.messages: list[dict] = []

        row = tk.Frame(page, bg=BG)
        row.pack(fill="x", padx=20, pady=(0, 12))
        self.assist_var = tk.StringVar()
        tk.Entry(row, textvariable=self.assist_var, bg=PANEL, fg=INK, bd=0, insertbackground=INK).pack(
            side="left", fill="x", expand=True, ipady=6)
        tk.Button(row, text=tr(self.lang, "assist.send"), command=self.send_assistant,
                  bg=CYAN, fg="#04121a", font=FONT_B, bd=0, padx=14, pady=5).pack(side="left", padx=8)

    def _append_chat(self, who: str, text: str) -> None:
        self.chat.config(state="normal")
        self.chat.insert("end", f"{who}: {text}\n\n")
        self.chat.see("end")
        self.chat.config(state="disabled")

    def _scan_context(self) -> str:
        """A short text about the latest scan - the assistant's dashboard knowledge."""
        lines = [f"Files scanned: {self.scanned}", f"Alerts: {len(self.results)}"]
        for r in self.results[:25]:
            reason = r["reasons"][0] if r.get("reasons") else ""
            lines.append(
                f"- {r['severity'].upper()} {r['score']}/100  {Path(r['path']).name}  "
                f"(in {Path(r['path']).parent})  {reason}")
        if self.email_hits:
            lines.append(f"Email: {len(self.email_hits)} dangerous attachment(s): " + ", ".join(
                h["attachment"] for h in self.email_hits[:10]))
        if self.email_fraud:
            lines.append(f"Fraud-looking emails: {len(self.email_fraud)}: " + ", ".join(
                f["subject"][:60] for f in self.email_fraud[:10]))
        if not self.results and not self.email_hits and not self.email_fraud:
            lines.append("No scan has found anything yet.")
        return "\n".join(lines)

    def send_assistant(self) -> None:
        question = self.assist_var.get().strip()
        if not question:
            return
        key = self.config.get("assistant_key", "").strip()
        if not key:
            messagebox.showinfo("CyberSentinel", tr(self.lang, "assist.needkey"))
            return
        self.assist_var.set("")
        self._append_chat("You", question)
        self.messages.append({"role": "user", "content": question})
        context = self._scan_context()

        def worker() -> None:
            try:
                reply = ask_assistant(key, self.messages, context=context)
            except Exception as exc:  # noqa: BLE001
                reply = f"(error: {exc})"
            self.messages.append({"role": "assistant", "content": reply})
            self.root.after(0, lambda: self._append_chat("CyberSentinel", reply))

        threading.Thread(target=worker, daemon=True).start()

    def save_settings(self) -> None:
        for key, var in self.setting_vars.items():
            self.config[key] = var.get().strip()
        save_config(self.config)
        self.set_status("Settings saved.")

    def toggle_autostart(self) -> None:
        if not set_autostart(self.autostart.get()):
            self.autostart.set(False)
            messagebox.showinfo("CyberSentinel", "Start-with-Windows works on Windows only.")


def _asset(name: str) -> Path:
    """A file that ships next to the app (works from source and from the exe)."""
    base = getattr(sys, "_MEIPASS", Path(__file__).resolve().parent)
    return Path(base) / name


# ----------------------------------------------------------------- tray icon

_tray_icon = None
CURRENT_APP = None


def hide_to_tray(root: tk.Tk) -> None:
    """Closing the window keeps the app running in the system tray."""
    global _tray_icon
    try:
        import pystray
        from PIL import Image
    except Exception:  # noqa: BLE001
        root.destroy()          # no tray available - close normally
        return

    root.withdraw()

    # while hidden, act like an agent: keep watching Downloads in the background
    app = CURRENT_APP
    if app is not None and not getattr(app, "watching", False):
        try:
            app.watch_var.set(True)
            app.toggle_watch()
        except Exception:  # noqa: BLE001
            pass

    if _tray_icon is not None:
        return
    try:
        image = Image.open(_asset("icon.ico"))
        menu = pystray.Menu(
            pystray.MenuItem("Open CyberSentinel", lambda icon, item: root.after(0, root.deiconify), default=True),
            pystray.MenuItem("Quit", lambda icon, item: (icon.stop(), root.after(0, root.destroy))),
        )
        _tray_icon = pystray.Icon("CyberSentinel", image, "CyberSentinel is running in the background", menu)
        _tray_icon.run_detached()
    except Exception:  # noqa: BLE001
        root.deiconify()



def run_app() -> None:
    """Build the login window and start the Tk main loop."""
    root = tk.Tk()
    root.title("CyberSentinel")
    root.geometry("1120x720")
    root.configure(bg=BG)
    root.protocol("WM_DELETE_WINDOW", lambda: hide_to_tray(root))
    try:
        icon = _asset("icon.ico")
        if icon.exists():
            root.iconbitmap(str(icon))
    except Exception:  # noqa: BLE001
        pass

    config = load_config()
    lang = config.get("language", "en")

    frame = tk.Frame(root, bg=BG)
    frame.pack(fill="both", expand=True)

    tk.Label(frame, text="CyberSentinel", font=("Segoe UI", 28, "bold"), fg=CYAN, bg=BG).pack(pady=(110, 4))
    tk.Label(frame, text=tr(lang, "login.title"), font=("Segoe UI", 14, "bold"), fg=INK, bg=BG).pack()
    tk.Label(frame, text=tr(lang, "login.sub"), fg=MUTED, bg=BG).pack(pady=(4, 18))

    email_var = tk.StringVar(value=config.get("email", ""))
    tk.Label(frame, text=tr(lang, "login.email"), fg=MUTED, bg=BG).pack()
    tk.Entry(frame, textvariable=email_var, width=40, bg=PANEL, fg=INK, insertbackground=INK,
             bd=0).pack(pady=6, ipady=6)

    mobile_var = tk.StringVar(value=config.get("phone", ""))
    tk.Label(frame, text="Mobile number (for notifications)", fg=MUTED, bg=BG).pack()
    tk.Entry(frame, textvariable=mobile_var, width=40, bg=PANEL, fg=INK, insertbackground=INK,
             bd=0).pack(pady=6, ipady=6)

    backup_var = tk.StringVar(value=config.get("backup_email", ""))
    tk.Label(frame, text="Backup email (optional)", fg=MUTED, bg=BG).pack()
    tk.Entry(frame, textvariable=backup_var, width=40, bg=PANEL, fg=INK, insertbackground=INK,
             bd=0).pack(pady=6, ipady=6)

    lang_var = tk.StringVar(value=lang)
    lang_row = tk.Frame(frame, bg=BG)
    lang_row.pack(pady=6)
    tk.Label(lang_row, text=tr(lang, "login.language") + ":", fg=MUTED, bg=BG).pack(side="left")
    tk.OptionMenu(lang_row, lang_var, *[code for code, _ in LANGUAGES]).pack(side="left", padx=6)

    def go() -> None:
        config["email"] = email_var.get().strip()
        config["language"] = lang_var.get()
        save_config(config)
        frame.destroy()
        App(root)

    def create_account() -> None:
        email = email_var.get().strip()
        backup = backup_var.get().strip()
        number = mobile_var.get().strip()
        if not email:
            messagebox.showwarning("CyberSentinel", "Enter your email first.")
            return

        address = config.get("email", "").strip() or email
        password = config.get("smtp_password", "").strip()
        if not password:
            messagebox.showinfo(
                "CyberSentinel",
                "To receive the OTP by email, add your Gmail address and app password in "
                "Settings first (Settings -> Gmail app password).",
            )
            return

        code = str(random.randint(100000, 999999))
        subject = "CyberSentinel OTP"
        body = f"Your CyberSentinel code is {code}. It expires in 10 minutes."
        sent = send_email_smtp(address, password, email, subject, body)
        if backup:
            send_email_smtp(address, password, backup, subject, body)   # backup copy
        if not sent:
            messagebox.showerror("CyberSentinel", "Could not send the OTP email. Check the Gmail app password.")
            return
        messagebox.showinfo("CyberSentinel", "OTP sent to " + email + ((" and " + backup) if backup else ""))
        entered = simpledialog.askstring("CyberSentinel", "Enter the 6-digit OTP from your email:")
        if entered != code:
            messagebox.showerror("CyberSentinel", "Wrong OTP.")
            return
        messagebox.showinfo("CyberSentinel", "Email verified.")
        config["phone"] = number
        config["backup_email"] = backup
        go()

    tk.Button(frame, text="Create an account", command=create_account, bg=CYAN, fg="#04121a",
              font=FONT_B, bd=0, padx=16, pady=6).pack(pady=(10, 4))
    tk.Button(frame, text="I already have an account", command=go, bg=PANEL, fg=INK, bd=0,
              padx=16, pady=6).pack()
    tk.Button(frame, text=tr(lang, "login.skip"), command=go, bg=BG, fg=MUTED, bd=0,
              padx=12, pady=4).pack(pady=(8, 0))

    root.mainloop()


def main() -> None:
    """Keep the app alive: if it crashes, log the error and start again."""
    log = Path.home() / ".cybersentinel-error.log"
    while True:
        try:
            run_app()
            return                      # closed normally by the user
        except Exception as exc:        # noqa: BLE001
            try:
                with log.open("a") as handle:
                    handle.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {type(exc).__name__}: {exc}\n")
            except OSError:
                pass
            time.sleep(3)               # restart after a short pause


if __name__ == "__main__":
    main()
