#!/usr/bin/env python3
"""
CyberSentinel desktop extras — the things a web page cannot do.

A browser page is sandboxed: it cannot read your mailbox, your browser's
history, or start itself with Windows. An installed program can.

  * scan_email()            - read the last N Gmail messages over IMAP and look
                              at attachment names for dangerous types
  * scan_browser_downloads()- read Chrome/Edge's own download list
  * set_autostart()         - start with Windows (registry, current user)

Everything is read-only. Nothing is uploaded.
"""

from __future__ import annotations

import email
import imaplib
import os
import shutil
import sqlite3
import sys
import tempfile
from email.header import decode_header
from pathlib import Path

DANGEROUS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".jar", ".lnk", ".reg",
}


def suspicious_name(name: str) -> str:
    """Return why a file name looks dangerous, or '' if it looks fine."""
    low = name.lower()
    parts = low.split(".")
    if len(parts) < 2:
        return ""
    ext = "." + parts[-1]
    if ext not in DANGEROUS:
        return ""
    if len(parts) >= 3 and f".{parts[-2]}" not in DANGEROUS:
        return f"double extension ({parts[-2]}.{parts[-1]})"
    return f"dangerous type {ext}"


def _decode(value) -> str:
    if not value:
        return ""
    try:
        parts = decode_header(value)
        return "".join(
            chunk.decode(enc or "utf-8", errors="ignore") if isinstance(chunk, bytes) else chunk
            for chunk, enc in parts
        )
    except Exception:  # noqa: BLE001
        return str(value)


def scan_email(address: str, app_password: str, limit: int = 25) -> list[dict]:
    """Look at the newest `limit` Gmail messages for dangerous attachments."""
    findings: list[dict] = []
    mail = imaplib.IMAP4_SSL("imap.gmail.com", 993)
    mail.login(address, app_password)
    try:
        mail.select("INBOX", readonly=True)
        status, data = mail.search(None, "ALL")
        if status != "OK":
            return findings
        ids = data[0].split()[-limit:]
        for num in reversed(ids):
            status, raw = mail.fetch(num, "(RFC822)")
            if status != "OK" or not raw or not raw[0]:
                continue
            message = email.message_from_bytes(raw[0][1])
            subject = _decode(message.get("Subject"))
            sender = _decode(message.get("From"))
            for part in message.walk():
                filename = part.get_filename()
                if not filename:
                    continue
                filename = _decode(filename)
                reason = suspicious_name(filename)
                if reason:
                    findings.append(
                        {"subject": subject, "from": sender, "attachment": filename, "reason": reason}
                    )
    finally:
        try:
            mail.logout()
        except Exception:  # noqa: BLE001
            pass
    return findings


def _history_paths() -> list[Path]:
    base = os.environ.get("LOCALAPPDATA", "")
    if not base:
        return []
    return [
        Path(base) / "Google" / "Chrome" / "User Data" / "Default" / "History",
        Path(base) / "Microsoft" / "Edge" / "User Data" / "Default" / "History",
    ]


def scan_browser_downloads() -> list[dict]:
    """Chrome/Edge download list -> rows with a dangerous file extension."""
    findings: list[dict] = []
    for source in _history_paths():
        if not source.exists():
            continue
        tmp = Path(tempfile.gettempdir()) / "cybersentinel-history-copy.sqlite"
        try:
            shutil.copy2(source, tmp)          # the browser locks the original
            connection = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
            rows = connection.execute(
                "SELECT target_path, total_bytes FROM downloads ORDER BY start_time DESC LIMIT 300"
            ).fetchall()
            connection.close()
        except Exception:  # noqa: BLE001
            continue
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass

        for target, size in rows:
            name = Path(str(target)).name
            reason = suspicious_name(name)
            if reason:
                findings.append({"browser": source.parts[-4], "file": name, "path": target,
                                 "bytes": size, "reason": reason})
    return findings


def set_autostart(enable: bool) -> bool:
    """Start with Windows for the current user (registry Run key)."""
    try:
        import winreg
    except ImportError:
        return False
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
            if enable:
                command = f'"{sys.executable}" "{Path(sys.argv[0]).resolve()}"'
                winreg.SetValueEx(key, "CyberSentinel", 0, winreg.REG_SZ, command)
            else:
                try:
                    winreg.DeleteValue(key, "CyberSentinel")
                except FileNotFoundError:
                    pass
        return True
    except OSError:
        return False
