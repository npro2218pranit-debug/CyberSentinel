#!/usr/bin/env python3
"""
CyberSentinel desktop collector
================================

A small helper you run on your own computer. It reads REAL data from this
machine and writes JSON files in the shape the CyberSentinel dashboard
understands, so you can load them in "Analyze logs" and see real alerts
instead of the demo ones.

What it reads (only what you point it at):

  * a folder you choose  -> file metadata only: name, extension, size,
                             entropy, SHA-256. It NEVER opens, runs or uploads
                             a file, and it does not read file contents beyond
                             a sample for the entropy / hash.
  * a login log (Linux / macOS: /var/log/auth.log or /var/log/secure)
                          -> failed and successful logins as password records.

What it does NOT do: it never scans the network, never touches other users'
accounts, never changes or deletes anything, and never sends data anywhere.
Everything stays on this computer.

Usage
-----
    python collector.py --folder "C:\\Users\\HP\\Downloads" --out cybervigil-out
    python collector.py --folder ~/Downloads --auth-log /var/log/auth.log --out out

It writes:
    <out>/malware-records.json   -> load in Analyze logs, module "Malware File Detection"
    <out>/password-records.json  -> load in Analyze logs, module "Password Attack Detection"
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

# Same lists the browser app uses (src/engines/malware.js)
EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".jar", ".lnk", ".reg",
}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam"}
LURE_WORDS = (
    "invoice", "urgent", "payment", "salary", "password", "bank", "refund",
    "bonus", "ticket", "receipt", "statement", "final",
)

MAX_FILES = 2000          # stop after this many files
HASH_LIMIT = 5 * 1024 * 1024   # only hash files up to 5 MB
SAMPLE_LIMIT = 256 * 1024      # entropy is measured on the first 256 KB


def entropy_of(path: Path) -> float:
    """Shannon entropy of the first 256 KB, 0-8 (8 = fully random)."""
    try:
        with path.open("rb") as handle:
            data = handle.read(SAMPLE_LIMIT)
    except OSError:
        return 0.0
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((n / total) * math.log2(n / total) for n in counts.values()), 2)


def sha256_of(path: Path) -> str | None:
    try:
        if path.stat().st_size > HASH_LIMIT:
            return None
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def looks_hidden(path: Path) -> bool:
    name = path.name
    if name.startswith("."):
        return True
    try:  # Windows hidden attribute
        import ctypes
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
        return attrs != -1 and bool(attrs & 0x2)
    except Exception:
        return False


def file_record(path: Path) -> dict:
    stat = path.stat()
    extension = path.suffix.lower()
    record = {
        "filename": path.name,
        "extension": extension,
        "size_bytes": stat.st_size,
        "entropy": entropy_of(path),
        "has_macro": extension in MACRO_EXTENSIONS,
        "hidden": looks_hidden(path),
        "sha256": sha256_of(path),
    }
    return record


def scan_folder(folder: Path) -> list[dict]:
    records: list[dict] = []
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for name in files:
            path = Path(root) / name
            try:
                if not path.is_file():
                    continue
                records.append(file_record(path))
            except OSError:
                continue
            if len(records) >= MAX_FILES:
                print(f"  (stopped at {MAX_FILES} files)")
                return records
    return records


# --------------------------------------------------------------------- logins

AUTH_TS = re.compile(r"(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)")
AUTH_USER = re.compile(r"for (?:invalid user )?(?P<user>[\w.-]+)")
AUTH_IP = re.compile(r"from (?P<ip>[\d.:a-fA-F]+)")
AUTH_OK = re.compile(r"Accepted (?:password|publickey) for (?P<user>[\w.-]+) from (?P<ip>[\d.:a-fA-F]+)")


def parse_auth_log(path: Path) -> list[dict]:
    """Failed / successful logins from a Linux or macOS auth log."""
    events: list[dict] = []
    year = datetime.now().year
    try:
        lines = path.read_text(errors="ignore").splitlines()
    except OSError as exc:
        print(f"  ! could not read {path}: {exc}")
        return events

    for line in lines:
        ok = AUTH_OK.search(line)
        failed = ("Failed password" in line or "authentication failure" in line) and not ok
        if not ok and not failed:
            continue

        stamp = AUTH_TS.search(line)
        if not stamp:
            continue
        try:
            when = datetime.strptime(f"{year} {stamp.group('ts')}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue

        if ok:
            user, ip, success = ok.group("user"), ok.group("ip"), True
        else:
            user_match = AUTH_USER.search(line)
            ip_match = AUTH_IP.search(line)
            user = user_match.group("user") if user_match else "unknown"
            ip = ip_match.group("ip") if ip_match else "unknown"
            success = False

        events.append(
            {
                "timestamp": when.isoformat(timespec="seconds"),
                "account": user,
                "source_ip": ip,
                "success": success,
            }
        )

    return events


# ------------------------------------------------------------------------ cli

def main() -> int:
    parser = argparse.ArgumentParser(description="CyberSentinel desktop collector")
    parser.add_argument("--folder", help="folder to scan (file metadata only)")
    parser.add_argument("--auth-log", help="login log to read (auth.log / secure)")
    parser.add_argument("--out", default="cybersentinel-out", help="output folder")
    args = parser.parse_args()

    if not args.folder and not args.auth_log:
        parser.print_help()
        print("\nGive at least one of --folder or --auth-log.")
        return 2

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    if args.folder:
        folder = Path(args.folder).expanduser()
        if not folder.is_dir():
            print(f"! folder not found: {folder}")
            return 1
        print(f"Scanning {folder} (metadata only, nothing is opened or uploaded)...")
        files = scan_folder(folder)
        target = out / "malware-records.json"
        target.write_text(json.dumps({"files": files}, indent=1))
        print(f"  wrote {target}  ({len(files)} file records)")

    if args.auth_log:
        log = Path(args.auth_log).expanduser()
        events = parse_auth_log(log)
        target = out / "password-records.json"
        target.write_text(json.dumps({"events": events}, indent=1))
        print(f"  wrote {target}  ({len(events)} login records)")

    print("\nNow open CyberSentinel -> Analyze logs -> pick the module -> Load the .json file.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
