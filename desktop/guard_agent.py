#!/usr/bin/env python3
"""
CyberSentinel guard agent — runs the checks on a schedule, quietly.

It is the "always on" helper behind the desktop app: every N minutes it
repeats the whole scan (file metadata, data-breach check, browser downloads)
and prints a one-line summary. On Windows it also pops a notification when a
critical file is found.

    python guard_agent.py --folder "C:\\Users\\HP\\Downloads" --interval 300

It reads metadata only, never runs or uploads a file, and only looks at the
folders you pass with --folder. Ctrl+C stops it.
"""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path

import agent as scanner
import extras


def scan_folder(folder: Path) -> list[dict]:
    hits: list[dict] = []
    for path in folder.rglob("*"):
        try:
            if not path.is_file():
                continue
            result = scanner.score_file(path)
        except OSError:
            continue
        if result:
            result["path"] = str(path)
            hits.append(result)
    return hits


def run_once(folders: list[Path]) -> dict:
    files: list[dict] = []
    breach: list[dict] = []
    for folder in folders:
        files.extend(scan_folder(folder))
        breach.extend(extras.scan_data_breach(folder))

    return {
        "time": datetime.now().isoformat(timespec="seconds"),
        "files": files,
        "breach": breach,
        "downloads": extras.scan_browser_downloads(),
        "critical": sum(1 for f in files if f["severity"] == "critical"),
    }


def notify(message: str) -> None:
    """A quick Windows popup, if we are on Windows."""
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, message, "CyberSentinel guard", 0x40)
    except Exception:  # noqa: BLE001
        print("!! " + message)


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberSentinel guard agent")
    parser.add_argument("--folder", action="append", required=True)
    parser.add_argument("--interval", type=int, default=300, help="seconds between scans")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--out", default="guard-out")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    folders = [Path(f).expanduser() for f in args.folder if Path(f).expanduser().is_dir()]

    print("CyberSentinel guard agent — metadata only, nothing is uploaded.")
    print("Watching:", ", ".join(str(f) for f in folders), f"· every {args.interval}s")

    try:
        while True:
            report = run_once(folders)
            (out / "guard-report.json").write_text(json.dumps(report, indent=1))

            line = (
                f"[{report['time']}] files: {len(report['files'])} "
                f"(critical {report['critical']}) · breach risks: {len(report['breach'])} "
                f"· downloads: {len(report['downloads'])}"
            )
            print(line)
            with (out / "alerts.log").open("a") as handle:
                handle.write(line + "\n")
                for item in report["files"]:
                    handle.write(f"  {item['severity']} {item['score']} {item['path']}\n")

            if report["critical"]:
                names = ", ".join(Path(f["path"]).name for f in report["files"] if f["severity"] == "critical")
                notify(f"{report['critical']} critical file(s): {names[:180]}")

            if args.once:
                break
            time.sleep(max(30, args.interval))
    except KeyboardInterrupt:
        print("\nstopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
