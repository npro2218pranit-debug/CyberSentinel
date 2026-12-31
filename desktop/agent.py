#!/usr/bin/env python3
"""
CyberSentinel desktop agent
===========================

Runs on YOUR computer and watches folders you choose. When a file appears or
changes it reads its metadata (name, extension, size, entropy, SHA-256), scores
it with the same rules as the browser's Malware File Detection engine, and:

  * prints the alert (with its reasons) in the terminal
  * appends it to alerts.log
  * optionally moves a high-scoring file into a quarantine folder
  * writes malware-records.json that the CyberSentinel page can analyse

It NEVER opens, runs or uploads a file. It never touches the network.
Only folders you pass with --folder are looked at.

Usage
-----
    python agent.py --folder "C:\\Users\\HP\\Downloads"
    python agent.py --folder "C:\\Users\\HP\\Downloads" --watch
    python agent.py --folder "C:\\Users\\HP\\Downloads" --watch --quarantine
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import shutil
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

# ---- same lists as src/engines/malware.js ------------------------------------

EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".jar", ".lnk", ".reg",
}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam"}
LURE_WORDS = (
    "invoice", "urgent", "payment", "salary", "password", "bank", "refund",
    "bonus", "ticket", "receipt", "statement", "final",
)
KNOWN_BAD_HASHES = {
    "a3f5c1d9e2b47a6c8f0d1e2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d",
    "44d88612fea8a8f36de82e1278abb02f2e0c6b6a9d5e2c4b8a7f1e9d3c2b1a0f",
}

SAMPLE_LIMIT = 256 * 1024
HASH_LIMIT = 5 * 1024 * 1024
QUARANTINE_FROM_SCORE = 50      # high or critical


# ---- metadata ----------------------------------------------------------------

def entropy_of(path: Path) -> float:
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


def double_extension(name: str) -> str | None:
    parts = name.lower().split(".")
    if len(parts) < 3:
        return None
    if f".{parts[-1]}" not in EXECUTABLE_EXTENSIONS:
        return None
    for earlier in parts[1:-1]:
        if earlier and f".{earlier}" not in EXECUTABLE_EXTENSIONS:
            return f".{earlier}"
    return None


# ---- the rules (same numbers as the browser engine) --------------------------

def score_file(path: Path) -> dict | None:
    """Return {score, severity, reasons} for a file, or None if it looks fine."""
    try:
        size = path.stat().st_size
    except OSError:
        return None

    name = path.name
    extension = path.suffix.lower()
    reasons: list[str] = []
    score = 0

    if extension in EXECUTABLE_EXTENSIONS:
        score += 40
        reasons.append(f"'{extension}' is an executable type - opening it can run code.")
    hidden_ext = double_extension(name)
    if hidden_ext:
        score += 35
        reasons.append(f"The name hides two extensions ('{hidden_ext}' then '{extension}').")
    has_macro = extension in MACRO_EXTENSIONS
    if has_macro:
        score += 30
        reasons.append("The document is macro-enabled.")

    entropy = entropy_of(path)
    if entropy >= 7.8:
        score += 35
        reasons.append(f"Entropy {entropy} of 8 - the bytes look packed or encrypted.")
    elif entropy >= 7.2:
        score += 20
        reasons.append(f"Entropy {entropy} of 8 - slightly high.")

    digest = sha256_of(path)
    if digest and digest in KNOWN_BAD_HASHES:
        score += 60
        reasons.append("The SHA-256 hash is on the local block list.")

    lowered = name.lower()
    lures = [w for w in LURE_WORDS if w in lowered]
    if lures and (extension in EXECUTABLE_EXTENSIONS or has_macro):
        score += 10
        reasons.append(f"Tempting word in the name: {', '.join(lures)}.")

    if name.startswith("."):
        score += 5
        reasons.append("Hidden file.")
    if extension == ".lnk":
        score += 20
        reasons.append("A .lnk shortcut can run a program.")

    if not reasons:
        return None

    score = min(score, 100)
    severity = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    return {
        "filename": name,
        "extension": extension,
        "size_bytes": size,
        "entropy": entropy,
        "has_macro": has_macro,
        "hidden": name.startswith("."),
        "sha256": digest,
        "score": score,
        "severity": severity,
        "reasons": reasons,
    }


# ---- running -----------------------------------------------------------------

def scan(folder: Path, quarantine: Path | None, seen: dict) -> list[dict]:
    findings: list[dict] = []
    for path in folder.rglob("*"):
        try:
            if not path.is_file():
                continue
            mtime = path.stat().st_mtime
        except OSError:
            continue

        if seen.get(str(path)) == mtime:
            continue          # unchanged since the last pass
        seen[str(path)] = mtime

        result = score_file(path)
        if not result:
            continue

        findings.append(result)
        stamp = datetime.now().strftime("%H:%M:%S")
        print(f"[{stamp}] {result['severity'].upper():8} {result['score']:3}/100  {path}")
        for reason in result["reasons"]:
            print(f"           - {reason}")

        if quarantine and result["score"] >= QUARANTINE_FROM_SCORE:
            try:
                quarantine.mkdir(parents=True, exist_ok=True)
                target = quarantine / f"{int(time.time())}-{path.name}"
                shutil.move(str(path), str(target))
                print(f"           -> moved to quarantine: {target}")
            except OSError as exc:
                print(f"           ! could not quarantine: {exc}")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberSentinel desktop agent")
    parser.add_argument("--folder", action="append", required=True, help="folder to watch (repeatable)")
    parser.add_argument("--watch", action="store_true", help="keep running and re-check every --interval seconds")
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--quarantine", action="store_true", help="move high-scoring files to ./quarantine")
    parser.add_argument("--out", default="agent-out", help="where to write records + alerts.log")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    quarantine = (out / "quarantine") if args.quarantine else None
    seen: dict = {}
    all_findings: list[dict] = []

    print("CyberSentinel agent - metadata only, nothing is opened or uploaded.")
    print("Watching:", ", ".join(args.folder))
    print("Press Ctrl+C to stop.\n")

    try:
        while True:
            for folder_arg in args.folder:
                folder = Path(folder_arg).expanduser()
                if not folder.is_dir():
                    print(f"! not a folder: {folder}")
                    continue
                all_findings.extend(scan(folder, quarantine, seen))

            (out / "malware-records.json").write_text(json.dumps({"files": all_findings}, indent=1))
            if all_findings:
                with (out / "alerts.log").open("a") as handle:
                    for item in all_findings:
                        handle.write(f"{datetime.now().isoformat(timespec='seconds')} {item['severity']} {item['score']} {item['filename']}\n")
            if not args.watch:
                break
            time.sleep(max(5, args.interval))
    except KeyboardInterrupt:
        print("\nstopped.")

    print(f"\nwrote {out / 'malware-records.json'} ({len(all_findings)} records)")
    print("Open CyberSentinel -> Analyze logs -> Malware File Detection -> Load .json file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
