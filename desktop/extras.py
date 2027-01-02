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
import re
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
        # Python 3.12+ wants a string charset here, older versions accept None
        try:
            status, data = mail.search("UTF-8", "ALL")
        except TypeError:
            status, data = mail.search(None, "ALL")
        if status != "OK" or not data or not data[0]:
            return findings
        ids = data[0].split()[-limit:]
        for num in reversed(ids):
            status, raw = mail.fetch(num, "(RFC822)")
            if status != "OK" or not raw or not isinstance(raw[0], tuple) or len(raw[0]) < 2:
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


# ------------------------------------------------------------- data breach

CREDENTIAL_FILES = {
    "passwords.txt", "password.txt", "passwords.csv", "credentials.json",
    "credentials.txt", "secrets.txt", "id_rsa", "id_ed25519", ".env",
    "secrets.json", "wallet.dat", "cookies.sqlite",
}
CREDENTIAL_EXTENSIONS = {".pem", ".key", ".p12", ".pfx", ".kdbx"}
SECRET_PATTERNS = [
    ("private key", re.compile(r"-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----")),
    ("password in a file", re.compile(r"(?i)password\s*[:=]\s*\S{4,}")),
    ("API key", re.compile(r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{12,}")),
    ("AWS key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]


def scan_data_breach(folder: Path, limit: int = 400) -> list[dict]:
    """Look for files that could leak data: credential files and secrets in text."""
    findings: list[dict] = []
    checked = 0
    for path in folder.rglob("*"):
        try:
            if not path.is_file():
                continue
        except OSError:
            continue

        name = path.name.lower()
        if name in CREDENTIAL_FILES or path.suffix.lower() in CREDENTIAL_EXTENSIONS:
            findings.append({"file": str(path), "reason": f"credential-type file ({path.suffix or name})"})
            continue

        try:
            if checked >= limit or path.stat().st_size > 200 * 1024:
                continue
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        checked += 1
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                findings.append({"file": str(path), "reason": f"{label} found inside"})
                break
    return findings


def detect_bulk_copy(folder: Path, window_minutes: int = 10, threshold: int = 200) -> int:
    """Count files changed in the last few minutes - a bulk copy looks like this."""
    import time as _time

    cutoff = _time.time() - window_minutes * 60
    recent = 0
    for path in folder.rglob("*"):
        try:
            if path.is_file() and path.stat().st_mtime >= cutoff:
                recent += 1
        except OSError:
            continue
    return recent if recent >= threshold else 0


# ------------------------------------------------------- send an alert email

def send_email_smtp(address: str, app_password: str, to: str, subject: str, body: str) -> bool:
    """Send one email through Gmail's SMTP with an app password."""
    import smtplib
    from email.mime.text import MIMEText

    message = MIMEText(body)
    message["Subject"] = subject
    message["From"] = address
    message["To"] = to
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as server:
            server.login(address, app_password)
            server.sendmail(address, [to], message.as_string())
        return True
    except Exception:  # noqa: BLE001
        return False


# ------------------------------------------------------ fraud email check

FRAUD_WORDS = (
    "lottery", "winner", "prize", "urgent", "verify your account", "account suspended",
    "kyc", "click here", "limited time", "act now", "bank account", "otp", "refund",
    "claim", "congratulations", "free gift", "bitcoin", "crypto", "investment",
    "loan approved", "work from home", "password expired", "unusual login",
)


def _plain_text(message) -> str:
    """First ~2000 characters of the text parts of a message."""
    chunks: list[str] = []
    for part in message.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                payload = part.get_payload(decode=True) or b""
                chunks.append(payload.decode(errors="ignore"))
            except Exception:  # noqa: BLE001
                continue
        if sum(len(c) for c in chunks) > 2000:
            break
    return " ".join(chunks)[:2000].lower()


def scan_email_fraud(address: str, app_password: str, limit: int = 25) -> list[dict]:
    """Look for scam / fraud wording in the newest emails."""
    findings: list[dict] = []
    mail = imaplib.IMAP4_SSL("imap.gmail.com", 993)
    mail.login(address, app_password)
    try:
        mail.select("INBOX", readonly=True)
        try:
            status, data = mail.search("UTF-8", "ALL")
        except TypeError:
            status, data = mail.search(None, "ALL")
        if status != "OK" or not data or not data[0]:
            return findings
        ids = data[0].split()[-limit:]
        for num in reversed(ids):
            status, raw = mail.fetch(num, "(RFC822)")
            if status != "OK" or not raw or not isinstance(raw[0], tuple) or len(raw[0]) < 2:
                continue
            message = email.message_from_bytes(raw[0][1])
            subject = _decode(message.get("Subject"))
            sender = _decode(message.get("From"))
            text = (subject + " " + _plain_text(message)).lower()
            hits = [word for word in FRAUD_WORDS if word in text]
            if hits:
                findings.append({
                    "subject": subject, "from": sender,
                    "reason": "fraud words: " + ", ".join(hits[:4]),
                })
    finally:
        try:
            mail.logout()
        except Exception:  # noqa: BLE001
            pass
    return findings


# ------------------------------------------------------------------ SMS OTP

def send_sms(number: str, message: str, api_key: str) -> bool:
    """Send an SMS through Fast2SMS (needs the user's own API key)."""
    import json as _json
    import urllib.request

    digits = "".join(ch for ch in str(number) if ch.isdigit())[-10:]
    if len(digits) != 10 or not api_key:
        return False
    payload = _json.dumps({"route": "q", "message": message, "numbers": digits, "flash": "0"}).encode()
    request = urllib.request.Request(
        "https://www.fast2sms.com/dev/bulkV2",
        data=payload,
        headers={"authorization": api_key, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = _json.loads(response.read().decode())
        return bool(data.get("return"))
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------- password attack check

FAILED_LOGIN_PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?(?P<user>[\w.-]+) from (?P<ip>[\d.:a-fA-F]+)"),
    re.compile(r"authentication failure; .*?rhost=(?P<ip>[\d.:a-fA-F]+).*?user=(?P<user>[\w.-]+)"),
]


def _failed_logins_from_text(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for line in text.splitlines():
        for pattern in FAILED_LOGIN_PATTERNS:
            match = pattern.search(line)
            if match:
                found.append((match.group("user"), match.group("ip")))
                break
    return found


def scan_failed_logins() -> list[dict]:
    """Look for brute-force patterns in the login logs this computer keeps."""
    import subprocess
    import sys

    pairs: list[tuple[str, str]] = []
    source = ""

    for candidate in ("/var/log/auth.log", "/var/log/secure"):
        path = Path(candidate)
        try:
            if path.exists():
                pairs.extend(_failed_logins_from_text(path.read_text(errors="ignore")))
                source = candidate
        except OSError:
            continue

    if not pairs and sys.platform == "win32":
        try:
            done = subprocess.run(
                ["wevtutil", "qe", "Security", "/q:*[System[EventID=4625]]", "/c:200", "/f:text"],
                capture_output=True, text=True, timeout=30)
            text = done.stdout or ""
            user = ip = ""
            for line in text.splitlines():
                low = line.lower()
                if "account name:" in low:
                    user = line.split(":", 1)[-1].strip()
                elif "source network address:" in low:
                    ip = line.split(":", 1)[-1].strip()
                    if user and ip:
                        pairs.append((user, ip))
                        user = ip = ""
            source = "Windows Security log (4625)"
        except Exception:  # noqa: BLE001
            pass

    if not pairs:
        return []

    counts: dict[tuple[str, str], int] = {}
    for user, ip in pairs:
        counts[(user, ip)] = counts.get((user, ip), 0) + 1

    findings = []
    for (user, ip), count in sorted(counts.items(), key=lambda item: -item[1]):
        if count >= 5:
            findings.append({
                "account": user, "ip": ip, "count": count,
                "reason": f"{count} failed logins for '{user}' from {ip}",
                "source": source,
            })
    return findings


# ------------------------------------------------------- installed programs

APP_KEYWORDS = ("crack", "keygen", "hack", "cheat", "torrent", "mod menu", "aimbot", "bypass")


def list_installed_apps() -> list[dict]:
    """Programs installed for this user (Windows registry), name + publisher."""
    apps: list[dict] = []
    try:
        import winreg
    except ImportError:
        return apps

    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, path in roots:
        try:
            key = winreg.OpenKey(hive, path)
        except OSError:
            continue
        with key:
            index = 0
            while True:
                try:
                    sub = winreg.EnumKey(key, index)
                    index += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(key, sub) as item:
                        def value(name: str) -> str:
                            try:
                                return str(winreg.QueryValueEx(item, name)[0])
                            except OSError:
                                return ""
                        name = value("DisplayName")
                        if not name:
                            continue
                        apps.append({
                            "name": name,
                            "publisher": value("Publisher"),
                            "version": value("DisplayVersion"),
                            "installed": value("InstallDate"),
                            "location": value("InstallLocation"),
                        })
                except OSError:
                    continue
    return apps


def check_installed_apps(apps: list[dict]) -> list[dict]:
    """Flag apps with suspicious names or no publisher."""
    flags: list[dict] = []
    for app in apps:
        name = app["name"].lower()
        hits = [word for word in APP_KEYWORDS if word in name]
        if hits:
            flags.append({"name": app["name"], "reason": "suspicious name: " + ", ".join(hits)})
        elif not app.get("publisher"):
            flags.append({"name": app["name"], "reason": "no publisher listed"})
    return flags


# ------------------------------------------------ one-pass email check (fast)

def scan_email_all(address: str, app_password: str, limit: int = 25) -> dict:
    """One IMAP login, one pass over the newest mails: attachments + fraud."""
    attachments: list[dict] = []
    fraud: list[dict] = []
    mail = imaplib.IMAP4_SSL("imap.gmail.com", 993)
    mail.login(address, app_password)
    try:
        mail.select("INBOX", readonly=True)
        try:
            status, data = mail.search("UTF-8", "ALL")
        except TypeError:
            status, data = mail.search(None, "ALL")
        if status != "OK" or not data or not data[0]:
            return {"attachments": attachments, "fraud": fraud}
        ids = data[0].split()[-limit:]
        for num in reversed(ids):
            status, raw = mail.fetch(num, "(RFC822)")
            if status != "OK" or not raw or not isinstance(raw[0], tuple) or len(raw[0]) < 2:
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
                    attachments.append({"subject": subject, "from": sender,
                                        "attachment": filename, "reason": reason})

            text = (subject + " " + _plain_text(message)).lower()
            hits = [word for word in FRAUD_WORDS if word in text]
            if hits:
                fraud.append({"subject": subject, "from": sender,
                              "reason": "fraud words: " + ", ".join(hits[:4])})
    finally:
        try:
            mail.logout()
        except Exception:  # noqa: BLE001
            pass
    return {"attachments": attachments, "fraud": fraud}


# ------------------------------------------------------- Windows Defender

def _mpcmdrun():
    import os
    for base in (os.environ.get("ProgramFiles", "C:/Program Files"),
                 os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)")):
        exe = Path(base) / "Windows Defender" / "MpCmdRun.exe"
        if exe.exists():
            return exe
    return None


def defender_status() -> dict:
    """Is Windows Defender on, is real-time protection on, when updated."""
    import json as _json
    import subprocess

    try:
        done = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Get-MpComputerStatus | ConvertTo-Json"],
            capture_output=True, text=True, timeout=60)
        data = _json.loads(done.stdout or "{}")
        return {
            "antivirus": bool(data.get("AntivirusEnabled")),
            "realtime": bool(data.get("RealTimeProtectionEnabled")),
            "updated": str(data.get("AntivirusSignatureLastUpdated", "")),
            "version": str(data.get("AntivirusSignatureVersion", "")),
        }
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}


def defender_scan(scan_type: int = 1, path: str = "") -> str:
    """Run Windows Defender: 1 = quick, 2 = full, 3 = a single file/folder."""
    import subprocess

    exe = _mpcmdrun()
    if not exe:
        return "Windows Defender (MpCmdRun.exe) was not found on this PC."
    args = [str(exe), "-Scan", "-ScanType", str(scan_type)]
    if scan_type == 3 and path:
        args += ["-File", path]
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=3600)
        return ((done.stdout or "") + (done.stderr or "")).strip()[-900:] or "Scan finished."
    except Exception as exc:  # noqa: BLE001
        return f"Defender scan failed: {exc}"


# ------------------------------------------------------------ link guard

SCAM_WORDS = ("login-verify", "secure-verify", "account-verify", "verify-account", "free-gift",
              "lottery", "prize", "claim-now", "kyc-update", "otp-verify", "update-kyc", "win-")
SCAM_TLDS = (".xyz", ".top", ".click", ".loan", ".work", ".gq", ".tk", ".ml", ".cf")
BRANDS = ("paypal", "google", "gmail", "amazon", "flipkart", "whatsapp", "instagram", "facebook",
          "microsoft", "sbi", "hdfc", "icici", "paytm", "phonepe", "irctc", "netflix")


def _looks_like_brand(domain: str) -> str:
    """Return the brand this domain imitates, or ''."""
    import re
    core = domain.split(".")[0].replace("-", "")
    for brand in BRANDS:
        if brand in core and core != brand:
            return brand
        if core != brand and len(core) == len(brand) and sum(a != b for a, b in zip(core, brand)) == 1:
            return brand
    if re.match(r"^(www\.)?[a-z]{2,}\.", domain) and any(w in domain for w in ("verify", "secure", "login", "update")):
        return "a brand"
    return ""


def check_link(url: str) -> dict:
    """Score a link: danger / suspicious / safe, with the reasons."""
    from urllib.parse import urlparse

    text = str(url or "").strip()
    if not text:
        return {"verdict": "safe", "score": 0, "reasons": []}
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlparse(text)
    except Exception:  # noqa: BLE001
        return {"verdict": "suspicious", "score": 50, "reasons": ["not a readable link"]}

    host = (parts.hostname or "").lower()
    reasons: list[str] = []
    score = 0

    if parts.scheme != "https":
        score += 25
        reasons.append("not https (the connection is not encrypted)")
    if host.replace(".", "").isdigit():
        score += 40
        reasons.append("the address is a bare IP number")
    if any(host.endswith(tld) for tld in SCAM_TLDS):
        score += 30
        reasons.append("unusual domain ending")
    for word in SCAM_WORDS:
        if word in text.lower():
            score += 30
            reasons.append(f"scam wording in the link: {word}")
            break
    brand = _looks_like_brand(host)
    if brand and host.split(".")[0] != brand:
        score += 45
        reasons.append(f"looks like it imitates {brand}")
    if host.count(".") > 3 or len(host) > 45:
        score += 15
        reasons.append("very long address")

    score = min(score, 100)
    verdict = "danger" if score >= 60 else "suspicious" if score >= 30 else "safe"
    return {"verdict": verdict, "score": score, "host": host, "reasons": reasons}
