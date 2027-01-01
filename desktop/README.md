# CyberSentinel desktop tools

Two small Python programs that read **real** data from your own computer:

| File | What it does |
|---|---|
| `collector.py` | one-off scan of a folder / auth log → JSON for the dashboard |
| `agent.py` | watches folders continuously, prints alerts, quarantines, writes the same JSON |
| `app.py` | the same scanner in a desktop window: pick a folder, Scan now, quarantine, Defender scan |
| `extras.py` | desktop-only extras: Gmail IMAP check, Chrome/Edge download history, start with Windows |

Both use the same rules and numbers as the browser engines.

## The desktop app

```bash
python app.py
```

A window with: folder picker, **Scan now**, a table of alerts (severity colour,
score, file, reason), **Quarantine selected** (moves the file to
`~/CyberSentinel-quarantine`), and **Defender scan** (runs Windows Defender's
`MpCmdRun.exe` on the selected file if it exists).

### Desktop-only extras (things a web page cannot do)

- **Check email (Gmail IMAP)** — reads the last 25 messages and lists attachment
  names that are dangerous types or double extensions (e.g. `invoice.pdf.exe`).
  Needs a Gmail **app password** (Google Account -> Security -> App passwords).
- **Browser downloads** — reads Chrome/Edge's own download list and flags files
  with dangerous extensions.
- **Data breach check** — scans a folder for credential-type files (passwords.txt,
  .env, id_rsa, .pem ...) and for secrets inside text files (password=, api_key=,
  private keys, AWS keys), and warns if 200+ files changed in 10 minutes (bulk copy).
- **Start with Windows** — adds the app to the current user's Run key.
- **Critical alert pop-up** — a warning box plus a beep when a critical file is found.

Make a single .exe (no Python needed on that PC):

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name CyberSentinel app.py
```

The GitHub workflow `.github/workflows/build-app.yml` builds that .exe on every
push that touches `desktop/` — download it from the Actions run's Artifacts.

## The agent (watching)

```bash
python agent.py --folder "C:\Users\HP\Downloads"                  # scan once
python agent.py --folder "C:\Users\HP\Downloads" --watch           # keep watching
python agent.py --folder "C:\Users\HP\Downloads" --watch --quarantine
```

- Reads metadata only (name, extension, size, entropy, SHA-256) — never opens, runs or uploads a file.
- Prints each alert with its score, severity and reasons; appends to `alerts.log`.
- `--quarantine` moves a High/Critical file into `agent-out/quarantine/` (it does not delete it).
- Writes `agent-out/malware-records.json` — load it in Analyze logs → Malware File Detection.

Not included yet: desktop pop-up notifications and SMS (SMS needs an API key from a service).

# The collector (one-off)

A small Python script that reads **real** data from your own computer and writes
JSON files that the CyberSentinel dashboard understands — so you can analyse
real records instead of the demo ones.

It is a helper, not the app. The dashboard itself stays a browser page.

## What it reads (only what you point it at)

| Flag | Reads | Produces |
|---|---|---|
| `--folder "C:\Users\You\Downloads"` | file **metadata only** — name, extension, size, entropy, SHA-256 | `malware-records.json` |
| `--auth-log /var/log/auth.log` | failed / successful logins from a Linux or macOS login log | `password-records.json` |

It never opens, runs or uploads a file (it reads the first 256 KB to measure
entropy and, for files under 5 MB, to compute the SHA-256). It never scans a
network, never changes or deletes anything, and never sends data anywhere.

## Run it

```bash
python collector.py --folder "C:\Users\HP\Downloads" --out out
python collector.py --auth-log /var/log/auth.log --out out      # Linux / macOS
```

(On Linux you may need `sudo` to read `auth.log`; on Windows, the login log is
in the Event Viewer and needs admin rights — that part is not implemented yet.)

## Load the result in the app

1. Open CyberSentinel → **Analyze logs**
2. Pick **Malware File Detection** (for `malware-records.json`) or
   **Password Attack Detection** (for `password-records.json`)
3. Press **Load .json file** and choose the file from `out/`

The same rules run on it as on the demo data — but now the records are real.

## What it does NOT do

- No Gmail / Google Drive — that needs Google sign-in (OAuth) and a server.
- No browser history or passwords — no program can read another app's data
  without special permission, and a web page never can.
- No live monitoring — it runs when you run it.
