# CyberSentinel desktop collector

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
