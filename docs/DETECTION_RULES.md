# CyberSentinel detection rules

Every rule is written in plain JavaScript inside `src/engines/`. A rule produces a **finding**
with a score from 0 to 100 and a list of human-readable reasons.

**Severity bands (used everywhere):**

| Score | Severity |
|---|---|
| 0-24 | Low |
| 25-49 | Medium |
| 50-74 | High |
| 75-100 | Critical |

---

## 1. Network Threat Detection (`src/engines/network.js`)

Reads records shaped like:
`{ timestamp, src_ip, dst_ip, dst_port, protocol, direction, bytes_out, duration_seconds }`

| # | Rule | Score |
|---|---|---|
| 1 | Outbound connection to a risky port (21, 23, 135, 139, 445, 1433, 3389, 4444, 5555, 6667, 1337, 31337) | 45 + 4 per extra connection (max +20) + 10 if total ≥ 50 MB |
| 2 | A single outbound upload of 50 MB or more | 50 + 8 per extra upload (max +40) + size scaling |
| 3 | Fan-out: one source contacting 15+ distinct destinations within 10 minutes | 60 + 2 per destination above 15 (max +20) |
| 4 | Port sweep: 10+ distinct destination ports on one destination from one source | 55 + 2 per extra port (max +20) |
| 5 | Upload of 10 MB+ between 22:00 and 06:00 | 30 + 3 per extra connection (max +15) |

## 2. Malware File Detection (`src/engines/malware.js`)

Reads **metadata only**: `{ filename, extension, size_bytes, entropy, signed, has_macro, macro_apis, hidden, sha256 }`.
A file is **never opened, executed or uploaded**.

| # | Indicator | Score |
|---|---|---|
| 1 | Executable extension (`.exe .scr .bat .cmd .com .pif .ps1 .vbs .vbe .js .jse .wsf .wsh .hta .msi .jar .lnk .reg`) | +40 |
| 2 | Double extension, e.g. `invoice.pdf.exe` | +35 |
| 3 | Macro-enabled document (`.docm .xlsm .pptm .dotm .xlam`) or `has_macro: true` | +30 |
| 3a | Macro calls a risky function (`AutoOpen`, `Document_Open`, `Workbook_Open`, `Shell`, `CreateObject`) | +20 |
| 4 | Entropy ≥ 7.8 (out of 8) | +35 |
| 4a | Entropy ≥ 7.2 | +20 |
| 5 | Executable that is not digitally signed (`signed: false`) | +10 |
| 6 | SHA-256 hash on the local block list (2 demo hashes) | +60 |
| 7 | Lure word in the name (invoice, urgent, payment, salary, password, bank, refund, bonus, ticket, receipt, statement, final) together with an executable or macro | +10 |
| 8 | Hidden attribute (`hidden: true`) | +5 |
| 9 | `.lnk` shortcut file | +20 |

The total is capped at 100. A file with no indicator produces no finding.

## 3. Data Theft Detection (`src/engines/dataTheft.js`)

Reads: `{ timestamp, user, bytes, destination, destination_type, destination_trusted, channel, files_count }`

| # | Rule | Score |
|---|---|---|
| 1 | One transfer of 100 MB+ to an external, untrusted destination | 55 + 8 per extra transfer (max +30) + size scaling |
| 2 | 500 MB+ moved by one user in one day | 50 + size scaling (max +25) + 10 if any destination is untrusted external |
| 3 | 200+ files copied in one transfer | 45 + 5 per extra 50 files (max +25) + 10 if external |
| 4 | 50 MB+ copied to a USB / removable drive (`channel: "usb"`) | 50 + 5 per extra 50 MB (max +20) |
| 5 | 20 MB+ to an untrusted destination between 22:00 and 06:00 | 35 + 3 per extra 20 MB (max +20) |

Each alert shows the amount of data involved in its evidence (`bytes`, `largest_transfer_bytes`).

## 4. Password Attack Detection (`src/engines/passwordAttack.js`)

Reads: `{ timestamp, account, source_ip, success }`

| # | Rule | Score |
|---|---|---|
| 1 | 5+ failed logins for one account from one IP within 10 minutes (brute force) | 45 + 3 per extra failure (max +35) |
| 2 | 5+ different accounts failed from one IP within 15 minutes (password spraying) | 55 + 2 per extra account (max +25) |
| 3 | 10+ different source IPs failing on the same account (distributed attack) | 60 + 1 per extra IP (max +20) |
| 4 | A successful login right after 3+ failures from the same IP | 88 (critical) |

Alerts name the affected account, the source IP and the number of failed attempts.

## 5. Ransomware Activity Detection (`src/engines/ransomware.js`)

Reads: `{ timestamp, host, user, path, operation, extension_before, extension_after, entropy }`
`operation` is one of `create`, `modify`, `rename`, `delete`, `execute`.

| # | Rule | Score |
|---|---|---|
| 1 | 50+ file changes on one host inside one minute (encryption burst) | 60 + 0.4 per extra change (max +30) |
| 2 | 20+ files renamed to the same new extension within 5 minutes (e.g. `.locked`) | 75 + 0.3 per extra rename (max +20) |
| 3 | 10+ writes with entropy ≥ 7.2 (encrypted-looking data) | 55 + 0.5 per extra write (max +25) |
| 4 | Activity on a backup or shadow-copy path (`shadow`, `vssadmin`, `backup`, `wbadmin`, `restore`) | 92 (critical) |
| 5 | 30+ files deleted within 5 minutes | 65 + 0.5 per extra deletion (max +20) |

---

## 6. AI Threat Correlation Engine (`src/engines/correlation.js`)

Takes every finding from every module and builds one risk result.

```
module weight:  network 1.0 · malware 1.1 · data_theft 1.0 · password 0.9 · ransomware 1.2
weighted(alert)  = min(100, alert.score × module weight)
base             = the highest weighted score of each module, then the highest of those
breadth bonus    = 8 × (number of modules that alerted − 1), capped at 24
recurrence bonus = 5 if total alerts ≥ 5, else 0
risk score       = min(100, base + breadth bonus + recurrence bonus)
level            = low < 25 · medium < 50 · high < 75 · critical ≥ 75
```

The result also contains:

- `explanation[]` — sentences that state the strongest signal, the bonus reasons and the
  literal arithmetic, e.g. `Final risk score = 72 + 16 + 5 = 93 out of 100`.
- `recommendations[]` — the top next steps, taken from the modules that fired.
- `contributing_modules[]` — which module contributed, its best score and how many alerts.
- `breakdown{}` — `base_score`, `breadth_bonus`, `recurrence_bonus`, `alerts`, `events_analyzed`.
- `method` and `disclaimer` — always stating that this is a **rule-based risk indicator, not
  a trained model's probability**.

---

## 7. How to change a threshold

Every engine keeps its limits in a `THRESHOLDS` object at the top of its file, for example:

```js
export const THRESHOLDS = {
  largeOutboundBytes: 50 * 1024 * 1024,
  fanoutDestinations: 15,
  fanoutWindowMinutes: 10,
  ...
};
```

Change the number, run `npm test` (the tests describe the expected behaviour), then
`npm run build`. If a threshold changes the rule text shown in the UI, update the `RULES`
list in `src/components/ModulesView.jsx` as well so the dashboard never lies about its own
rules.
