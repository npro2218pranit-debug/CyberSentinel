# CyberSentinel architecture

CyberSentinel is a **single-page browser application**. There is no server, no Python and no
database server. The diagram is in [`architecture.svg`](architecture.svg).

## 1. The layers

```
        ┌──────────────────────────────────────────────────────────────┐
        │  Log records (JSON)                                           │
        │  • synthetic demo datasets generated in the browser           │
        │  • records the user pastes or loads from a .json file         │
        └───────────────────────────┬──────────────────────────────────┘
                                    │
        ┌───────────────────────────▼──────────────────────────────────┐
        │  Five detection engines  (src/engines/*.js)                   │
        │  network · malware · data_theft · password · ransomware       │
        │  every engine: records[]  →  findings[]                       │
        │  each finding = title, summary, score, severity, reasons[],   │
        │                 evidence{}, entity, recommendation            │
        └───────────────────────────┬──────────────────────────────────┘
                                    │
        ┌───────────────────────────▼──────────────────────────────────┐
        │  AI Threat Correlation Engine  (src/engines/correlation.js)   │
        │  combines all findings → 0-100 risk score, level,             │
        │  explanation[], recommendations[], breakdown{}                │
        └───────────────────────────┬──────────────────────────────────┘
                                    │
        ┌───────────────────────────▼──────────────────────────────────┐
        │  Store  (src/lib/store.js)  →  localStorage                   │
        │  alerts[], runs[];  buildDashboard() computes what the UI needs│
        └───────────────────────────┬──────────────────────────────────┘
                                    │
        ┌───────────────────────────▼──────────────────────────────────┐
        │  React dashboard  (src/components/*)                          │
        │  risk gauge · stat cards · severity bar · module cards ·      │
        │  alert list + detail · reports · analyse-logs view            │
        └───────────────────────────────────────────────────────────────┘
```

## 2. Data flow for one analysis

1. The user clicks **Run demo scan** (or presses **Analyse records** in the Analyze tab).
2. `store.analyze(moduleId, payload, source)` runs:
   - `demo`: `buildDemoDatasets()` builds synthetic logs, then `runAll()` runs all five engines.
   - a single module: `runEngine(moduleId, payload)` runs that engine on the user's records.
3. Each engine returns **findings** — plain objects, each with the reasons, the evidence and a
   recommendation. Every engine is a pure function, which is why the unit tests are simple.
4. `correlate(findings, eventsAnalyzed)` produces the risk object.
5. The run and its alerts are stored in `localStorage` under `cybersentinel.state.v1`
   (a new demo scan replaces the previous demo alerts; manual analyses are kept).
6. `buildDashboard()` reads the store and returns exactly the numbers the UI shows.
7. React re-renders; the toast reports success or the error.

## 3. Files and what they own

| File | Responsibility |
|---|---|
| `src/engines/common.js` | `makeFinding()`, severity bands (0-24 low … 75-100 critical), `formatBytes`, `toDate` |
| `src/engines/network.js` | 5 network rules |
| `src/engines/malware.js` | 8 static file rules (never executes a file) |
| `src/engines/dataTheft.js` | 5 data-transfer rules |
| `src/engines/passwordAttack.js` | 4 authentication rules |
| `src/engines/ransomware.js` | 5 file-activity rules |
| `src/engines/correlation.js` | risk score + explanation + recommendations |
| `src/engines/index.js` | `ENGINES` registry (name, description, payload key, sample record), `runEngine`, `runAll` |
| `src/lib/demoData.js` | synthetic datasets and the list of planted demo scenarios |
| `src/lib/store.js` | localStorage persistence, `analyze`, `runDemoScan`, `buildDashboard`, `getAlerts`, `getReports`, `resetData` |
| `src/components/*` | the UI: Header, Dashboard, AlertsView, ModulesView, ReportsView, AnalyzeView, ui.jsx, icons.jsx |
| `src/App.jsx` | tab state, demo scan, toast, passing data down |
| `tests/engines.test.mjs` | 30 unit tests (engines, correlation, demo data, store) |

## 4. The risk score formula

```
weighted(alert)  = alert.score × module weight      (network 1.0, malware 1.1,
                                                     data_theft 1.0, password 0.9,
                                                     ransomware 1.2)
base             = max weighted score per module
breadth bonus    = 8 × (modules that alerted − 1), max 24
recurrence bonus = 5 if total alerts ≥ 5
risk score       = min(100, base + breadth + recurrence)
level            = low <25, medium <50, high <75, critical ≥75
```

The explanation shown to the user is the literal arithmetic, e.g.
`Final risk score = 72 + 16 + 5 = 93 out of 100 …`.

## 5. Why this design is safe

- Pure functions that read data and return text — no side effects, no network calls.
- The malware engine only receives **metadata**; no file content is opened or executed.
- No module can block, delete, quarantine or terminate anything; it can only recommend.
- All demo data is generated by `demoData.js`; no real logs ship with the project.

## 6. How machine learning would plug in later

`src/engines/index.js` maps each module id to an `analyze(records)` function. A future
`mlModel.js` can export a function with the same shape (records → findings with a `score`
and `reasons`) and be swapped in for one module without touching the UI, the store or the
correlation engine. Until a suitable labelled dataset is available, the method label stays
"rule-based".
