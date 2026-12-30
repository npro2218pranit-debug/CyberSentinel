# CyberSentinel

**An Intelligent AI-Powered Cyber Threat Detection and Prevention System**

NIC 2.0 innovation competition project · built by a Class 7 student developer.

**Live site:** https://npro2218pranit-debug.github.io/cyberrakshk/  ·  **Repository:** https://github.com/npro2218pranit-debug/cyberrakshk

CyberSentinel is a defensive cybersecurity dashboard that reads security logs, looks for
suspicious patterns with five explainable detection engines, combines the signals into
one 0-100 risk score, and tells you *why* something was flagged and *what to do next*.

**It is a 100% browser app.** There is no Python, no server, no database to install.
Anyone can open the link and use it. Everything runs inside the visitor's browser.

---

## 1. How to run it (no installation)

### Option A - open the built app directly
The folder `dist/` is the finished, ready-to-publish website.

- Double-click `dist/index.html`, or
- publish the `dist/` folder (see section 3).

> Some browsers block JavaScript modules on `file://` pages. If the page stays blank when
> double-clicked, use Option B or publish it (section 3).

### Option B - run the development server (needs Node.js 20+)
```bash
npm install
npm run dev      # opens http://localhost:5173
```

### Option C - build again after any change
```bash
npm run build    # writes the finished site into dist/
npm run preview  # serves dist/ locally to check it
npm test         # runs the 30 unit tests
```

Working on the code? [`docs/DEVELOPING.md`](docs/DEVELOPING.md) has the project map, how to
add a rule, how to add a language, and how a change reaches the live site.

---

## 2. Using the dashboard

1. **Run demo scan** - the big button on the dashboard. It runs all five detection engines on
   synthetic log data generated inside your browser. Nothing on your computer is read,
   changed or sent anywhere.
2. **Look at the risk panel** - the 0-100 score, the level (Low / Medium / High / Critical),
   the written explanation of how the score was built, and the recommended next steps.
3. **Click a detection module** - opens the alerts of that module.
4. **Click an alert** - shows the reasons it fired, the evidence it looked at, the affected
   entity (IP, user, file or host) and the recommendation.
5. **Modules tab** - every rule of every engine, its sample record, and a button that
   analyses that sample record live.
6. **Reports tab** - the history of every analysis run with its risk score.
7. **Analyze logs tab** - paste your own JSON log records (or load a `.json` file) and run
   any engine on them. Everything stays in the browser tab.
8. **Language picker** (header, globe icon) - switch the whole interface between English,
   हिन्दी, मराठी, தமிழ் and বাংলা. Your choice is remembered on this device, and a first
   visit follows the browser's own language when it is one we have.

All alerts and reports are stored in the browser's `localStorage`, so they survive a page
refresh. **Clear data** on the dashboard removes them.

### Languages

The interface speaks **English, Hindi, Marathi, Tamil, Bengali and Hinglish**. Hinglish is
informal (Roman script) and not an official language - it is there because most of our users
already think in it. Every word is a key in
`src/lib/locales/`; the components never hard-code a string, so adding a language is one new
file plus one line in `src/lib/messages.js` (steps in
[`docs/DEVELOPING.md`](docs/DEVELOPING.md#5-add-a-language)).

What is translated: navigation, headings, buttons, labels, empty states, error messages,
module names and descriptions, the 27 rule lines, and the risk method and disclaimer.
What is not: the text an engine writes into an alert when a rule fires (title, reasons,
evidence) - those stay in English in every language.

---

## 3. Publishing it (free)

### GitHub Pages (recommended)
This repository already contains the workflow `.github/workflows/deploy.yml`.

1. Push the project to a GitHub repository.
2. Repository **Settings → Pages → Source → GitHub Actions**.
3. Every push to `main` builds the site and publishes it at
   `https://<your-username>.github.io/<repository-name>/`.

### Netlify Drop
Drag the `dist/` folder onto <https://app.netlify.com/drop>. Done - you get a public link.

### Vercel / Cloudflare Pages
- Build command: `npm run build`
- Output directory: `dist`

Because the app has no backend, any static host works.

---

## 4. The five detection modules

| Module | What it reads | Examples of what it flags |
|---|---|---|
| **Network Threat Detection** | network connection logs | outbound traffic to risky ports (4444, 445, 3389...), a 50 MB+ upload, one machine contacting 15+ destinations in 10 minutes, a port sweep, a large upload at night |
| **Malware File Detection** | file metadata only (never executes a file) | executable extension, double extension like `invoice.pdf.exe`, macro-enabled documents, entropy 7.2+ (packed/encrypted), unsigned programs, known-bad hashes |
| **Data Theft Detection** | data-transfer logs | a 100 MB+ transfer to an untrusted destination, 500 MB+ in a day by one user, 200+ files in one copy, 50 MB+ to a USB drive, night-time untrusted transfers |
| **Password Attack Detection** | authentication logs | 5+ failed logins for one account from one IP in 10 minutes, password spraying from one IP, failures from 10+ IPs on one account, a success right after failures |
| **Ransomware Activity Detection** | file-activity logs | 50+ file changes in a minute, 20+ files renamed to one new extension, 10+ high-entropy writes, touching backup/shadow-copy paths, 30+ deletions in 5 minutes |

The full rule list with the exact scores is in [`docs/DETECTION_RULES.md`](docs/DETECTION_RULES.md).

### The AI Threat Correlation Engine
It takes every alert from the five modules and builds one risk score:

```
base            = the highest single alert score (after a small module weight)
breadth bonus   = +8 for every extra module that also raised an alert (max +24)
recurrence      = +5 when five or more alerts were raised in total
final score     = min(100, base + breadth bonus + recurrence)
```

- **0-24 Low · 25-49 Medium · 50-74 High · 75-100 Critical**
- The dashboard prints the exact sum, e.g. `72 + 16 + 5 = 93`, so anyone can check it.
- **Honesty note:** this is a *rule-based risk score*, not a trained machine-learning
  probability. The app says so on every screen where the score appears. A scikit-learn
  model is planned for later, only when suitable labelled data is available.

---

## 5. Project structure

```
cybersentinel/
├── index.html                 page shell
├── package.json               scripts: dev, build, preview, test
├── vite.config.js
├── src/
│   ├── main.jsx               React entry point
│   ├── App.jsx                tabs, demo scan, toast notifications
│   ├── styles.css             dark cybersecurity theme, responsive
│   ├── engines/               ← the brain (pure JavaScript, no dependencies)
│   │   ├── common.js          severity bands, byte formatting, Finding shape
│   │   ├── network.js         Network Threat Detection
│   │   ├── malware.js         Malware File Detection (static analysis only)
│   │   ├── dataTheft.js       Data Theft Detection
│   │   ├── passwordAttack.js  Password Attack Detection
│   │   ├── ransomware.js      Ransomware Activity Detection
│   │   ├── correlation.js     AI Threat Correlation Engine (risk score)
│   │   └── index.js           engine registry + runAll()
│   ├── lib/
│   │   ├── demoData.js        synthetic demo datasets (no real data)
│   │   ├── store.js           localStorage database + dashboard builder
│   │   ├── messages.js        language registry + translate()
│   │   ├── i18n.jsx           <LanguageProvider> and the useI18n() hook
│   │   └── locales/           en.js · hi.js · mr.js · ta.js · bn.js (160 keys each)
│   └── components/            Header, Dashboard, AlertsView, ModulesView,
│                              ReportsView, AnalyzeView, ui.jsx, icons.jsx
├── tests/engines.test.mjs     30 unit tests (node --test)
├── docs/
│   ├── ARCHITECTURE.md        how the pieces fit together
│   ├── DETECTION_RULES.md     every rule and its score
│   ├── DEVELOPING.md          developer guide: add a rule, add a language, ship it
│   ├── DEMO_SCRIPT.md         3-minute competition demo script
│   └── architecture.svg       architecture diagram
├── dist/                      the built, publishable website
└── .github/workflows/deploy.yml   auto-publish to GitHub Pages
```

---

## 6. Technology stack (and why)

| Technology | Where it is used |
|---|---|
| **JavaScript (ES modules)** | the five engines and the correlation engine |
| **React 19** | the dashboard components |
| **Vite 8** | dev server and production build |
| **localStorage** | the browser "database" for alerts and reports |
| **Node's built-in test runner** | `npm test` (30 tests) |
| **Hand-rolled i18n** (`src/lib/i18n.jsx`) | 5 interface languages, no i18n library needed |

> Why no Python / FastAPI / PostgreSQL any more?
> The first design had a Python backend. It was removed on purpose: the project is meant to
> be **published for judges and students to open in a browser**. A browser-only app needs no
> installation, no server and no database for the user - just a link. The detection logic is
> identical; it simply runs in JavaScript instead of Python.

---

## 7. Safety rules built into the project

- Only **authorised** logs are analysed; the demo uses **synthetic** data generated by code.
- Files are **never executed**. Malware detection looks at metadata only.
- **No network scanning**, no attacking, no credential theft, no malware creation.
- **No automatic blocking, deleting or terminating** - the app explains and recommends; a
  human decides.
- Every alert is **explainable**: reasons, evidence and a recommendation are always shown.
- No phishing or fake-URL detection (intentionally excluded from the project scope).

---

## 8. Limitations (said honestly)

- The engines are **rule-based**. They are a starting point, not a guarantee.
- Thresholds are chosen by hand and will need tuning on real logs.
- The demo dataset is synthetic; a high score on the demo is not a claim about any real
  network.
- Machine learning is **not implemented yet** - it is planned once a suitable labelled
  dataset exists. The app never pretends a model is trained when it is not.

---

## 9. Roadmap

1. More rules per engine + a config file for thresholds.
2. Export a report as JSON/PDF.
3. Real log importers (Windows Event Log, Linux `auth.log` CSV).
4. A scikit-learn classifier (Python script that exports weights) once a labelled dataset is
   available - and only then will the method label change from "rule-based".
5. Multi-user mode with IndexedDB.

---

*CyberSentinel - defensive, explainable and safe by design.*
