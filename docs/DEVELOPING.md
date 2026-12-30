# Developing CyberSentinel

Everything a developer needs in one place: how the code is laid out, how to run it,
how to change a rule, how to add a language, and how to ship a change.

No backend, no database server, no Python. It is a React app built with Vite that
runs entirely in the browser.

---

## 1. First run (5 minutes)

You need **Node.js 20 or newer**.

```bash
npm install        # once
npm run dev        # opens http://localhost:5173 and reloads on every save
npm test           # 30 unit tests, about 0.2 s
npm run build      # writes the publishable site into dist/
npm run preview    # serves dist/ so you can check the real build
```

Open the app, press **Run demo scan**, then press it again after a change. The
demo data is generated in the browser, so nothing outside the tab is touched.

---

## 2. The mental model

```
log records (JSON)
      │
      ▼
src/engines/*.js      5 engines, each a pure function: records[] → findings[]
      │               a finding = { title, summary, score, severity,
      │                             reasons[], evidence{}, entity, recommendation }
      ▼
src/engines/correlation.js    findings[] → one risk result (score 0-100, level,
      │                        explanation[], recommendations[], breakdown{})
      ▼
src/lib/store.js       saves the run + alerts in localStorage, builds the dashboard
      │
      ▼
src/components/*.jsx   React views that read the store through useI18n()/props
```

Rules of thumb:

- **Engines never touch the DOM or the network.** They take plain objects and
  return plain objects, which is why the tests are short.
- **The UI never invents numbers.** Everything it shows comes from the store or
  from a finding.
- **Every user-visible word is a key** in `src/lib/locales/en.js`, never a
  hard-coded string in a component.

---

## 3. Project map

| Path | What lives there |
|---|---|
| `src/engines/common.js` | `makeFinding()`, severity bands, `formatBytes`, `toDate` |
| `src/engines/network.js` | Network Threat Detection — 5 rules + `THRESHOLDS` |
| `src/engines/malware.js` | Malware File Detection — 9 static checks, never runs a file |
| `src/engines/dataTheft.js` | Data Theft Detection — 5 rules |
| `src/engines/passwordAttack.js` | Password Attack Detection — 4 rules |
| `src/engines/ransomware.js` | Ransomware Activity Detection — 5 rules |
| `src/engines/correlation.js` | the risk score formula and its explanation |
| `src/engines/index.js` | `ENGINES` registry: name, description, records key, sample record, `runEngine()`, `runAll()` |
| `src/lib/demoData.js` | the synthetic datasets behind **Run demo scan** |
| `src/lib/store.js` | localStorage persistence, `analyze()`, `runDemoScan()`, `buildDashboard()`, `getAlerts()`, `getReports()`, `resetData()` |
| `src/lib/messages.js` | language registry + `translate()` |
| `src/lib/i18n.jsx` | `<LanguageProvider>` and the `useI18n()` hook |
| `src/lib/locales/*.js` | one file per language (160 keys each) |
| `src/components/*.jsx` | Header, Dashboard, AlertsView, ModulesView, ReportsView, AnalyzeView, ui.jsx, icons.jsx |
| `src/App.jsx` | tabs, demo scan, toasts, passing data down |
| `tests/engines.test.mjs` | 30 tests: every engine, correlation, demo data, the store |
| `docs/` | architecture, detection rules, demo script, this file |
| `.github/workflows/deploy.yml` | build → test → publish to GitHub Pages |

---

## 4. Add or change a rule

1. Open the engine file, e.g. `src/engines/network.js`.
2. Copy an existing rule block. Rules follow the same shape:

   ```js
   if (condition) {
     findings.push(makeFinding({
       module: MODULE,
       title: "…", summary: "…", score: 45,
       reasons: ["why it fired", "what was measured"],
       evidence: { src_ip, dst_port }, entity: src,
       recommendation: "what the human should do next",
     }));
   }
   ```

3. Keep the score inside 0-100 — `makeFinding` clamps it and sets the severity
   band (0-24 low, 25-49 medium, 50-74 high, 75-100 critical).
4. If the rule uses a new limit, put the number in that file's `THRESHOLDS`
   object at the top, not inside the rule.
5. Add a test in `tests/engines.test.mjs`: one record that should fire and one
   that should not.
6. Update the rule list shown on the Modules page:
   - `src/lib/locales/en.js` → add `rules.<module>.<n>`,
   - `src/components/ModulesView.jsx` → bump `RULE_COUNTS`,
   - copy the new key into the other locale files (English is fine as a stop-gap;
     the app falls back to English for any missing key).
7. `npm test` then `npm run build`.

Never make an engine delete, block or execute anything. It explains; a human acts.

---

## 5. Add a language

Everything the interface says lives in `src/lib/locales/`.

1. Copy `en.js` to `<code>.js` (use the two-letter code, e.g. `gu.js`, `te.js`, `kn.js`).
2. Translate the **values** only. Keep the keys, the order and the `{placeholders}`
   exactly as they are — `{n}`, `{score}`, `{name}` are filled in by the app.
3. Register it in `src/lib/messages.js`:

   ```js
   import gu from "./locales/gu.js";
   export const LANGUAGES = [ …, { code: "gu", name: "Gujarati", native: "ગુજરાતી" } ];
   export const MESSAGES = { …, gu };
   ```

4. `npm run dev` and pick the language in the header. The choice is saved in
   `localStorage` (`cybersentinel.language.v1`), and the first visit follows the
   browser's own language when it is one we have.
5. `npm test` — a missing key is not fatal (the app falls back to English), but
   `node -e` the key counts if you want to be sure:

   ```bash
   node -e "import('./src/lib/messages.js').then(m => console.table(m.LANGUAGES.map(l => ({ lang: l.code, keys: Object.keys(m.MESSAGES[l.code]).length }))))"
   ```

**What is translated today:** the whole interface — navigation, headings, buttons,
labels, empty states, error messages, module names and descriptions, the 27 rule
lines and the risk method / disclaimer.

**What is not:** the text an engine writes into a finding (title, reasons,
evidence) and the correlation explanation. Those are generated in English when a
rule fires and stay English in every language. If you translate them, do it in the
engine file with `t()` passed in — that is a bigger change and needs its own tests.

---

## 6. Where the data lives

- `localStorage` key `cybersentinel.state.v1` → `{ alerts: [], runs: [], nextRunId }`.
- A demo scan replaces the previous demo alerts; manual analyses accumulate.
- **Clear data** on the dashboard wipes both (the language choice is kept).
- If storage is blocked, the app still works for the session (in-memory).

---

## 7. Tests

```bash
npm test
```

`tests/engines.test.mjs` uses Node's built-in test runner (no extra packages). It
covers, per engine, a positive case and a clean case, the correlation arithmetic,
the demo datasets and the store. When you fix a bug, add the record that showed it.

---

## 8. Shipping a change

```bash
git add -A
git commit -m "what changed"
git push
```

GitHub Actions (`.github/workflows/deploy.yml`) runs `npm ci`, `npm test`,
`npm run build` and publishes `dist/` to GitHub Pages. Nothing else to do.

If Pages has never been enabled for the repo: **Settings → Pages → Source:
GitHub Actions** once.

---

## 9. House rules

- Plain JavaScript, no TypeScript, no extra dependencies unless there is a real need.
- Comments explain *why*, not *what*.
- A finding must always carry `reasons` and a `recommendation` — that is the promise
  the project makes.
- Never claim a feature works until a test or the running app shows it.
- Never say the score is a trained model's probability. It is a rule-based score.
- Keep the app defensive: no file execution, no network scanning, no blocking.
