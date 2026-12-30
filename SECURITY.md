# Security policy

CyberSentinel is a **defensive** tool. This page explains what it does, what it
deliberately does not do, and what "secure" honestly means for this project.

## What CyberSentinel does not do (by design)

- It never opens, runs or uploads a file. The malware engine reads metadata only.
- It never scans a network, sends a packet or contacts any server.
- It never blocks, deletes, quarantines or terminates anything. It explains and
  recommends; a human decides.
- It has no login, no accounts, no server and no database. Nothing you paste
  leaves the browser tab.

## Why there is very little to attack

The published site is a static bundle (HTML, CSS, JavaScript) served by GitHub
Pages. There is no backend, no API, no session, no stored user data and no
secrets in the repository. Alerts and reports live in the visitor's own
`localStorage`, on their own device.

## Hardening in place

| Measure | Where |
|---|---|
| Content-Security-Policy on the built site: `default-src 'self'`, `script-src 'self'`, `connect-src 'none'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'` | `vite.config.js` (build only) |
| No third-party scripts, fonts, analytics or CDNs — every asset is bundled | `index.html`, `src/` |
| Dependencies: only `react`, `react-dom`, `vite`, `@vitejs/plugin-react`; `npm audit` reports 0 vulnerabilities | `package.json` |
| Dependency versions pinned by `package-lock.json`; CI runs `npm ci` | `.github/workflows/deploy.yml` |
| Tests run in CI before every deploy (30 tests) | `.github/workflows/deploy.yml` |
| Untrusted input is parsed, validated and size-limited (max 5000 records) before analysis | `src/components/AnalyzeView.jsx` |
| No `dangerouslySetInnerHTML`; all text is rendered as text by React | `src/components/*` |

## What "hackproof" would not mean

No software is hackproof. A browser app cannot be made immune to a compromised
browser, a malicious extension, a tampered hosting account or a modified copy of
the repository. What this project can honestly claim is: a small attack surface
(no server, no accounts, no stored data), a strict Content-Security-Policy, no
third-party code, and an audit trail in the repository.

## Reporting a problem

If you find a bug or a way to break the app, open an issue on the repository (or
tell the team directly) instead of posting the details publicly first.
