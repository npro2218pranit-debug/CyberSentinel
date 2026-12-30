/**
 * English UI text — the source of truth for every other language.
 *
 * Rules for adding a string:
 *  1. Add the English key here first.
 *  2. Copy the same key into every other file in this folder and translate the value.
 *  3. Use `{name}` placeholders for values that change (counts, names, errors).
 *
 * Nothing in the app is hard-coded in English: components call t("key").
 */

export default {
  // ---------------------------------------------------------------- brand & nav
  "brand.tagline": "AI-powered threat detection",
  "brand.local": "Local & private",
  "nav.dashboard": "Dashboard",
  "nav.alerts": "Alerts",
  "nav.modules": "Modules",
  "nav.reports": "Reports",
  "nav.analyze": "Analyze logs",
  "nav.language": "Language",

  // ------------------------------------------------------------------ severity
  "sev.low": "Low",
  "sev.medium": "Medium",
  "sev.high": "High",
  "sev.critical": "Critical",
  "sev.all": "All severities",
  "sev.clear": "Clear",
  "level.low": "LOW",
  "level.medium": "MEDIUM",
  "level.high": "HIGH",
  "level.critical": "CRITICAL",

  // --------------------------------------------------------------------- time
  "time.never": "never",
  "time.justNow": "just now",
  "time.minAgo": "{n} min ago",
  "time.hAgo": "{n} h ago",
  "time.dAgo": "{n} d ago",

  // ------------------------------------------------------------- risk wording
  "risk.method": "Rule-based risk score, not a trained machine-learning model.",
  "risk.disclaimer":
    "This score is a rule-based risk indicator. It is not a scientifically verified probability of an attack.",

  // ---------------------------------------------------------------- dashboard
  "dash.risk": "Overall security risk",
  "dash.recommend": "Recommended next steps",
  "dash.statEvents": "Events analysed",
  "dash.statThreats": "Threats detected",
  "dash.statRuns": "Analysis runs",
  "dash.statLast": "Last scan",
  "dash.severity": "Alerts by severity",
  "dash.demoTitle": "Safe demo scan",
  "dash.demoText":
    "Runs all five engines on synthetic log data generated inside your browser. No real machine, file or network is touched.",
  "dash.runDemo": "Run demo scan",
  "dash.scanning": "Scanning...",
  "dash.clearData": "Clear data",
  "dash.emptyTitle": "No data analysed yet",
  "dash.emptyText":
    "Run the safe demo scan to see all five detection modules, the risk score and the explanations in action.",
  "dash.modules": "Detection modules",
  "dash.engines": "5 engines",
  "dash.recent": "Recent security alerts",
  "dash.viewAll": "View all",
  "dash.noAlerts": "No alerts yet",
  "dash.noAlertsText": "Alerts appear here as soon as a detection rule fires.",
  "dash.system": "System status",
  "dash.online": "Online",
  "dash.engineMode": "Engine mode",
  "dash.storage": "Storage",
  "dash.runsStored": "Runs stored",
  "dash.alertsStored": "Alerts stored",
  "dash.processing": "Processing",
  "dash.clear": "Clear",
  "dash.alertOne": "alert",
  "dash.alertMany": "alerts",
  "dash.engineModeValue": "Rule-based detection (no trained model yet)",
  "dash.storageValue": "Browser localStorage",
  "dash.storageBlocked": "In-memory (storage blocked)",
  "dash.processingValue": "100% in your browser - no server, no uploads",

  // -------------------------------------------------------------- alerts view
  "alerts.title": "Security alerts",
  "alerts.sub": "Every alert shows the reasons it fired, the evidence it looked at and what to do next.",
  "alerts.shown": "{n} shown",
  "alerts.search": "Search title, summary or entity",
  "alerts.allSeverities": "All severities",
  "alerts.allModules": "All modules",
  "alerts.emptyTitle": "No alerts match these filters",
  "alerts.emptyText": "Run the demo scan from the dashboard, or change the filters above.",
  "alerts.why": "Why it was flagged",
  "alerts.todo": "What to do",
  "alerts.evidence": "Evidence",
  "alerts.entity": "Affected entity",
  "alerts.pickTitle": "Pick an alert",
  "alerts.pickText": "Select an alert on the left to see its explanation, evidence and recommendation.",
  "alerts.ruleScore": "Rule score",

  // ------------------------------------------------------------- modules view
  "modules.title": "Detection modules",
  "modules.sub":
    "Five rule-based engines. Each one reads one kind of log and explains every alert it raises.",
  "modules.rules": "Rules it checks",
  "modules.sample": "Sample record it accepts",
  "modules.runSample": "Analyse this sample record",
  "modules.analysing": "Analysing...",
  "modules.viewAlerts": "View alerts",

  // module names and descriptions (used in cards, filters and reports)
  "module.network.name": "Network Threat Detection",
  "module.network.desc":
    "Reads network connection logs for risky ports, huge outbound uploads, fan-out contacts and port sweeps.",
  "module.malware.name": "Malware File Detection",
  "module.malware.desc":
    "Checks file metadata only - extension, double extension, macros, entropy, signature - and never executes a file.",
  "module.data_theft.name": "Data Theft Detection",
  "module.data_theft.desc":
    "Reads data-transfer logs for very large transfers, untrusted destinations, bulk copies, USB copies and night-time uploads.",
  "module.password.name": "Password Attack Detection",
  "module.password.desc":
    "Reads authentication logs for brute-force bursts, password spraying, distributed attempts and suspicious successes.",
  "module.ransomware.name": "Ransomware Activity Detection",
  "module.ransomware.desc":
    "Reads file-activity logs for rapid modification bursts, mass renames to one extension, high-entropy writes and backup deletion.",

  // the rule list shown on the Modules page
  "rules.network.0": "Outbound connection to a risky port (21, 23, 445, 3389, 4444, 1337 and others)",
  "rules.network.1": "A single outbound upload of 50 MB or more",
  "rules.network.2": "One machine contacting 15 or more destinations within 10 minutes (fan-out)",
  "rules.network.3": "10 or more different ports touched on one destination (port sweep)",
  "rules.network.4": "An upload of 10 MB or more between 22:00 and 06:00",
  "rules.malware.0": "Executable extension (.exe, .scr, .bat, .ps1, .js, .lnk and others)",
  "rules.malware.1": "Double extension such as invoice.pdf.exe",
  "rules.malware.2": "Macro-enabled document (.docm, .xlsm) or a macro using risky functions",
  "rules.malware.3": "Entropy of 7.2 or more out of 8 (packed or encrypted content)",
  "rules.malware.4": "Unsigned program, hidden file, or a SHA-256 hash on the local block list",
  "rules.malware.5": "Lure words like 'invoice' or 'salary' in the file name",
  "rules.data_theft.0": "A transfer of 100 MB or more to an untrusted external destination",
  "rules.data_theft.1": "More than 500 MB moved by one user in one day",
  "rules.data_theft.2": "200 or more files copied in a single transfer",
  "rules.data_theft.3": "50 MB or more copied to a USB / removable drive",
  "rules.data_theft.4": "20 MB or more sent to an untrusted destination outside working hours",
  "rules.password.0": "5 failed logins for one account from one IP within 10 minutes (brute force)",
  "rules.password.1": "5 or more different accounts failed from one IP within 15 minutes (spraying)",
  "rules.password.2": "10 or more different IPs failing on the same account (distributed attack)",
  "rules.password.3": "A successful login right after 3 or more failures from the same IP",
  "rules.ransomware.0": "50 or more file changes on one host inside a minute (encryption burst)",
  "rules.ransomware.1": "20 or more files renamed to the same new extension within 5 minutes",
  "rules.ransomware.2": "10 or more writes with entropy of 7.2 or more (encrypted-looking data)",
  "rules.ransomware.3": "Activity on backup or shadow-copy paths (vssadmin, shadow, backup)",
  "rules.ransomware.4": "30 or more files deleted within 5 minutes",

  // ------------------------------------------------------------- reports view
  "reports.title": "Detection reports",
  "reports.sub": "Every analysis run is stored here with its risk result and alerts.",
  "reports.runs": "{n} runs",
  "reports.emptyTitle": "No reports yet",
  "reports.emptyText": "Run the demo scan or analyse some logs, and the report will appear here.",
  "reports.fullDemo": "Full demo scan (all 5 modules)",
  "reports.why": "Why this score",
  "reports.steps": "Recommended next steps",
  "reports.alertsInRun": "Alerts in this run ({n})",
  "reports.none": "No rule fired on this data.",
  "reports.pickTitle": "Pick a report",
  "reports.pickText": "Select a run on the left to see its risk explanation.",
  "reports.run": "run #{n}",
  "reports.meta": "{time} · {records} records · {alerts} · {source}",
  "reports.analysed": "{records} records analysed in {ms} ms",

  // ------------------------------------------------------------- analyze view
  "analyze.title": "Analyse your own log records",
  "analyze.sub":
    "Paste JSON records or load a .json file. Everything is analysed inside this browser tab - nothing is uploaded anywhere.",
  "analyze.records": "Records to analyse",
  "analyze.expects": "expects: {key}",
  "analyze.module": "Detection module",
  "analyze.analyse": "Analyse records",
  "analyze.analysing": "Analysing...",
  "analyze.loadSample": "Load sample",
  "analyze.loadFile": "Load .json file",
  "analyze.result": "Result",
  "analyze.openAlerts": "Open in alerts",
  "analyze.noResult": "No result yet",
  "analyze.noResultText": "Analyse some records to see the alerts and the risk explanation.",
  "analyze.noRule": "No detection rule fired on these records.",
  "analyze.jsonError": "That is not valid JSON: {message}",
  "analyze.expected":
    "Expected a JSON array of records, or an object with a \"{key}\" array. Example: {\"{key}\": [ ... ]}",
  "analyze.emptyArray": "The \"{key}\" array is empty - add at least one record.",
  "analyze.tooMany": "Too many records in one request (limit 5000). Split the file into smaller parts.",
  "analyze.fileError": "Could not read that file.",

  // ------------------------------------------------------------ app + toasts
  "app.demoDone": "Demo scan finished: {n} alerts raised, risk score {score}/100 ({level}).",
  "app.demoFailed": "Demo scan failed: {message}",
  "app.cleared": "All stored alerts and reports were cleared.",
  "app.sampleHit": "{name}: {n} alert(s) raised from the sample record.",
  "app.sampleNone": "{name}: the sample record did not trip any rule.",
  "app.sampleFailed": "Could not analyse the sample record: {message}",
  "app.analyzed": "{name}: {n} alert(s) from {records} record(s).",
  "app.analysisFailed": "Analysis failed: {message}",
  "app.footerTitle": "An Intelligent AI-Powered Cyber Threat Detection and Prevention System",
  "app.footerTag":
    "Defensive only · no file execution · no network scanning · runs fully in your browser",

  // ---------------------------------------------------------------- connectors
  "nav.connectors": "Connectors",
  "conn.title": "Connectors",
  "conn.sub": "Optional sources of log records. CyberSentinel works without any of them.",
  "conn.note": "Nothing leaves this browser",
  "conn.enable": "Enable",
  "conn.disable": "Disable",
  "conn.alwaysOn": "Always on",
  "conn.plannedBadge": "Planned",
  "conn.where": "Enabled connectors appear as extra loaders in the Analyze logs tab.",
  "conn.goAnalyze": "Go to Analyze logs",
  "conn.kind.builtin": "Built-in",
  "conn.kind.optional": "Optional",
  "conn.kind.planned": "Planned",
  "conn.demo.name": "Demo generator",
  "conn.demo.desc": "Synthetic logs built in your browser by demoData.js - the source of the Run demo scan button.",
  "conn.paste.name": "Paste JSON",
  "conn.paste.desc": "Type or paste log records straight into the Analyze logs tab.",
  "conn.json.name": "JSON file",
  "conn.json.desc": "Load a .json file of log records from this computer. The file is read in the tab and never uploaded.",
  "conn.csv.name": "CSV log file",
  "conn.csv.desc": "Load a .csv export of logs. The header row becomes the field names and numbers are converted automatically.",
  "conn.api.name": "External API",
  "conn.api.desc": "Fetching logs from a URL would need a server and would break the no-network rule. Planned for a future release.",
  "conn.gmail.name": "Gmail",
  "conn.gmail.desc": "Reading a mailbox needs Google sign-in (OAuth) and a backend. Not part of the browser-only build.",
  "analyze.loadCsv": "Load .csv file",
  "analyze.csvDisabled": "Enable the CSV connector in the Connectors tab first.",
  "analyze.csvEmpty": "That CSV file has no data rows - the first row must be a header.",

  // ------------------------------------------------------------ mobile alerts
  "dash.mobileTitle": "Mobile alerts",
  "dash.mobileText": "Save a mobile number. When a critical alert is raised, CyberSentinel prepares an SMS you can send with one tap.",
  "dash.mobilePlaceholder": "Mobile number, e.g. 9876543210",
  "dash.mobileSave": "Save number",
  "dash.mobileClear": "Remove",
  "dash.mobileSend": "Send SMS alert ({n} critical)",
  "dash.mobileNone": "No critical alert right now - the SMS button appears when one is raised.",
  "dash.mobileInvalid": "Enter a 10-digit mobile number.",
  "dash.mobileNote": "One tap opens your phone's SMS app with the message ready. A browser cannot send an SMS by itself - automatic sending needs a server.",
};
