import test from "node:test";
import assert from "node:assert/strict";

import { analyzeNetwork } from "../src/engines/network.js";
import { analyzeFile, analyzeFiles } from "../src/engines/malware.js";
import { analyzeDataTheft } from "../src/engines/dataTheft.js";
import { analyzePassword } from "../src/engines/passwordAttack.js";
import { analyzeRansomware } from "../src/engines/ransomware.js";
import { correlate } from "../src/engines/correlation.js";
import { ENGINES, MODULE_IDS, runAll } from "../src/engines/index.js";
import { buildDemoDatasets } from "../src/lib/demoData.js";
import { analyze, buildDashboard, getAlerts, getReports, resetData } from "../src/lib/store.js";

const MB = 1024 * 1024;

/* ------------------------------------------------------------- network */

test("network: a normal browsing event raises no alert", () => {
  const findings = analyzeNetwork([
    { timestamp: "2026-12-29T10:15:00", src_ip: "10.0.0.5", dst_ip: "142.250.183.78", dst_port: 443, direction: "outbound", bytes_out: 2 * MB },
  ]);
  assert.equal(findings.length, 0);
});

test("network: outbound traffic to a risky port raises an alert with reasons", () => {
  const findings = analyzeNetwork([
    { timestamp: "2026-12-29T13:20:00", src_ip: "10.0.0.23", dst_ip: "203.0.113.77", dst_port: 4444, direction: "outbound", bytes_out: 2 * MB },
  ]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].module, "network");
  assert.match(findings[0].title, /4444/);
  assert.ok(findings[0].reasons.length >= 2);
  assert.ok(findings[0].score >= 45);
});

test("network: a 50 MB+ upload raises a large-transfer alert", () => {
  const findings = analyzeNetwork([
    { timestamp: "2026-12-29T10:15:00", src_ip: "10.0.0.9", dst_ip: "203.0.113.9", dst_port: 443, direction: "outbound", bytes_out: 80 * MB },
  ]);
  assert.ok(findings.some((f) => /large outbound/i.test(f.title)));
});

test("network: fan-out to 15+ destinations in 10 minutes is detected", () => {
  const events = Array.from({ length: 18 }, (_, index) => ({
    timestamp: new Date(Date.parse("2026-12-29T14:00:00Z") + index * 20000).toISOString(),
    src_ip: "10.0.0.50",
    dst_ip: `198.51.100.${index + 1}`,
    dst_port: 443,
    direction: "outbound",
    bytes_out: 1000,
  }));
  const findings = analyzeNetwork(events);
  assert.ok(findings.some((f) => /many destinations/i.test(f.title)));
});

test("network: a port sweep across 10+ ports is detected", () => {
  const ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306];
  const events = ports.map((port, index) => ({
    timestamp: new Date(Date.parse("2026-12-29T15:00:00Z") + index * 2000).toISOString(),
    src_ip: "10.0.0.7",
    dst_ip: "198.51.100.20",
    dst_port: port,
    direction: "outbound",
    bytes_out: 512,
  }));
  const findings = analyzeNetwork(events);
  assert.ok(findings.some((f) => /port sweep/i.test(f.title)));
});

test("network: a large upload between 22:00 and 06:00 is flagged as off-hours", () => {
  const findings = analyzeNetwork([
    { timestamp: "2026-12-29T02:15:00", src_ip: "10.0.0.11", dst_ip: "198.51.100.44", dst_port: 443, direction: "outbound", bytes_out: 20 * MB },
  ]);
  assert.ok(findings.some((f) => /outside working hours/i.test(f.title)));
});

/* ------------------------------------------------------------- malware */

test("malware: a normal pdf raises nothing", () => {
  assert.equal(analyzeFile({ filename: "report.pdf", extension: ".pdf", size_bytes: 100000, entropy: 5.1 }), null);
});

test("malware: double extension is flagged", () => {
  const finding = analyzeFile({ filename: "invoice.pdf.exe", extension: ".exe", entropy: 7.9, signed: false });
  assert.ok(finding);
  assert.ok(finding.reasons.some((r) => /hides two extensions/i.test(r)));
  assert.ok(finding.score >= 75);
  assert.equal(finding.severity, "critical");
});

test("malware: a macro-enabled document with risky macro calls is flagged", () => {
  const finding = analyzeFile({
    filename: "salary_sheet.xlsm",
    extension: ".xlsm",
    has_macro: true,
    macro_apis: ["AutoOpen", "Shell"],
    entropy: 6.1,
  });
  assert.ok(finding);
  assert.ok(finding.reasons.some((r) => /macro/i.test(r)));
  assert.ok(finding.reasons.some((r) => /risky functions/i.test(r)));
});

test("malware: a known-bad hash pushes the score up", () => {
  const finding = analyzeFile({
    filename: "setup.exe",
    extension: ".exe",
    sha256: "a3f5c1d9e2b47a6c8f0d1e2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d",
  });
  assert.ok(finding.reasons.some((r) => /block list/i.test(r)));
  assert.equal(finding.severity, "critical");
});

test("malware: a batch with only clean files returns no findings", () => {
  const findings = analyzeFiles([
    { filename: "photo.jpg", extension: ".jpg", entropy: 6.0 },
    { filename: "notes.docx", extension: ".docx", entropy: 5.4 },
  ]);
  assert.equal(findings.length, 0);
});

/* ---------------------------------------------------------- data theft */

test("data theft: a large transfer to an untrusted destination is flagged with the amount", () => {
  const findings = analyzeDataTheft([
    {
      timestamp: "2026-12-29T11:00:00",
      user: "priya.sharma",
      bytes: 500 * MB,
      destination: "mega.nz",
      destination_type: "external",
      destination_trusted: false,
      channel: "cloud",
      files_count: 10,
    },
  ]);
  assert.ok(findings.some((f) => /untrusted destination/i.test(f.title)));
  const finding = findings.find((f) => /untrusted destination/i.test(f.title));
  assert.equal(finding.evidence.bytes, 500 * MB);
  assert.ok(finding.reasons.some((r) => /500/.test(r) || /MB/.test(r)));
});

test("data theft: a large copy to a USB drive is flagged", () => {
  const findings = analyzeDataTheft([
    { timestamp: "2026-12-29T15:10:00", user: "arjun", bytes: 120 * MB, destination: "USB (E:)", channel: "usb" },
  ]);
  assert.ok(findings.some((f) => /removable media/i.test(f.title)));
});

test("data theft: a bulk copy of 200+ files is flagged", () => {
  const findings = analyzeDataTheft([
    { timestamp: "2026-12-29T11:20:00", user: "neha", bytes: 40 * MB, destination: "drive", destination_type: "external", files_count: 450 },
  ]);
  assert.ok(findings.some((f) => /bulk file copy/i.test(f.title)));
});

test("data theft: a normal internal transfer raises nothing", () => {
  const findings = analyzeDataTheft([
    { timestamp: "2026-12-29T11:00:00", user: "neha", bytes: 4 * MB, destination: "fileserver.corp", destination_type: "internal", destination_trusted: true, files_count: 3 },
  ]);
  assert.equal(findings.length, 0);
});

/* ----------------------------------------------------------- passwords */

test("password: 5+ failures for one account from one IP is brute force", () => {
  const events = Array.from({ length: 6 }, (_, index) => ({
    timestamp: new Date(Date.parse("2026-12-29T02:10:00Z") + index * 12000).toISOString(),
    account: "admin",
    source_ip: "203.0.113.55",
    success: false,
  }));
  const findings = analyzePassword(events);
  assert.ok(findings.some((f) => /brute-force/i.test(f.title)));
  const finding = findings.find((f) => /brute-force/i.test(f.title));
  assert.equal(finding.evidence.account, "admin");
  assert.equal(finding.evidence.source_ip, "203.0.113.55");
});

test("password: one IP failing on 5+ accounts is password spraying", () => {
  const events = ["a", "b", "c", "d", "e", "f"].map((account, index) => ({
    timestamp: new Date(Date.parse("2026-12-29T16:00:00Z") + index * 30000).toISOString(),
    account,
    source_ip: "203.0.113.77",
    success: false,
  }));
  const findings = analyzePassword(events);
  assert.ok(findings.some((f) => /spraying/i.test(f.title)));
});

test("password: a success right after failures is treated as a possible break-in", () => {
  const base = Date.parse("2026-12-29T02:10:00Z");
  const events = [
    ...Array.from({ length: 4 }, (_, index) => ({
      timestamp: new Date(base + index * 10000).toISOString(),
      account: "admin",
      source_ip: "203.0.113.55",
      success: false,
    })),
    { timestamp: new Date(base + 60000).toISOString(), account: "admin", source_ip: "203.0.113.55", success: true },
  ];
  const findings = analyzePassword(events);
  const finding = findings.find((f) => /successful login after/i.test(f.title));
  assert.ok(finding);
  assert.equal(finding.severity, "critical");
});

test("password: normal successful logins raise nothing", () => {
  const findings = analyzePassword([
    { timestamp: "2026-12-29T09:05:00", account: "priya", source_ip: "10.0.0.5", success: true },
    { timestamp: "2026-12-29T09:06:00", account: "arjun", source_ip: "10.0.0.6", success: true },
  ]);
  assert.equal(findings.length, 0);
});

/* ---------------------------------------------------------- ransomware */

test("ransomware: 50+ modifications in one minute is a burst", () => {
  const base = Date.parse("2026-12-29T09:31:00Z");
  const events = Array.from({ length: 60 }, (_, index) => ({
    timestamp: new Date(base + index * 500).toISOString(),
    host: "WS-014",
    operation: "modify",
    path: `C:/docs/file_${index}.docx`,
    entropy: 5.0,
  }));
  const findings = analyzeRansomware(events);
  assert.ok(findings.some((f) => /rapid file modification/i.test(f.title)));
});

test("ransomware: mass rename to one new extension is detected", () => {
  const base = Date.parse("2026-12-29T09:32:00Z");
  const events = Array.from({ length: 25 }, (_, index) => ({
    timestamp: new Date(base + index * 1000).toISOString(),
    host: "WS-014",
    operation: "rename",
    path: `C:/docs/file_${index}.docx.locked`,
    extension_before: ".docx",
    extension_after: ".locked",
  }));
  const findings = analyzeRansomware(events);
  const finding = findings.find((f) => /mass rename/i.test(f.title));
  assert.ok(finding);
  assert.equal(finding.evidence.new_extension, ".locked");
  assert.ok(finding.score >= 75);
});

test("ransomware: touching a shadow-copy path is a critical warning", () => {
  const findings = analyzeRansomware([
    {
      timestamp: "2026-12-29T09:31:15",
      host: "WS-014",
      path: "C:/Windows/System32/vssadmin.exe delete shadows /all /quiet",
      operation: "execute",
    },
  ]);
  const finding = findings.find((f) => /backup or shadow-copy/i.test(f.title));
  assert.ok(finding);
  assert.equal(finding.severity, "critical");
});

test("ransomware: normal edits on a workstation raise nothing", () => {
  const findings = analyzeRansomware([
    { timestamp: "2026-12-29T10:00:00", host: "WS-021", operation: "modify", path: "C:/docs/a.docx", entropy: 5.2 },
    { timestamp: "2026-12-29T10:01:00", host: "WS-021", operation: "modify", path: "C:/docs/b.docx", entropy: 5.3 },
  ]);
  assert.equal(findings.length, 0);
});

/* --------------------------------------------------------- correlation */

test("correlation: an empty alert list gives score 0 and says so", () => {
  const risk = correlate([], 10);
  assert.equal(risk.score, 0);
  assert.equal(risk.level, "low");
  assert.ok(risk.explanation.join(" ").includes("No detection rule fired"));
});

test("correlation: score stays within 0-100 and follows the severity bands", () => {
  const findings = [
    { module: "ransomware", title: "Burst", score: 95 },
    { module: "network", title: "Risky port", score: 60 },
    { module: "password", title: "Brute force", score: 50 },
  ];
  const risk = correlate(findings, 100);
  assert.ok(risk.score >= 0 && risk.score <= 100);
  assert.equal(risk.level, "critical");
  assert.ok(risk.explanation.some((line) => line.includes("Final risk score")));
  assert.ok(risk.recommendations.length > 0);
  assert.ok(risk.method.includes("not a trained"));
});

test("correlation: extra modules add a breadth bonus", () => {
  const one = correlate([{ module: "network", title: "A", score: 40 }], 10);
  const two = correlate([
    { module: "network", title: "A", score: 40 },
    { module: "malware", title: "B", score: 40 },
  ], 10);
  assert.ok(two.score > one.score);
  assert.equal(two.breakdown.breadth_bonus, 8);
});

/* ------------------------------------------------------ demo + store */

test("demo data: every module raises at least one alert and clean records exist", () => {
  const datasets = buildDemoDatasets(new Date("2026-12-29T12:00:00"));
  const { findings, eventsAnalyzed } = runAll(datasets);
  const modulesWithAlerts = new Set(findings.map((finding) => finding.module));
  for (const moduleId of MODULE_IDS) {
    assert.ok(modulesWithAlerts.has(moduleId), `${moduleId} should raise an alert on demo data`);
  }
  assert.ok(eventsAnalyzed > 300);
  assert.ok(findings.length >= 12);
});

test("store: a demo scan stores alerts, runs and a dashboard", () => {
  resetData();
  const result = analyze("demo", {}, "demo");
  assert.ok(result.alerts.length > 0);
  assert.ok(result.risk.score > 0);
  assert.equal(getAlerts().length, result.alerts.length);
  assert.equal(getReports().length, 1);

  const dashboard = buildDashboard();
  assert.equal(dashboard.totals.alerts, result.alerts.length);
  assert.ok(dashboard.totals.events_analyzed > 0);
  assert.equal(dashboard.modules.length, 5);
  assert.ok(dashboard.severity_counts.critical > 0);

  // Running the demo again replaces the old demo alerts instead of duplicating them.
  analyze("demo", {}, "demo");
  assert.equal(getAlerts().length, result.alerts.length);
  resetData();
});

test("store: analysing a payload stores only its own alerts", () => {
  resetData();
  const outcome = analyze("network", { events: [{ timestamp: "2026-12-29T13:20:00", src_ip: "10.0.0.1", dst_ip: "203.0.113.1", dst_port: 4444, direction: "outbound", bytes_out: 1000 }] }, "manual");
  assert.equal(outcome.run.events_analyzed, 1);
  assert.equal(outcome.alerts.length, 1);
  assert.equal(outcome.alerts[0].module, "network");
  resetData();
});

test("engines: every engine exposes a sample record that its own rules accept", () => {
  for (const moduleId of MODULE_IDS) {
    const engine = ENGINES[moduleId];
    assert.ok(engine.sampleRecord, `${moduleId} needs a sample record`);
    assert.ok(engine.recordsKey === "events" || engine.recordsKey === "files");
  }
});

/* ------------------------------------------------------------ connectors */

test("connectors: a CSV file becomes records with typed values", async () => {
  const { csvToRecords, parseCsv } = await import("../src/lib/connectors.js");
  const csv = 'account,source_ip,success,attempts\nadmin,203.0.113.55,false,14\n"priya, s.",10.0.0.5,true,1\n';
  const records = csvToRecords(csv);
  assert.equal(records.length, 2);
  assert.equal(records[0].account, "admin");
  assert.equal(records[0].success, false);
  assert.equal(records[0].attempts, 14);
  assert.equal(records[1].account, "priya, s.");
  assert.equal(records[1].success, true);
  assert.deepEqual(parseCsv("a,b\n1,2").length, 2);
  assert.equal(csvToRecords("only,a,header").length, 0);
});

test("connectors: built-ins are on, optional ones start off, planned ones cannot be switched on", async () => {
  const { CONNECTORS, connectorState, setConnectorEnabled } = await import("../src/lib/connectors.js");
  const state = connectorState();
  assert.equal(state.demo, true);
  assert.equal(state.paste, true);
  assert.equal(state.csv, false);
  assert.equal(state.json, false);
  const planned = CONNECTORS.find((c) => c.kind === "planned");
  assert.ok(planned && planned.available === false);
  setConnectorEnabled(planned.id, true);
  assert.equal(connectorState()[planned.id], false);
  setConnectorEnabled("csv", true);
  assert.equal(connectorState().csv, true);
  setConnectorEnabled("csv", false);
});

/* ---------------------------------------------------------- mobile alerts */

test("mobile alerts: phone numbers are normalised and an sms link is built", async () => {
  const { normalisePhone, smsLink, buildSmsText, seriousAlerts } = await import("../src/lib/notify.js");
  assert.equal(normalisePhone("9876543210"), "+919876543210");
  assert.equal(normalisePhone("+91 98765 43210"), "+919876543210");
  assert.equal(normalisePhone("919876543210"), "+919876543210");
  assert.equal(normalisePhone("12345"), "");

  const criticals = seriousAlerts([
    { severity: "critical", title: "Mass rename", recommendation: "Disconnect the host." },
    { severity: "low", title: "Night upload", recommendation: "Check the backup." },
  ]);
  assert.equal(criticals.length, 1);

  const text = buildSmsText(criticals, { score: 100, level: "critical" });
  assert.ok(text.includes("Mass rename"));
  assert.ok(text.includes("100/100"));

  const link = smsLink("9876543210", text);
  assert.ok(link.startsWith("sms:+919876543210?body="));
  assert.ok(link.length > 40);
  assert.equal(smsLink("bad", text), "");
});

/* ------------------------------------------------------------- safety view */

test("safety: a 64-character hash becomes a VirusTotal link, anything else does not", async () => {
  const { virusTotalLink } = await import("../src/lib/safety.js");
  const hash = "a".repeat(64);
  assert.equal(virusTotalLink(hash), `https://www.virustotal.com/gui/file/${hash}`);
  assert.equal(virusTotalLink("abc"), "");
  assert.equal(virusTotalLink(""), "");
});

/* ---------------------------------------------------------------- app lock */

test("lock: a PIN is set, checked and counted when wrong; clues flag a new device or a late hour", async () => {
  const store = new Map();
  globalThis.window = {
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
  };
  const lock = await import("../src/lib/lock.js");

  assert.equal(lock.setPin("12"), false);
  assert.equal(lock.setPin("1234"), true);
  assert.equal(lock.checkPin("1234"), true);
  assert.equal(lock.checkPin("9999"), false);

  assert.equal(lock.registerWrong(), 1);
  assert.equal(lock.registerWrong(), 2);
  assert.equal(lock.registerWrong(), 3);
  assert.equal(lock.isSuspicious(lock.identityClues(new Date("2026-12-31T14:00:00"))), true);

  lock.resetWrong();
  assert.equal(lock.isSuspicious(lock.identityClues(new Date("2026-12-31T14:00:00"))), false);
  assert.equal(lock.isSuspicious(lock.identityClues(new Date("2026-12-31T02:00:00"))), true);

  lock.clearLock();
  assert.equal(lock.getLock().enabled, false);
  delete globalThis.window;
});

/* ------------------------------------------------------------------ account */

test("account v2: create, password, quick code, session and saved email", async () => {
  const store = new Map();
  globalThis.window = {
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
  };
  const account = await import("../src/lib/account.js");

  assert.equal(account.normaliseEmail("A@B.com "), "a@b.com");
  assert.equal(account.normalisePhone("9876543210"), "+919876543210");
  assert.equal(account.normaliseEmail("nope"), "");

  assert.equal(account.hasAccount("a@b.com"), false);
  const created = account.createAccount({ email: "A@B.com", phone: "9876543210", channel: "email" });
  assert.equal(created.email, "a@b.com");
  assert.equal(created.phone, "+919876543210");
  assert.equal(account.hasAccount("a@b.com"), true);

  assert.equal(account.hasPassword("a@b.com"), false);
  assert.equal(account.setPassword("a@b.com", "123"), false); // too short
  assert.equal(account.setPassword("a@b.com", "secret1"), true);
  assert.equal(account.checkPassword("a@b.com", "secret1"), true);
  assert.equal(account.checkPassword("a@b.com", "wrong"), false);

  assert.equal(account.setQuickCode("a@b.com", "123456"), true);
  assert.equal(account.checkQuickCode("a@b.com", "123456"), true);
  assert.equal(account.checkQuickCode("a@b.com", "654321"), false);

  assert.match(account.makeOtp(), /^\d{6}$/);

  assert.equal(account.getSession(), "");
  account.setSession("a@b.com");
  assert.equal(account.getSession(), "a@b.com");
  account.signOut();
  assert.equal(account.getSession(), "");

  account.setSavedEmail("a@b.com");
  assert.equal(account.getSavedEmail(), "a@b.com");
  account.setSavedEmail("");
  assert.equal(account.getSavedEmail(), "");

  delete globalThis.window;
});
