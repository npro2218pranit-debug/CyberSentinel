/**
 * Browser-side data store for CyberSentinel.
 *
 * There is no server: the whole app runs in the browser. Alerts and analysis
 * runs are kept in the browser's localStorage (a small built-in database), so
 * the dashboard remembers your last scan after a refresh. If storage is blocked
 * the app still works - it just keeps the data in memory for this session.
 */

import { ENGINES, MODULE_IDS, correlate, runAll, runEngine } from "../engines/index.js";
import { buildDemoDatasets } from "./demoData.js";

const STORAGE_KEY = "cybersentinel.state.v1";
const MAX_ALERTS = 600;
const MAX_RUNS = 60;

function emptyState() {
  return { alerts: [], runs: [], nextRunId: 1, version: 1 };
}

let cache = null;

function hasStorage() {
  try {
    return typeof window !== "undefined" && Boolean(window.localStorage);
  } catch {
    return false;
  }
}

function getState() {
  if (cache) return cache;
  if (hasStorage()) {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && Array.isArray(parsed.alerts) && Array.isArray(parsed.runs)) {
          cache = { ...emptyState(), ...parsed };
          return cache;
        }
      }
    } catch {
      // Corrupt or blocked storage: fall through to a fresh state.
    }
  }
  cache = emptyState();
  return cache;
}

function persist() {
  if (!hasStorage()) return;
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(cache));
  } catch {
    // Storage full or blocked: keep working in memory.
  }
}

function nowMs() {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

/* ------------------------------------------------------------------ actions */

/**
 * Run one detection engine (or the full demo scan with moduleId "demo").
 * Returns { run, risk, alerts } and stores everything in the local database.
 */
export function analyze(moduleId, payload = {}, source = "manual") {
  const state = getState();
  const startedAt = nowMs();

  let findings = [];
  let eventsAnalyzed = 0;

  if (moduleId === "demo") {
    const datasets = buildDemoDatasets();
    const result = runAll(datasets);
    findings = result.findings;
    eventsAnalyzed = result.eventsAnalyzed;
  } else {
    const engine = ENGINES[moduleId];
    if (!engine) throw new Error(`Unknown module: ${moduleId}`);
    findings = runEngine(moduleId, payload);
    eventsAnalyzed = (payload[engine.recordsKey] || []).length;
  }

  const risk = correlate(findings, eventsAnalyzed);
  const durationMs = Math.max(1, Math.round(nowMs() - startedAt));
  const createdAt = new Date().toISOString();

  const run = {
    id: state.nextRunId,
    created_at: createdAt,
    module: moduleId,
    source,
    events_analyzed: eventsAnalyzed,
    alerts_created: findings.length,
    risk_score: risk.score,
    risk_level: risk.level,
    risk,
    duration_ms: durationMs,
  };
  state.nextRunId += 1;

  const alerts = findings.map((finding) => ({
    ...finding,
    run_id: run.id,
    source,
    created_at: createdAt,
  }));

  if (moduleId === "demo") {
    // A new demo scan replaces the previous demo results, so the dashboard
    // does not pile up duplicates. Manually analysed alerts are kept.
    state.alerts = state.alerts.filter((alert) => alert.source !== "demo");
    state.runs = state.runs.filter((item) => item.source !== "demo");
  }

  state.alerts = [...alerts, ...state.alerts].slice(0, MAX_ALERTS);
  state.runs = [run, ...state.runs].slice(0, MAX_RUNS);
  persist();

  return { run, risk, alerts };
}

/** Run the safe demo scan (synthetic data, no real system touched). */
export function runDemoScan() {
  return analyze("demo", {}, "demo");
}

/** Remove every stored alert and run. */
export function resetData() {
  cache = emptyState();
  persist();
  return cache;
}

/* ------------------------------------------------------------------ readers */

export function getAlerts({ severity = "all", module = "all", search = "" } = {}) {
  const query = search.trim().toLowerCase();
  return getState().alerts.filter((alert) => {
    if (severity === "verybad") {
      if (alert.severity !== "critical" && alert.severity !== "high") return false;
    } else if (severity !== "all" && alert.severity !== severity) return false;
    if (module !== "all" && alert.module !== module) return false;
    if (query) {
      const haystack = `${alert.title} ${alert.summary} ${alert.entity}`.toLowerCase();
      if (!haystack.includes(query)) return false;
    }
    return true;
  });
}

export function getReports() {
  return getState().runs;
}

export function getReport(runId) {
  const state = getState();
  const report = state.runs.find((run) => run.id === runId);
  if (!report) return null;
  return { report, alerts: state.alerts.filter((alert) => alert.run_id === runId) };
}

export function getAlert(alertId) {
  return getState().alerts.find((alert) => alert.id === alertId) || null;
}

export function exportState() {
  return JSON.stringify(getState(), null, 2);
}

/** Everything the dashboard needs, computed from the stored alerts. */
export function buildDashboard() {
  const state = getState();
  const alerts = state.alerts;

  const severityCounts = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const alert of alerts) {
    severityCounts[alert.severity] = (severityCounts[alert.severity] || 0) + 1;
  }

  const eventsAnalyzed = state.runs.reduce((sum, run) => sum + (run.events_analyzed || 0), 0);
  const risk = correlate(alerts, eventsAnalyzed);

  const modules = MODULE_IDS.map((moduleId) => {
    const engine = ENGINES[moduleId];
    const list = alerts.filter((alert) => alert.module === moduleId);
    const top = list.reduce((best, alert) => (!best || alert.score > best.score ? alert : best), null);
    const lastRun = state.runs.find((run) => run.module === moduleId || run.module === "demo");
    return {
      id: moduleId,
      name: engine.name,
      short: engine.short,
      description: engine.description,
      recordsKey: engine.recordsKey,
      alerts: list.length,
      top_severity: top ? top.severity : null,
      top_score: top ? top.score : 0,
      last_run_at: lastRun ? lastRun.created_at : null,
      status: list.length > 0 ? "alert" : "clear",
    };
  });

  return {
    generated_at: new Date().toISOString(),
    risk,
    severity_counts: severityCounts,
    totals: {
      events_analyzed: eventsAnalyzed,
      alerts: alerts.length,
      runs: state.runs.length,
      last_scan_at: state.runs[0] ? state.runs[0].created_at : null,
    },
    modules,
    recent_alerts: alerts.slice(0, 8),
    system: {
      // codes, not words: the UI translates them (see messages.js)
      engine_mode: "rule-based",
      storage: hasStorage() ? "local" : "memory",
      runs_stored: state.runs.length,
      alerts_stored: alerts.length,
      processing: "browser",
    },
  };
}
