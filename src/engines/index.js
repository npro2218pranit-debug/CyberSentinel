/**
 * CyberSentinel detection engines.
 *
 * Every engine is a plain function: it takes a list of log records (objects)
 * and returns a list of explainable findings. Pure functions make the engines
 * easy to test and easy to swap for a trained model later.
 */

import { analyzeDataTheft } from "./dataTheft.js";
import { analyzeFiles } from "./malware.js";
import { analyzeNetwork } from "./network.js";
import { analyzePassword } from "./passwordAttack.js";
import { analyzeRansomware } from "./ransomware.js";

export { correlate, MODULE_NAMES, MODULE_WEIGHTS, MODULE_ADVICE, METHOD_NOTE, DISCLAIMER } from "./correlation.js";
export { formatBytes, severityFor, clampScore, SEVERITY_ORDER, SEVERITY_LABEL } from "./common.js";

/**
 * The single place that maps a module id to its analysis function, the payload
 * key it expects, and the words the dashboard shows.
 */
export const ENGINES = {
  network: {
    id: "network",
    name: "Network Threat Detection",
    short: "Network",
    description:
      "Reads network connection logs for risky ports, huge outbound uploads, fan-out contacts and port sweeps.",
    recordsKey: "events",
    analyze: analyzeNetwork,
    sampleRecord: {
      timestamp: "2026-12-29T10:15:00",
      src_ip: "10.10.4.23",
      dst_ip: "203.0.113.77",
      dst_port: 4444,
      protocol: "TCP",
      direction: "outbound",
      bytes_out: 7340032,
      duration_seconds: 12,
    },
  },
  malware: {
    id: "malware",
    name: "Malware File Detection",
    short: "Malware",
    description:
      "Checks file metadata only - extension, double extension, macros, entropy, signature - and never executes a file.",
    recordsKey: "files",
    analyze: analyzeFiles,
    sampleRecord: {
      filename: "invoice_2026.pdf.exe",
      extension: ".exe",
      size_bytes: 831488,
      entropy: 7.85,
      signed: false,
      has_macro: false,
      hidden: false,
      sha256: null,
    },
  },
  data_theft: {
    id: "data_theft",
    name: "Data Theft Detection",
    short: "Data Theft",
    description:
      "Reads data-transfer logs for very large transfers, untrusted destinations, bulk copies, USB copies and night-time uploads.",
    recordsKey: "events",
    analyze: analyzeDataTheft,
    sampleRecord: {
      timestamp: "2026-12-29T23:40:00",
      user: "priya.sharma",
      bytes: 1288490188,
      destination: "mega.nz",
      destination_type: "external",
      destination_trusted: false,
      channel: "cloud",
      files_count: 940,
    },
  },
  password: {
    id: "password",
    name: "Password Attack Detection",
    short: "Password Attacks",
    description:
      "Reads authentication logs for brute-force bursts, password spraying, distributed attempts and suspicious successes.",
    recordsKey: "events",
    analyze: analyzePassword,
    sampleRecord: {
      timestamp: "2026-12-29T02:10:00",
      account: "admin",
      source_ip: "203.0.113.55",
      success: false,
    },
  },
  ransomware: {
    id: "ransomware",
    name: "Ransomware Activity Detection",
    short: "Ransomware",
    description:
      "Reads file-activity logs for rapid modification bursts, mass renames to one extension, high-entropy writes and backup deletion.",
    recordsKey: "events",
    analyze: analyzeRansomware,
    sampleRecord: {
      timestamp: "2026-12-29T09:31:05",
      host: "WS-014",
      user: "priya.sharma",
      path: "C:/Users/priya/Documents/report.docx",
      operation: "modify",
      extension_before: ".docx",
      extension_after: ".docx",
      entropy: 7.9,
    },
  },
};

export const MODULE_IDS = Object.keys(ENGINES);

/** Run one engine on its payload and return its findings. */
export function runEngine(moduleId, payload = {}) {
  const engine = ENGINES[moduleId];
  if (!engine) throw new Error(`Unknown module: ${moduleId}`);
  const records = payload[engine.recordsKey];
  if (records !== undefined && !Array.isArray(records)) {
    throw new Error(`payload.${engine.recordsKey} must be an array of records`);
  }
  return engine.analyze(records || []);
}

/** Run every engine over a {moduleId: payload} object. */
export function runAll(datasets = {}) {
  const findings = [];
  let eventsAnalyzed = 0;
  for (const moduleId of MODULE_IDS) {
    const payload = datasets[moduleId] || {};
    const records = payload[ENGINES[moduleId].recordsKey] || [];
    eventsAnalyzed += records.length;
    findings.push(...ENGINES[moduleId].analyze(records));
  }
  return { findings, eventsAnalyzed };
}
