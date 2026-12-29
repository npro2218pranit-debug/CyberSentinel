/**
 * Shared helpers for the CyberSentinel detection engines.
 *
 * A "finding" is one explainable alert produced by a rule. Every finding
 * carries the reasons it fired, the evidence it looked at, and a plain-language
 * recommendation, so the dashboard can always answer "why was this flagged?".
 */

export const SEVERITY_ORDER = ["low", "medium", "high", "critical"];

export const SEVERITY_LABEL = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

/** Keep a risk score inside 0-100 and return a whole number. */
export function clampScore(value) {
  return Math.max(0, Math.min(100, Math.round(Number(value) || 0)));
}

/** Turn a 0-100 score into a severity band. */
export function severityFor(score) {
  if (score >= 75) return "critical";
  if (score >= 50) return "high";
  if (score >= 25) return "medium";
  return "low";
}

/** Read a timestamp (ISO string or Date) and return a Date, or null. */
export function toDate(value) {
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  if (value === null || value === undefined) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** Convert a value to a number without crashing on bad input. */
export function num(value, fallback = 0) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

/** Make a byte count readable: 1258291200 -> "1.2 GB". */
export function formatBytes(value) {
  let size = num(value);
  const units = ["B", "KB", "MB", "GB", "TB"];
  for (let i = 0; i < units.length; i += 1) {
    if (Math.abs(size) < 1024 || i === units.length - 1) {
      return i === 0 ? `${Math.round(size)} B` : `${size.toFixed(1)} ${units[i]}`;
    }
    size /= 1024;
  }
  return `${size.toFixed(1)} TB`;
}

let idCounter = 0;
function nextId() {
  idCounter += 1;
  const random = Math.random().toString(36).slice(2, 8);
  return `f-${Date.now().toString(36)}-${idCounter}-${random}`;
}

/**
 * Build a finding object with the severity already filled in.
 * Every engine returns findings in this shape.
 */
export function makeFinding({
  module,
  title,
  summary,
  score,
  reasons,
  evidence,
  entity,
  recommendation,
}) {
  const safeScore = clampScore(score);
  return {
    id: nextId(),
    module,
    title,
    summary,
    score: safeScore,
    severity: severityFor(safeScore),
    reasons: reasons.filter(Boolean),
    evidence: evidence || {},
    entity: entity || "unknown",
    recommendation: recommendation || "",
  };
}

/** Sort findings from the most serious to the least serious. */
export function byScoreDesc(a, b) {
  return b.score - a.score;
}
