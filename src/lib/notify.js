/**
 * Mobile alerts — a saved phone number and a ready-to-send SMS.
 *
 * Honest limit: a browser page cannot send an SMS by itself (that needs a
 * server and an SMS gateway). What it can do is prepare the message and hand
 * it to the phone's own SMS app through an `sms:` link, so one tap sends it.
 */

const STORAGE_KEY = "cybersentinel.alerts.v1";

/** Accepts 98xxxxxxxx, +91 98xxxxxxxx or 9198xxxxxxxx -> +91XXXXXXXXXX. */
export function normalisePhone(value) {
  const digits = String(value || "").replace(/\D/g, "");
  if (digits.length === 10) return `+91${digits}`;
  if (digits.length === 12 && digits.startsWith("91")) return `+${digits}`;
  if (digits.length >= 11 && digits.length <= 15) return `+${digits}`;
  return "";
}

export function getAlertSettings() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const saved = JSON.parse(raw);
      return { phone: typeof saved.phone === "string" ? saved.phone : "" };
    }
  } catch {
    // Storage blocked: no saved number.
  }
  return { phone: "" };
}

export function setAlertSettings({ phone }) {
  const next = { phone: normalisePhone(phone) };
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Storage blocked: the number lasts for this session only.
  }
  return next;
}

/** The alerts worth waking someone up for. */
export function seriousAlerts(alerts = []) {
  return alerts.filter((alert) => alert.severity === "critical");
}

/** The SMS text: count, risk, the worst alert and what to do about it. */
export function buildSmsText(alerts, risk) {
  if (!alerts || alerts.length === 0) return "";
  const top = alerts[0];
  const score = risk ? `${risk.score}/100 (${String(risk.level).toUpperCase()})` : "";
  return (
    `CyberSentinel ALERT: ${alerts.length} critical alert(s)` +
    (score ? `, risk ${score}` : "") +
    `. Top: ${top.title}. Action: ${top.recommendation}`
  ).slice(0, 480);
}

/** sms:+91XXXXXXXXXX?body=... — opens the phone's SMS app, prefilled. */
export function smsLink(phone, text) {
  const number = normalisePhone(phone);
  if (!number) return "";
  return `sms:${number}?body=${encodeURIComponent(text)}`;
}
