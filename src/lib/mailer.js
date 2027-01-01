/**
 * Code delivery — EmailJS (a browser-friendly email service).
 *
 * A static site cannot send email by itself. EmailJS is a free service that
 * lets a page send a template email from the browser with a public key.
 * Put your three EmailJS values in the app's "Email service" panel (or the
 * defaults below) and the sign-up code really goes to the inbox.
 *
 *   https://dashboard.emailjs.com -> Email Services (Gmail), Email Templates,
 *   Account -> General -> Public key
 */

const SETTINGS_KEY = "cybersentinel.mailer.v1";
const ENDPOINT = "https://api.emailjs.com/api/v1.0/email/send";

function readSettings() {
  try {
    const raw = window.localStorage.getItem(SETTINGS_KEY);
    if (raw) return JSON.parse(raw) || {};
  } catch {
    // storage blocked
  }
  return {};
}

export function getMailerSettings() {
  const saved = readSettings();
  return {
    serviceId: String(saved.serviceId || ""),
    templateId: String(saved.templateId || ""),
    publicKey: String(saved.publicKey || ""),
  };
}

export function setMailerSettings(next) {
  const clean = {
    serviceId: String(next.serviceId || "").trim(),
    templateId: String(next.templateId || "").trim(),
    publicKey: String(next.publicKey || "").trim(),
  };
  try {
    window.localStorage.setItem(SETTINGS_KEY, JSON.stringify(clean));
  } catch {
    // ignore
  }
  return clean;
}

export function mailerConfigured() {
  const s = getMailerSettings();
  return Boolean(s.serviceId && s.templateId && s.publicKey);
}

/** Send any message to an email address through the EmailJS template. */
export async function sendEmail(toEmail, subject, message, code = "") {
  const s = getMailerSettings();
  if (!s.serviceId || !s.templateId || !s.publicKey) {
    return { ok: false, reason: "not-configured" };
  }

  try {
    const response = await fetch(ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        service_id: s.serviceId,
        template_id: s.templateId,
        user_id: s.publicKey,
        template_params: { to_email: toEmail, subject, message, code },
      }),
    });
    return response.ok ? { ok: true, reason: "" } : { ok: false, reason: `service said ${response.status}` };
  } catch (error) {
    return { ok: false, reason: error.message || "network error" };
  }
}

/** Send the 6-digit code to an email address. Returns { ok, reason }. */
export async function sendCodeEmail(toEmail, code) {
  return sendEmail(
    toEmail,
    "CyberSentinel security code",
    `Your CyberSentinel code is ${code}. It expires in 10 minutes. If you did not ask for it, ignore this email.`,
    code,
  );
}
