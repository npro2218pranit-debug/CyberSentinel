/**
 * CyberSentinel accounts (reboot) — email + mobile, password, quick code.
 *
 * The account lives in this browser's localStorage. The session is also per
 * browser: sign in on this computer and you stay signed in here; open the app
 * on another device and the login page appears (there is no server to sync).
 */

const ACCOUNTS_KEY = "cybersentinel.accounts.v2";
const SESSION_KEY = "cybersentinel.session.v2";
const SAVED_EMAIL_KEY = "cybersentinel.savedemail.v1";

function hash(text) {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16);
}

function readAccounts() {
  try {
    const raw = window.localStorage.getItem(ACCOUNTS_KEY);
    if (raw) return JSON.parse(raw) || {};
  } catch {
    // storage blocked
  }
  return {};
}

function writeAccounts(accounts) {
  try {
    window.localStorage.setItem(ACCOUNTS_KEY, JSON.stringify(accounts));
  } catch {
    // ignore
  }
}

export function normaliseEmail(value) {
  const email = String(value || "").trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : "";
}

export function normalisePhone(value) {
  const digits = String(value || "").replace(/\D/g, "");
  if (digits.length === 10) return `+91${digits}`;
  if (digits.length >= 11 && digits.length <= 15) return `+${digits}`;
  return "";
}

export function getAccount(email) {
  const key = normaliseEmail(email);
  return key ? readAccounts()[key] || null : null;
}

export function hasAccount(email) {
  return Boolean(getAccount(email));
}

/** Create the account (does nothing if it already exists). */
export function createAccount({ email, phone, channel }) {
  const key = normaliseEmail(email);
  if (!key) return null;

  const accounts = readAccounts();
  if (!accounts[key]) {
    accounts[key] = {
      email: key,
      phone: normalisePhone(phone),
      channel: channel === "phone" ? "phone" : "email",
      passwordHash: "",
      quickCodeHash: "",
      createdAt: new Date().toISOString(),
    };
    writeAccounts(accounts);
  }
  return accounts[key];
}

/* ------------------------------------------------------------------ password */

export function hasPassword(email) {
  const account = getAccount(email);
  return Boolean(account && account.passwordHash);
}

export function setPassword(email, password) {
  const key = normaliseEmail(email);
  if (!key || String(password).length < 6) return false;
  const accounts = readAccounts();
  if (!accounts[key]) return false;
  accounts[key].passwordHash = hash(String(password));
  writeAccounts(accounts);
  return true;
}

export function checkPassword(email, password) {
  const account = getAccount(email);
  return Boolean(account && account.passwordHash) && account.passwordHash === hash(String(password));
}

/* ---------------------------------------------------------------- quick code */

export function setQuickCode(email, code) {
  const key = normaliseEmail(email);
  const accounts = readAccounts();
  if (!key || !accounts[key]) return false;
  accounts[key].quickCodeHash = hash(String(code));
  writeAccounts(accounts);
  return true;
}

export function checkQuickCode(email, code) {
  const account = getAccount(email);
  return Boolean(account && account.quickCodeHash) && account.quickCodeHash === hash(String(code));
}

/* ------------------------------------------------------------------- session */

export function getSession() {
  try {
    const email = window.localStorage.getItem(SESSION_KEY);
    return email && hasAccount(email) ? email : "";
  } catch {
    return "";
  }
}

export function setSession(email) {
  try {
    window.localStorage.setItem(SESSION_KEY, email);
  } catch {
    // ignore
  }
}

export function signOut() {
  try {
    window.localStorage.removeItem(SESSION_KEY);
  } catch {
    // ignore
  }
}

/* -------------------------------------------------------------- saved email */

export function getSavedEmail() {
  try {
    return window.localStorage.getItem(SAVED_EMAIL_KEY) || "";
  } catch {
    return "";
  }
}

export function setSavedEmail(email) {
  try {
    if (email) window.localStorage.setItem(SAVED_EMAIL_KEY, email);
    else window.localStorage.removeItem(SAVED_EMAIL_KEY);
  } catch {
    // ignore
  }
}

/** Six-digit one-time code. */
export function makeOtp() {
  return String(Math.floor(100000 + Math.random() * 900000));
}
