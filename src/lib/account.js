/**
 * Local accounts — email + mobile, with a one-time code.
 *
 * Honest scope: there is no server, so the code cannot really be emailed or
 * texted. It is made here, shown on screen (and offered as an sms: link), and
 * the account lives only in this browser's localStorage. It is a friendly
 * front door for the dashboard, not real authentication.
 */

const ACCOUNTS_KEY = "cybersentinel.accounts.v1";
const SESSION_KEY = "cybersentinel.session.v1";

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

export function getAccount(email) {
  const key = normaliseEmail(email);
  return key ? readAccounts()[key] || null : null;
}

/** Create an account (if it is new) and return it. */
export function signUp(email, phone) {
  const key = normaliseEmail(email);
  if (!key) return null;
  const accounts = readAccounts();
  if (accounts[key]) return accounts[key];

  const digits = String(phone || "").replace(/\D/g, "");
  accounts[key] = {
    email: key,
    phone: digits.length === 10 ? `+91${digits}` : digits ? `+${digits}` : "",
    createdAt: new Date().toISOString(),
  };
  writeAccounts(accounts);
  return accounts[key];
}

export function hasAccount(email) {
  return Boolean(getAccount(email));
}

/** Six-digit code, made locally for this sign-in. */
export function makeOtp() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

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
