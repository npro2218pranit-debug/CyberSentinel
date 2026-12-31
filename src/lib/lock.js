/**
 * App lock — a PIN screen for CyberSentinel itself, with a "guard agent" that
 * looks at a few clues before it lets someone in.
 *
 * Honest scope: this locks the CyberSentinel dashboard. A web page cannot stop
 * another program, block a bank login or stop a virus install — the browser
 * sandbox does not allow that. It can only lock its own screen.
 */

const LOCK_KEY = "cybersentinel.lock.v1";
const DEVICE_KEY = "cybersentinel.device.v1";

/** FNV-1a — enough to keep the PIN out of plain sight on this device. */
function hash(text) {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16);
}

function read() {
  try {
    const raw = window.localStorage.getItem(LOCK_KEY);
    if (raw) {
      const saved = JSON.parse(raw);
      return {
        enabled: Boolean(saved.enabled),
        pinHash: String(saved.pinHash || ""),
        device: String(saved.device || ""),
        wrong: Number(saved.wrong) || 0,
      };
    }
  } catch {
    // Storage blocked: lock state lasts for this session only.
  }
  return { enabled: false, pinHash: "", device: "", wrong: 0 };
}

function write(patch) {
  const next = { ...read(), ...patch };
  try {
    window.localStorage.setItem(LOCK_KEY, JSON.stringify(next));
  } catch {
    // ignore
  }
  return next;
}

/** A random id for this browser, so the agent can spot a "new device". */
export function deviceId() {
  try {
    let id = window.localStorage.getItem(DEVICE_KEY);
    if (!id) {
      id = Math.random().toString(36).slice(2, 10);
      window.localStorage.setItem(DEVICE_KEY, id);
    }
    return id;
  } catch {
    return "";
  }
}

export function getLock() {
  return read();
}

export function setPin(pin) {
  if (!/^\d{4,6}$/.test(String(pin))) return false;
  write({ pinHash: hash(String(pin)), enabled: true, device: deviceId(), wrong: 0 });
  return true;
}

export function clearLock() {
  write({ enabled: false, pinHash: "", wrong: 0 });
}

export function checkPin(pin) {
  return read().pinHash === hash(String(pin));
}

export function registerWrong() {
  const next = read().wrong + 1;
  write({ wrong: next });
  return next;
}

export function resetWrong() {
  write({ wrong: 0 });
}

/** Six-digit code for the "verify with your phone" step. */
export function makeCode() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

/** What the guard agent looks at before letting someone in. */
export function identityClues(now = new Date()) {
  const lock = read();
  const hour = now.getHours();
  return {
    wrongAttempts: lock.wrong || 0,
    night: hour >= 22 || hour < 6,
    newDevice: Boolean(lock.device) && lock.device !== deviceId(),
  };
}

/** Any clue is enough to ask for the phone code as a second check. */
export function isSuspicious(clues) {
  return clues.wrongAttempts >= 3 || clues.night || clues.newDevice;
}
