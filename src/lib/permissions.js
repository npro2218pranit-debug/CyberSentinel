/**
 * Permissions — what CyberSentinel is allowed to touch, set by the user.
 *
 *   computer : scan files / folders the user picked
 *   email    : send notification emails (via the EmailJS settings)
 *   scan     : run a scan at all
 *
 * All three start ON and can be switched off in Connectors -> Permissions.
 */

const STORAGE_KEY = "cybersentinel.permissions.v1";

export const PERMISSIONS = [
  { id: "computer", nameKey: "perm.computer.name", descKey: "perm.computer.desc" },
  { id: "email", nameKey: "perm.email.name", descKey: "perm.email.desc" },
  { id: "scan", nameKey: "perm.scan.name", descKey: "perm.scan.desc" },
];

let cache = null;

export function getPermissions() {
  if (cache) return cache;
  const state = { computer: true, email: true, scan: true };
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) Object.assign(state, JSON.parse(raw));
  } catch {
    // storage blocked: defaults apply
  }
  cache = state;
  return state;
}

export function setPermission(id, allowed) {
  const state = getPermissions();
  state[id] = Boolean(allowed);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // ignore
  }
  return state;
}

export function isAllowed(id) {
  return Boolean(getPermissions()[id]);
}
