/**
 * Safety check — what CyberSentinel can honestly verify about its own
 * protection, right now, in this tab.
 *
 * It cannot be an antivirus: a web page cannot scan your disk, watch other
 * programs or block anything. What it CAN do is check that this page is
 * served safely and that nothing external is loaded.
 */

function readCsp() {
  try {
    const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    return meta ? meta.getAttribute("content") || "" : "";
  } catch {
    return "";
  }
}

function countThirdPartyRequests() {
  try {
    const entries = performance.getEntriesByType("resource");
    return entries.filter((entry) => {
      try {
        return new URL(entry.name).origin !== window.location.origin;
      } catch {
        return false;
      }
    }).length;
  } catch {
    return 0;
  }
}

function storageWorks() {
  try {
    window.localStorage.setItem("__cybersentinel_test", "1");
    window.localStorage.removeItem("__cybersentinel_test");
    return true;
  } catch {
    return false;
  }
}

/** Returns [{ id, ok }] — the UI turns each id into text from the language files. */
export function runSafetyChecks() {
  const location = (typeof window !== "undefined" && window.location) || { protocol: "", hostname: "" };
  const secure = location.protocol === "https:";
  const local = ["localhost", "127.0.0.1"].includes(location.hostname);
  const csp = readCsp();

  return [
    { id: "https", ok: secure || local },
    { id: "csp", ok: csp.length > 0 },
    { id: "network", ok: /connect-src\s+'none'/.test(csp) },
    { id: "thirdParty", ok: countThirdPartyRequests() === 0 },
    { id: "storage", ok: storageWorks() },
  ];
}

/** VirusTotal lookup link for a SHA-256 hash (opens in a new tab). */
export function virusTotalLink(hash) {
  const clean = String(hash || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(clean)) return "";
  return `https://www.virustotal.com/gui/file/${clean}`;
}
