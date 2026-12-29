/**
 * Ransomware Activity Detection.
 *
 * Reads file-activity logs (create / modify / rename / delete) and looks for
 * the fingerprints of ransomware: a burst of file changes in a very short time,
 * mass renames to one new extension, encrypted-looking (high entropy) writes,
 * and deletion of backup or shadow-copy files.
 *
 * This engine only reads logs. It never deletes, locks or changes any file.
 */

import { byScoreDesc, makeFinding, num, toDate } from "./common.js";

export const MODULE = "ransomware";
export const MODULE_NAME = "Ransomware Activity Detection";

export const THRESHOLDS = {
  burstModifications: 50, // modified files in...
  burstWindowMin: 1, // ...one minute, per host
  massRenameFiles: 20, // renames to the same new extension...
  massRenameWindowMin: 5, // ...inside this window
  highEntropy: 7.2,
  highEntropyFiles: 10, // encrypted-looking writes needed to alert
  massDeleteFiles: 30,
  massDeleteWindowMin: 5,
};

export const BACKUP_KEYWORDS = ["shadow", "vssadmin", "backup", "wbadmin", "restore"];

const MODIFY_OPERATIONS = new Set(["modify", "write", "rename", "delete", "create"]);

function maxInWindow(times, windowMs) {
  let best = 0;
  let left = 0;
  for (let right = 0; right < times.length; right += 1) {
    while (times[right] - times[left] > windowMs) left += 1;
    best = Math.max(best, right - left + 1);
  }
  return best;
}

export function analyzeRansomware(events = []) {
  const findings = [];
  const list = (Array.isArray(events) ? events : []).filter(
    (event) => event && typeof event === "object",
  );
  if (list.length === 0) return findings;

  const timed = [];
  for (const event of list) {
    const date = toDate(event.timestamp);
    if (date) timed.push({ date, event });
  }
  timed.sort((a, b) => a.date - b.date);

  // ------------------------------------------------------------------ rule 1
  // Burst of file modifications on one host (mass-encryption speed).
  const modsByHost = new Map();
  for (const pair of timed) {
    if (!MODIFY_OPERATIONS.has(String(pair.event.operation || "").toLowerCase())) continue;
    const host = String(pair.event.host || "unknown");
    if (!modsByHost.has(host)) modsByHost.set(host, []);
    modsByHost.get(host).push(pair.date.getTime());
  }

  for (const [host, times] of modsByHost) {
    const best = maxInWindow(times, THRESHOLDS.burstWindowMin * 60 * 1000);
    if (best < THRESHOLDS.burstModifications) continue;

    findings.push(
      makeFinding({
        module: MODULE,
        title: "Rapid file modification burst",
        summary: `${host} changed ${best} files within ${THRESHOLDS.burstWindowMin} minute(s) - far faster than a person could work.`,
        score: 60 + Math.min(30, (best - THRESHOLDS.burstModifications) * 0.4),
        reasons: [
          `${best} file changes in ${THRESHOLDS.burstWindowMin} minute(s) (rule limit: ${THRESHOLDS.burstModifications}).`,
          "Ransomware encrypts files in a loop, so hundreds of files change in seconds.",
        ],
        evidence: {
          host,
          modifications_in_window: best,
          window_minutes: THRESHOLDS.burstWindowMin,
        },
        entity: host,
        recommendation:
          "Isolate the host from the network, keep the logs as evidence, and restore files from a clean backup. Do not pay the ransom.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 2
  // Mass rename to the same new extension (file.docx -> file.docx.locked).
  const renames = new Map();
  for (const pair of timed) {
    if (String(pair.event.operation || "").toLowerCase() !== "rename") continue;
    const newExt = String(pair.event.extension_after || "").toLowerCase();
    const oldExt = String(pair.event.extension_before || "").toLowerCase();
    if (!newExt || newExt === oldExt) continue;
    const key = `${pair.event.host || "unknown"}|${newExt}`;
    if (!renames.has(key)) renames.set(key, []);
    renames.get(key).push(pair.date.getTime());
  }

  for (const [key, times] of renames) {
    const [host, newExt] = key.split("|");
    const best = maxInWindow(times, THRESHOLDS.massRenameWindowMin * 60 * 1000);
    if (best < THRESHOLDS.massRenameFiles) continue;

    findings.push(
      makeFinding({
        module: MODULE,
        title: `Mass rename to '${newExt}' extension`,
        summary: `${host} renamed ${best} files to the new extension '${newExt}' within ${THRESHOLDS.massRenameWindowMin} minutes.`,
        score: 75 + Math.min(20, (best - THRESHOLDS.massRenameFiles) * 0.3),
        reasons: [
          `${best} files got the same new extension '${newExt}' (rule limit: ${THRESHOLDS.massRenameFiles}).`,
          "Adding one new extension to many files is exactly what ransomware does after encrypting them.",
        ],
        evidence: {
          host,
          new_extension: newExt,
          renamed_files: best,
          window_minutes: THRESHOLDS.massRenameWindowMin,
        },
        entity: host,
        recommendation:
          "Treat this host as under ransomware attack: disconnect it, preserve the evidence and restore from backup.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 3
  // Many high-entropy writes (encrypted data being written).
  const entropyHits = new Map();
  for (const pair of timed) {
    const entropy = num(pair.event.entropy);
    if (entropy < THRESHOLDS.highEntropy) continue;
    const host = String(pair.event.host || "unknown");
    if (!entropyHits.has(host)) entropyHits.set(host, []);
    entropyHits.get(host).push(entropy);
  }

  for (const [host, values] of entropyHits) {
    if (values.length < THRESHOLDS.highEntropyFiles) continue;
    const average = values.reduce((a, b) => a + b, 0) / values.length;
    findings.push(
      makeFinding({
        module: MODULE,
        title: "Many encrypted-looking file writes",
        summary: `${host} wrote ${values.length} files with high entropy (average ${average.toFixed(2)} out of 8).`,
        score: 55 + Math.min(25, (values.length - THRESHOLDS.highEntropyFiles) * 0.5),
        reasons: [
          `${values.length} writes had entropy of at least ${THRESHOLDS.highEntropy} (rule limit: ${THRESHOLDS.highEntropyFiles} files).`,
          "Normal documents are not this scrambled; encrypted files usually are.",
        ],
        evidence: {
          host,
          high_entropy_writes: values.length,
          average_entropy: Number(average.toFixed(2)),
        },
        entity: host,
        recommendation: "Check which folders these writes went to and whether a backup was running.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 4
  // Backup or shadow-copy deletion attempts.
  const backupHits = timed.filter((pair) => {
    const path = String(pair.event.path || "").toLowerCase();
    const operation = String(pair.event.operation || "").toLowerCase();
    return (
      ["delete", "rename", "modify", "execute"].includes(operation) &&
      BACKUP_KEYWORDS.some((keyword) => path.includes(keyword))
    );
  });

  if (backupHits.length) {
    const hosts = [...new Set(backupHits.map((pair) => String(pair.event.host || "unknown")))];
    findings.push(
      makeFinding({
        module: MODULE,
        title: "Backup or shadow-copy files being touched",
        summary: `${backupHits.length} action(s) on backup or shadow-copy paths from ${hosts.slice(0, 3).join(", ")}.`,
        score: 92,
        reasons: [
          "The activity touches backup or shadow-copy paths (for example 'vssadmin' or 'shadow').",
          "Ransomware deletes backups first so the victim cannot restore files.",
        ],
        evidence: {
          hosts: hosts.slice(0, 5),
          actions: backupHits.length,
          sample_paths: backupHits.slice(0, 5).map((pair) => String(pair.event.path)),
        },
        entity: hosts[0],
        recommendation:
          "This is a strong ransomware warning: disconnect the host immediately, keep a separate offline backup and tell your security team.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 5
  // Mass deletion.
  const deletesByHost = new Map();
  for (const pair of timed) {
    if (String(pair.event.operation || "").toLowerCase() !== "delete") continue;
    const host = String(pair.event.host || "unknown");
    if (!deletesByHost.has(host)) deletesByHost.set(host, []);
    deletesByHost.get(host).push(pair.date.getTime());
  }

  for (const [host, times] of deletesByHost) {
    const best = maxInWindow(times, THRESHOLDS.massDeleteWindowMin * 60 * 1000);
    if (best < THRESHOLDS.massDeleteFiles) continue;
    findings.push(
      makeFinding({
        module: MODULE,
        title: "Mass file deletion",
        summary: `${host} deleted ${best} files within ${THRESHOLDS.massDeleteWindowMin} minutes.`,
        score: 65 + Math.min(20, (best - THRESHOLDS.massDeleteFiles) * 0.5),
        reasons: [
          `${best} deletions in ${THRESHOLDS.massDeleteWindowMin} minutes (rule limit: ${THRESHOLDS.massDeleteFiles}).`,
          "Bulk deletion can be part of an attack, or a careless cleanup - both need a check.",
        ],
        evidence: {
          host,
          deletions_in_window: best,
          window_minutes: THRESHOLDS.massDeleteWindowMin,
        },
        entity: host,
        recommendation: "Find out what process deleted the files and whether a backup exists.",
      }),
    );
  }

  findings.sort(byScoreDesc);
  return findings;
}
