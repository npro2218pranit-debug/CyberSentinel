/**
 * Data Theft Detection.
 *
 * Reads authorised data-transfer logs and flags transfers that look like data
 * leaving the organisation without permission: very large uploads, transfers
 * to untrusted external destinations, bulk file copies, USB copies and
 * night-time transfers. It always shows the amount of data involved.
 */

import { byScoreDesc, formatBytes, makeFinding, num, toDate } from "./common.js";

export const MODULE = "data_theft";
export const MODULE_NAME = "Data Theft Detection";

export const THRESHOLDS = {
  largeTransferBytes: 100 * 1024 * 1024, // 100 MB in one transfer
  dailyTotalBytes: 500 * 1024 * 1024, // 500 MB per user per day
  manyFiles: 200, // files copied in one transfer
  offHoursStart: 22,
  offHoursEnd: 6,
  offHoursMinBytes: 20 * 1024 * 1024,
  usbMinBytes: 50 * 1024 * 1024,
};

function isOffHours(date) {
  const hour = date.getHours();
  return hour >= THRESHOLDS.offHoursStart || hour < THRESHOLDS.offHoursEnd;
}

function isExternal(event) {
  return String(event.destination_type || "external").toLowerCase() !== "internal";
}

function isTrusted(event) {
  return Boolean(event.destination_trusted);
}

function groupBy(list, keyFn) {
  const map = new Map();
  for (const item of list) {
    const key = keyFn(item);
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(item);
  }
  return map;
}

function timeLabel(date) {
  return date.toTimeString().slice(0, 5); // HH:MM
}

export function analyzeDataTheft(events = []) {
  const findings = [];
  const list = (Array.isArray(events) ? events : []).filter(
    (event) => event && typeof event === "object",
  );
  if (list.length === 0) return findings;

  // ------------------------------------------------------------------ rule 1
  // One large transfer to an untrusted external destination.
  const large = groupBy(
    list.filter(
      (event) =>
        num(event.bytes) >= THRESHOLDS.largeTransferBytes &&
        isExternal(event) &&
        !isTrusted(event),
    ),
    (event) => String(event.user || "unknown"),
  );

  for (const [user, group] of large) {
    const total = group.reduce((sum, event) => sum + num(event.bytes), 0);
    const biggest = Math.max(...group.map((event) => num(event.bytes)));
    const score =
      55 +
      Math.min(
        30,
        8 * (group.length - 1) + (total / THRESHOLDS.largeTransferBytes - 1) * 3,
      );

    findings.push(
      makeFinding({
        module: MODULE,
        title: "Large transfer to an untrusted destination",
        summary: `${user} sent ${formatBytes(total)} to an external, untrusted destination (largest transfer ${formatBytes(biggest)}).`,
        score,
        reasons: [
          `One transfer was ${formatBytes(biggest)}, above the ${formatBytes(THRESHOLDS.largeTransferBytes)} rule limit.`,
          "The destination is outside the organisation and is not on the trusted list.",
          `${group.length} such transfer(s) from ${user} add up to ${formatBytes(total)}.`,
        ],
        evidence: {
          user,
          bytes: total,
          largest_transfer_bytes: biggest,
          transfers: group.length,
          destinations: [...new Set(group.map((event) => String(event.destination)))].slice(0, 8),
          channels: [...new Set(group.map((event) => String(event.channel || "unknown")))],
        },
        entity: user,
        recommendation:
          "Confirm with the user that this upload was approved. Check what files were sent and whether the destination belongs to your organisation.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 2
  // Daily total per user.
  const daily = groupBy(list, (event) => {
    const date = toDate(event.timestamp);
    const day = date ? date.toISOString().slice(0, 10) : "unknown";
    return `${event.user || "unknown"}|${day}`;
  });

  for (const [key, group] of daily) {
    const total = group.reduce((sum, event) => sum + num(event.bytes), 0);
    if (total < THRESHOLDS.dailyTotalBytes) continue;
    const [user, day] = key.split("|");
    const external = group.some((event) => isExternal(event) && !isTrusted(event));
    const score =
      50 + Math.min(25, (total / THRESHOLDS.dailyTotalBytes - 1) * 10) + (external ? 10 : 0);

    findings.push(
      makeFinding({
        module: MODULE,
        title: "Unusually high daily transfer volume",
        summary: `${user} moved ${formatBytes(total)} on ${day} across ${group.length} transfers.`,
        score,
        reasons: [
          `Daily total ${formatBytes(total)} is above the ${formatBytes(THRESHOLDS.dailyTotalBytes)} per-user limit.`,
          "A sudden jump in volume can mean a bulk copy of company data.",
          external ? "Some of these transfers went to untrusted external destinations." : null,
        ],
        evidence: { user, day, bytes: total, transfers: group.length, external_untrusted: external },
        entity: user,
        recommendation: "Compare the day's volume with the user's normal pattern before deciding.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 3
  // Bulk file copy in one transfer.
  for (const event of list) {
    const files = Math.round(num(event.files_count));
    if (files < THRESHOLDS.manyFiles) continue;
    const size = num(event.bytes);
    const score =
      45 + Math.min(25, Math.floor((files - THRESHOLDS.manyFiles) / 50) * 5) + (isExternal(event) ? 10 : 0);

    findings.push(
      makeFinding({
        module: MODULE,
        title: "Bulk file copy detected",
        summary: `${event.user || "unknown"} copied ${files} files (${formatBytes(size)}) in one transfer to ${event.destination || "an unknown destination"}.`,
        score,
        reasons: [
          `${files} files in a single transfer (rule limit: ${THRESHOLDS.manyFiles}).`,
          `${formatBytes(size)} was moved in that transfer.`,
          "Copying hundreds of files at once is a common sign of data collection.",
        ],
        evidence: {
          user: event.user,
          files_count: files,
          bytes: size,
          destination: event.destination,
          channel: event.channel,
          timestamp: event.timestamp,
        },
        entity: String(event.user || "unknown"),
        recommendation: "Check which folder was copied and whether the user needed all of it.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 4
  // USB / removable media copy.
  for (const event of list) {
    const channel = String(event.channel || "").toLowerCase();
    const size = num(event.bytes);
    if ((channel === "usb" || channel === "removable") && size >= THRESHOLDS.usbMinBytes) {
      findings.push(
        makeFinding({
          module: MODULE,
          title: "Large copy to removable media",
          summary: `${event.user || "unknown"} copied ${formatBytes(size)} to ${event.destination || "a USB drive"}.`,
          score: 50 + Math.min(20, (size / THRESHOLDS.usbMinBytes - 1) * 5),
          reasons: [
            `${formatBytes(size)} was written to a removable drive.`,
            "USB copies leave the network's monitoring, so they are harder to trace.",
          ],
          evidence: {
            user: event.user,
            bytes: size,
            destination: event.destination,
            channel,
            timestamp: event.timestamp,
          },
          entity: String(event.user || "unknown"),
          recommendation: "Confirm the USB drive is approved and that the data is allowed to leave.",
        }),
      );
    }
  }

  // ------------------------------------------------------------------ rule 5
  // Off-hours transfer to an untrusted destination.
  for (const event of list) {
    const date = toDate(event.timestamp);
    const size = num(event.bytes);
    if (!date || size < THRESHOLDS.offHoursMinBytes) continue;
    if (!(isOffHours(date) && isExternal(event) && !isTrusted(event))) continue;

    findings.push(
      makeFinding({
        module: MODULE,
        title: "Untrusted transfer outside working hours",
        summary: `${event.user || "unknown"} sent ${formatBytes(size)} to an untrusted destination at ${timeLabel(date)}.`,
        score: 35 + Math.min(20, (size / THRESHOLDS.offHoursMinBytes - 1) * 3),
        reasons: [
          `The transfer happened at ${timeLabel(date)}, outside working hours.`,
          `${formatBytes(size)} went to an external destination that is not trusted.`,
        ],
        evidence: {
          user: event.user,
          bytes: size,
          destination: event.destination,
          timestamp: event.timestamp,
        },
        entity: String(event.user || "unknown"),
        recommendation: "Ask the user why the transfer ran at that time.",
      }),
    );
  }

  findings.sort(byScoreDesc);
  return findings;
}
