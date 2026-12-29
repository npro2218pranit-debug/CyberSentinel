/**
 * Network Threat Detection.
 *
 * Looks at network connection logs and raises alerts for patterns that often
 * appear in attacks: connections to risky ports, very large outbound uploads,
 * one machine talking to many destinations at once, port sweeps, and
 * out-of-hours uploads. It only reads logs - it never scans or blocks anything.
 */

import { byScoreDesc, formatBytes, makeFinding, num, toDate } from "./common.js";

export const MODULE = "network";
export const MODULE_NAME = "Network Threat Detection";

/** Ports that are risky when seen going OUT of a normal office machine. */
export const SUSPICIOUS_PORTS = {
  21: "FTP (file transfer, usually unencrypted)",
  23: "Telnet (remote login, usually unencrypted)",
  135: "Microsoft RPC",
  139: "NetBIOS",
  445: "SMB file sharing",
  1433: "Microsoft SQL Server",
  3389: "Remote Desktop",
  4444: "a port often used by reverse shells",
  5555: "Android Debug Bridge",
  6667: "IRC",
  1337: "a port often used by backdoors",
  31337: "a port often used by backdoors",
};

export const THRESHOLDS = {
  largeOutboundBytes: 50 * 1024 * 1024, // 50 MB in one connection
  fanoutDestinations: 15, // distinct destinations from one source...
  fanoutWindowMinutes: 10, // ...inside this window
  portSweepPorts: 10, // distinct ports on one destination
  offHoursStart: 22,
  offHoursEnd: 6,
  offHoursMinBytes: 10 * 1024 * 1024,
};

function isOutbound(event) {
  return String(event.direction || "outbound").toLowerCase() === "outbound";
}

function bytesOut(event) {
  return num(event.bytes_out);
}

function isOffHours(date) {
  const hour = date.getHours();
  return hour >= THRESHOLDS.offHoursStart || hour < THRESHOLDS.offHoursEnd;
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

/** Biggest number of items that fit inside `windowMs` in a sorted time list. */
function maxInWindow(times, windowMs) {
  let best = 0;
  let left = 0;
  for (let right = 0; right < times.length; right += 1) {
    while (times[right] - times[left] > windowMs) left += 1;
    best = Math.max(best, right - left + 1);
  }
  return best;
}

export function analyzeNetwork(events = []) {
  const findings = [];
  const list = (Array.isArray(events) ? events : []).filter(
    (event) => event && typeof event === "object",
  );
  if (list.length === 0) return findings;

  // ------------------------------------------------------------------ rule 1
  // Outbound connections to risky ports.
  const risky = groupBy(
    list.filter(
      (event) => isOutbound(event) && SUSPICIOUS_PORTS[Number(event.dst_port)],
    ),
    (event) => Number(event.dst_port),
  );

  for (const [port, group] of risky) {
    const src = String(group[0].src_ip || "unknown");
    const total = group.reduce((sum, event) => sum + bytesOut(event), 0);
    const destinations = [...new Set(group.map((e) => String(e.dst_ip)))].slice(0, 10);
    const score =
      45 +
      Math.min(20, 4 * (group.length - 1)) +
      (total >= THRESHOLDS.largeOutboundBytes ? 10 : 0);

    findings.push(
      makeFinding({
        module: MODULE,
        title: `Outbound traffic to risky port ${port}`,
        summary: `${src} opened ${group.length} outbound connection(s) to port ${port} (${SUSPICIOUS_PORTS[port]}).`,
        score,
        reasons: [
          `Port ${port} is used by ${SUSPICIOUS_PORTS[port]}, which normal web browsing does not need.`,
          `${group.length} connection(s) from ${src} reached this port.`,
          `${formatBytes(total)} was sent out during these connections.`,
        ],
        evidence: {
          src_ip: src,
          dst_port: port,
          connections: group.length,
          bytes_out: total,
          destinations,
        },
        entity: src,
        recommendation:
          "Ask the machine's user whether this port is really needed. If not, block the destination at the firewall and check what software opened it.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 2
  // Very large outbound uploads.
  const large = groupBy(
    list.filter(
      (event) => isOutbound(event) && bytesOut(event) >= THRESHOLDS.largeOutboundBytes,
    ),
    (event) => String(event.src_ip || "unknown"),
  );

  for (const [src, group] of large) {
    const total = group.reduce((sum, event) => sum + bytesOut(event), 0);
    const biggest = Math.max(...group.map(bytesOut));
    const score =
      50 +
      Math.min(
        40,
        8 * (group.length - 1) + (total / THRESHOLDS.largeOutboundBytes - 1) * 4,
      );

    findings.push(
      makeFinding({
        module: MODULE,
        title: "Unusually large outbound data transfer",
        summary: `${src} uploaded ${formatBytes(total)} in ${group.length} connection(s); the largest single upload was ${formatBytes(biggest)}.`,
        score,
        reasons: [
          `One connection sent ${formatBytes(biggest)}, above the ${formatBytes(THRESHOLDS.largeOutboundBytes)} rule limit.`,
          `All such uploads from ${src} add up to ${formatBytes(total)}.`,
          "Large outbound transfers can be normal backups, or data leaving without permission.",
        ],
        evidence: {
          src_ip: src,
          connections: group.length,
          bytes_out: total,
          largest_transfer_bytes: biggest,
          destinations: [...new Set(group.map((e) => String(e.dst_ip)))].slice(0, 10),
        },
        entity: src,
        recommendation:
          "Confirm the upload was an approved backup or file share. Compare the destination with your list of trusted services.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 3
  // Fan-out: one source contacting many destinations in a short window.
  const outbound = [];
  for (const event of list) {
    const date = toDate(event.timestamp);
    if (date && isOutbound(event)) outbound.push({ date, event });
  }
  const outboundBySrc = groupBy(outbound, (item) => String(item.event.src_ip || "unknown"));

  for (const [src, items] of outboundBySrc) {
    items.sort((a, b) => a.date - b.date);
    const windowMs = THRESHOLDS.fanoutWindowMinutes * 60 * 1000;
    const seen = new Map();
    let left = 0;
    let bestCount = 0;
    let bestDests = [];

    for (let right = 0; right < items.length; right += 1) {
      const dst = String(items[right].event.dst_ip);
      seen.set(dst, (seen.get(dst) || 0) + 1);

      while (items[right].date - items[left].date > windowMs) {
        const oldDst = String(items[left].event.dst_ip);
        const next = (seen.get(oldDst) || 0) - 1;
        if (next <= 0) seen.delete(oldDst);
        else seen.set(oldDst, next);
        left += 1;
      }

      if (seen.size > bestCount) {
        bestCount = seen.size;
        bestDests = [...seen.keys()].sort();
      }
    }

    if (bestCount >= THRESHOLDS.fanoutDestinations) {
      findings.push(
        makeFinding({
          module: MODULE,
          title: "One machine contacted many destinations very quickly",
          summary: `${src} connected to ${bestCount} different destinations within ${THRESHOLDS.fanoutWindowMinutes} minutes.`,
          score: 60 + Math.min(20, (bestCount - THRESHOLDS.fanoutDestinations) * 2),
          reasons: [
            `${bestCount} distinct destination addresses in a ${THRESHOLDS.fanoutWindowMinutes}-minute window (rule limit: ${THRESHOLDS.fanoutDestinations}).`,
            "This fan-out pattern looks like scanning or a worm spreading to other machines.",
          ],
          evidence: {
            src_ip: src,
            distinct_destinations: bestCount,
            window_minutes: THRESHOLDS.fanoutWindowMinutes,
            sample_destinations: bestDests.slice(0, 10),
          },
          entity: src,
          recommendation:
            "Check whether this machine is running a scanner or an approved inventory tool. If nobody recognises it, isolate the machine.",
        }),
      );
    }
  }

  // ------------------------------------------------------------------ rule 4
  // Port sweep: one source trying many ports on the same destination.
  const sweep = groupBy(
    list.filter((event) => Number.isFinite(Number(event.dst_port))),
    (event) => `${event.src_ip}→${event.dst_ip}`,
  );

  for (const [, group] of sweep) {
    const ports = new Set(group.map((event) => Number(event.dst_port)));
    if (ports.size >= THRESHOLDS.portSweepPorts) {
      const src = String(group[0].src_ip || "unknown");
      const dst = String(group[0].dst_ip || "unknown");
      findings.push(
        makeFinding({
          module: MODULE,
          title: "Possible port sweep",
          summary: `${src} tried ${ports.size} different ports on ${dst}.`,
          score: 55 + Math.min(20, (ports.size - THRESHOLDS.portSweepPorts) * 2),
          reasons: [
            `${ports.size} different destination ports were touched on one host (rule limit: ${THRESHOLDS.portSweepPorts}).`,
            "Trying many ports in a row is the classic first step of a scan.",
          ],
          evidence: {
            src_ip: src,
            dst_ip: dst,
            distinct_ports: ports.size,
            ports: [...ports].sort((a, b) => a - b).slice(0, 20),
          },
          entity: src,
          recommendation:
            "Confirm that this sweep was an authorised test. If it was not, block the source address and review what else it touched.",
        }),
      );
    }
  }

  // ------------------------------------------------------------------ rule 5
  // Out-of-hours upload to the internet.
  const offHours = groupBy(
    list.filter((event) => {
      const date = toDate(event.timestamp);
      return (
        date &&
        isOutbound(event) &&
        isOffHours(date) &&
        bytesOut(event) >= THRESHOLDS.offHoursMinBytes
      );
    }),
    (event) => String(event.src_ip || "unknown"),
  );

  for (const [src, group] of offHours) {
    const total = group.reduce((sum, event) => sum + bytesOut(event), 0);
    findings.push(
      makeFinding({
        module: MODULE,
        title: "Large upload outside working hours",
        summary: `${src} sent ${formatBytes(total)} to the internet between ${THRESHOLDS.offHoursStart}:00 and ${THRESHOLDS.offHoursEnd}:00.`,
        score: 30 + Math.min(15, 3 * (group.length - 1)),
        reasons: [
          `Upload happened at an unusual hour (after ${THRESHOLDS.offHoursStart}:00 or before ${THRESHOLDS.offHoursEnd}:00).`,
          `${formatBytes(total)} left the network in ${group.length} connection(s).`,
          "Most staff do not upload large files at night, so this deserves a check.",
        ],
        evidence: {
          src_ip: src,
          connections: group.length,
          bytes_out: total,
          destinations: [...new Set(group.map((e) => String(e.dst_ip)))].slice(0, 10),
        },
        entity: src,
        recommendation:
          "Ask the owner of the machine whether a scheduled backup or update ran at night.",
      }),
    );
  }

  findings.sort(byScoreDesc);
  return findings;
}
