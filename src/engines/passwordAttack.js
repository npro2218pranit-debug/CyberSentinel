/**
 * Password Attack Detection.
 *
 * Reads authentication logs (login attempts) and looks for brute-force and
 * password-spraying patterns: many failures for one account, many failures
 * from one IP address, many accounts tried from one IP, failures from many
 * IPs on one account, and a successful login right after a burst of failures.
 */

import { byScoreDesc, makeFinding, toDate } from "./common.js";

export const MODULE = "password";
export const MODULE_NAME = "Password Attack Detection";

export const THRESHOLDS = {
  bruteForceFailures: 5, // failures for one account from one IP...
  bruteForceWindowMin: 10, // ...inside this window
  sprayAccounts: 5, // different accounts failed from one IP...
  sprayWindowMin: 15, // ...inside this window
  distributedIps: 10, // different IPs failing on one account
  successAfterFailures: 3, // success right after this many failures
};

function timed(events) {
  const pairs = [];
  for (const event of events) {
    const date = toDate(event.timestamp);
    if (date) pairs.push({ date, event });
  }
  pairs.sort((a, b) => a.date - b.date);
  return pairs;
}

function maxInWindow(times, windowMs) {
  let best = 0;
  let left = 0;
  for (let right = 0; right < times.length; right += 1) {
    while (times[right] - times[left] > windowMs) left += 1;
    best = Math.max(best, right - left + 1);
  }
  return best;
}

export function analyzePassword(events = []) {
  const findings = [];
  const list = (Array.isArray(events) ? events : []).filter(
    (event) => event && typeof event === "object",
  );
  if (list.length === 0) return findings;

  const failed = list.filter((event) => !event.success);
  const successes = list.filter((event) => event.success);
  const failedTimed = timed(failed);

  // ------------------------------------------------------------------ rule 1
  // Repeated failures for one account from one IP (brute force).
  const groups = new Map();
  for (const pair of failedTimed) {
    const key = `${pair.event.account || "unknown"}|${pair.event.source_ip || "unknown"}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(pair);
  }

  for (const [key, items] of groups) {
    const [account, sourceIp] = key.split("|");
    const times = items.map((pair) => pair.date.getTime());
    const best = maxInWindow(times, THRESHOLDS.bruteForceWindowMin * 60 * 1000);
    if (best < THRESHOLDS.bruteForceFailures) continue;

    findings.push(
      makeFinding({
        module: MODULE,
        title: `Brute-force pattern against '${account}'`,
        summary: `${best} failed logins for account '${account}' from ${sourceIp} within ${THRESHOLDS.bruteForceWindowMin} minutes.`,
        score: 45 + Math.min(35, 3 * (best - THRESHOLDS.bruteForceFailures)),
        reasons: [
          `${best} failed attempts in ${THRESHOLDS.bruteForceWindowMin} minutes (rule limit: ${THRESHOLDS.bruteForceFailures}).`,
          `All of them came from the same source IP ${sourceIp}, which points to an automated password-guessing tool.`,
        ],
        evidence: {
          account,
          source_ip: sourceIp,
          failed_attempts: best,
          window_minutes: THRESHOLDS.bruteForceWindowMin,
          last_attempt: items[items.length - 1].date.toISOString(),
        },
        entity: account,
        recommendation:
          "Lock the account for a short time, force a password reset and turn on two-factor authentication. Block the source IP if it is not yours.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 2
  // Password spraying: one IP failing on many different accounts.
  const byIp = new Map();
  for (const pair of failedTimed) {
    const ip = String(pair.event.source_ip || "unknown");
    if (!byIp.has(ip)) byIp.set(ip, []);
    byIp.get(ip).push(pair);
  }

  for (const [sourceIp, items] of byIp) {
    const windowMs = THRESHOLDS.sprayWindowMin * 60 * 1000;
    const accounts = new Map();
    let left = 0;
    let bestCount = 0;
    let bestAccounts = [];

    for (let right = 0; right < items.length; right += 1) {
      const account = String(items[right].event.account || "unknown");
      accounts.set(account, (accounts.get(account) || 0) + 1);

      while (items[right].date - items[left].date > windowMs) {
        const old = String(items[left].event.account || "unknown");
        const next = (accounts.get(old) || 0) - 1;
        if (next <= 0) accounts.delete(old);
        else accounts.set(old, next);
        left += 1;
      }

      if (accounts.size > bestCount) {
        bestCount = accounts.size;
        bestAccounts = [...accounts.keys()].sort();
      }
    }

    if (bestCount >= THRESHOLDS.sprayAccounts) {
      findings.push(
        makeFinding({
          module: MODULE,
          title: "Password spraying from one IP address",
          summary: `${sourceIp} failed logins on ${bestCount} different accounts within ${THRESHOLDS.sprayWindowMin} minutes.`,
          score: 55 + Math.min(25, (bestCount - THRESHOLDS.sprayAccounts) * 2),
          reasons: [
            `${bestCount} different accounts were tried from one IP (rule limit: ${THRESHOLDS.sprayAccounts}).`,
            "Trying a few common passwords on many accounts is called password spraying.",
          ],
          evidence: {
            source_ip: sourceIp,
            accounts_tried: bestCount,
            sample_accounts: bestAccounts.slice(0, 10),
            window_minutes: THRESHOLDS.sprayWindowMin,
          },
          entity: sourceIp,
          recommendation:
            "Block the source IP at the firewall and tell the affected users to choose stronger passwords.",
        }),
      );
    }
  }

  // ------------------------------------------------------------------ rule 3
  // Distributed attempts on one account (many IPs).
  const ipsPerAccount = new Map();
  for (const event of failed) {
    const account = String(event.account || "unknown");
    if (!ipsPerAccount.has(account)) ipsPerAccount.set(account, new Set());
    ipsPerAccount.get(account).add(String(event.source_ip || "unknown"));
  }

  for (const [account, ips] of ipsPerAccount) {
    if (ips.size < THRESHOLDS.distributedIps) continue;
    findings.push(
      makeFinding({
        module: MODULE,
        title: `Distributed login attempts on '${account}'`,
        summary: `Account '${account}' had failed logins from ${ips.size} different IP addresses.`,
        score: 60 + Math.min(20, ips.size - THRESHOLDS.distributedIps),
        reasons: [
          `${ips.size} different source IPs failed to log in to one account (rule limit: ${THRESHOLDS.distributedIps}).`,
          "Using many IPs is how attackers try to avoid a simple IP block.",
        ],
        evidence: {
          account,
          distinct_source_ips: ips.size,
          sample_source_ips: [...ips].sort().slice(0, 10),
        },
        entity: account,
        recommendation: "Force a password reset and review recent successful logins for this account.",
      }),
    );
  }

  // ------------------------------------------------------------------ rule 4
  // Successful login right after a burst of failures (possible break-in).
  const failuresByKey = new Map();
  for (const pair of failedTimed) {
    const key = `${pair.event.account || "unknown"}|${pair.event.source_ip || "unknown"}`;
    if (!failuresByKey.has(key)) failuresByKey.set(key, []);
    failuresByKey.get(key).push(pair.date.getTime());
  }

  for (const event of successes) {
    const date = toDate(event.timestamp);
    if (!date) continue;
    const key = `${event.account || "unknown"}|${event.source_ip || "unknown"}`;
    const windowMs = THRESHOLDS.bruteForceWindowMin * 60 * 1000;
    const now = date.getTime();
    const recent = (failuresByKey.get(key) || []).filter(
      (time) => time <= now && now - time <= windowMs,
    );
    if (recent.length < THRESHOLDS.successAfterFailures) continue;

    const [account, sourceIp] = key.split("|");
    findings.push(
      makeFinding({
        module: MODULE,
        title: `Successful login after failed attempts on '${account}'`,
        summary: `Account '${account}' logged in successfully from ${sourceIp} right after ${recent.length} failed attempts.`,
        score: 88,
        reasons: [
          `${recent.length} failed attempts came from the same IP in the ${THRESHOLDS.bruteForceWindowMin} minutes before the successful login.`,
          "A success straight after a burst of failures can mean the attacker guessed the password.",
        ],
        evidence: {
          account,
          source_ip: sourceIp,
          failed_before_success: recent.length,
          success_time: date.toISOString(),
        },
        entity: account,
        recommendation:
          "Treat this account as possibly compromised: reset the password now, check recent activity and enable two-factor authentication.",
      }),
    );
  }

  findings.sort(byScoreDesc);
  return findings;
}
