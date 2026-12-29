/**
 * AI Threat Correlation Engine (rule-based and explainable).
 *
 * The five detection engines each look at one kind of log. This engine takes
 * every alert they raise, combines the signals and produces one overall risk
 * score from 0 to 100 with a written explanation.
 *
 * How the score is built (every step is shown to the user):
 *
 *   base           = the highest single alert score, after its module weight
 *   breadth bonus  = +8 for every extra module that also raised an alert (max +24)
 *   recurrence     = +5 when five or more alerts were raised in total
 *   final score    = min(100, base + breadth bonus + recurrence)
 *
 * The number is a rule-based risk score, NOT a trained model's probability.
 * We say that clearly wherever the score is shown.
 */

import { clampScore, severityFor } from "./common.js";

export const MODULE_NAMES = {
  network: "Network Threat Detection",
  malware: "Malware File Detection",
  data_theft: "Data Theft Detection",
  password: "Password Attack Detection",
  ransomware: "Ransomware Activity Detection",
};

// Some signals are a little stronger than others: ransomware and malware are
// the most direct evidence of an attack.
export const MODULE_WEIGHTS = {
  network: 1.0,
  malware: 1.1,
  data_theft: 1.0,
  password: 0.9,
  ransomware: 1.2,
};

export const MODULE_ADVICE = {
  network: "Review the flagged destination and port; block it at the firewall if nobody needs it.",
  malware: "Keep the file quarantined, do not open it, and check its SHA-256 on a trusted threat database.",
  data_theft: "Confirm with the user that the transfer was approved and check the destination.",
  password: "Temporarily lock the account, force a password reset and enable two-factor authentication.",
  ransomware: "Disconnect the affected host from the network, preserve the evidence and restore from a clean backup.",
};

export const CORRELATION_CONFIG = {
  breadthBonus: 8,
  breadthBonusMax: 24,
  recurrenceBonus: 5,
  recurrenceAlertCount: 5,
};

export const METHOD_NOTE = "Rule-based risk score, not a trained machine-learning model.";
export const DISCLAIMER =
  "This score is a rule-based risk indicator. It is not a scientifically verified probability of an attack.";

export function correlate(findings = [], eventsAnalyzed = 0) {
  const list = (Array.isArray(findings) ? findings : []).filter((f) => f && f.module);

  if (list.length === 0) {
    return {
      score: 0,
      level: "low",
      explanation: [
        "No detection rule fired on the data that was analysed.",
        "A score of 0 means 'nothing suspicious was seen in this data', not 'the system is perfectly safe'.",
      ],
      recommendations: ["Keep collecting logs and run the analysis again after new activity."],
      contributing_modules: [],
      breakdown: {
        base_score: 0,
        breadth_bonus: 0,
        recurrence_bonus: 0,
        alerts: 0,
        events_analyzed: eventsAnalyzed,
      },
      method: METHOD_NOTE,
      disclaimer: DISCLAIMER,
    };
  }

  // Strongest alert per module (weighted by how direct the evidence is).
  const bestPerModule = new Map();
  const counts = new Map();

  for (const finding of list) {
    counts.set(finding.module, (counts.get(finding.module) || 0) + 1);
    const weighted = clampScore((finding.score || 0) * (MODULE_WEIGHTS[finding.module] ?? 1));
    const current = bestPerModule.get(finding.module);
    if (!current || weighted > current.weighted_score) {
      bestPerModule.set(finding.module, { ...finding, weighted_score: weighted });
    }
  }

  const bestList = [...bestPerModule.values()];
  const base = Math.max(...bestList.map((item) => item.weighted_score));
  const extraModules = bestList.length - 1;
  const breadthBonus = Math.min(
    CORRELATION_CONFIG.breadthBonusMax,
    CORRELATION_CONFIG.breadthBonus * extraModules,
  );
  const recurrenceBonus = list.length >= CORRELATION_CONFIG.recurrenceAlertCount
    ? CORRELATION_CONFIG.recurrenceBonus
    : 0;

  const raw = base + breadthBonus + recurrenceBonus;
  const score = clampScore(raw);
  const level = severityFor(score);

  const top = bestList.reduce((a, b) => (b.weighted_score > a.weighted_score ? b : a));

  const explanation = [
    `The strongest single signal is "${top.title}" from ${MODULE_NAMES[top.module] || top.module}, scoring ${top.weighted_score}/100 after its module weight of ${MODULE_WEIGHTS[top.module] ?? 1}.`,
  ];

  if (extraModules > 0) {
    const others = bestList
      .filter((item) => item.module !== top.module)
      .map((item) => MODULE_NAMES[item.module] || item.module)
      .sort();
    explanation.push(
      `${extraModules} more module(s) also raised alerts (${others.join(", ")}), which adds +${breadthBonus}. Signals from different sensors together are more likely to be a real incident than one sensor alone.`,
    );
  }

  if (recurrenceBonus) {
    explanation.push(
      `${list.length} alerts were raised in total (five or more), which adds +${recurrenceBonus}.`,
    );
  }

  const sum = `${base} + ${breadthBonus} + ${recurrenceBonus} = ${raw}`;
  explanation.push(
    raw > 100
      ? `Final risk score = ${sum}, capped at 100 out of 100, which falls in the ${level.toUpperCase()} band (0-24 low, 25-49 medium, 50-74 high, 75-100 critical).`
      : `Final risk score = ${sum} out of 100, which falls in the ${level.toUpperCase()} band (0-24 low, 25-49 medium, 50-74 high, 75-100 critical).`,
  );

  const ordered = [...bestList].sort((a, b) => b.weighted_score - a.weighted_score);
  const recommendations = ordered
    .map((item) => MODULE_ADVICE[item.module])
    .filter(Boolean)
    .slice(0, 4);

  return {
    score,
    level,
    explanation,
    recommendations,
    contributing_modules: ordered.map((item) => ({
      module: item.module,
      name: MODULE_NAMES[item.module] || item.module,
      best_score: item.weighted_score,
      raw_best_score: item.score,
      alerts: counts.get(item.module) || 0,
      top_title: item.title,
    })),
    breakdown: {
      base_score: base,
      breadth_bonus: breadthBonus,
      recurrence_bonus: recurrenceBonus,
      alerts: list.length,
      events_analyzed: eventsAnalyzed,
    },
    method: METHOD_NOTE,
    disclaimer: DISCLAIMER,
  };
}
