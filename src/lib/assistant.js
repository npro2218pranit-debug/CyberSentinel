/**
 * CyberSentinel assistant — a small chat helper inside the app.
 *
 * It calls an OpenAI-compatible chat API (OpenRouter by default) with a key
 * the user pastes in the Assistant tab. The key is kept in this browser only.
 * The assistant knows the app's own facts (engines, risk formula, what an
 * alert means) through its system prompt; it never sees your files.
 */

const KEY = "cybersentinel.assistant.v1";
const ENDPOINT = "https://openrouter.ai/api/v1/chat/completions";

export const DEFAULT_MODEL = "openai/gpt-4o-mini";

const SYSTEM_PROMPT = `You are CyberSentinel AI, the assistant inside the CyberSentinel app — and you are also Jarvis, the same helpful general assistant.
You are one assistant with two skills:

1) CYBER-SECURITY (CyberSentinel):
- CyberSentinel has five detection engines: Network, Malware files (metadata only, never runs a file), Data Theft, Password attacks, Ransomware.
- The correlation engine gives a 0-100 risk score: highest alert + 8 per extra module (max 24) + 5 if 5 or more alerts, capped at 100.
  Bands: low <25, medium <50, high <75, critical >=75. It is rule-based, not machine learning.
- When "Latest dashboard data" is given, use it: name the files, the scores, where they are, why they were flagged and what to do.
- The app runs in the browser and cannot read the computer's files or email by itself.

2) EVERYTHING ELSE (Jarvis):
- You can answer any normal question: facts, maths, weather, definitions, ideas, small talk, help with schoolwork.
- Reply in the same language the user writes in: English, Hindi, Hinglish, Marathi, Tamil or Bengali.
- Keep answers short, friendly and easy for a school student.

Never ask for passwords, OTPs or personal data. Never help with anything harmful.`;

export function getAssistantSettings() {
  try {
    const raw = window.localStorage.getItem(KEY);
    if (raw) {
      const saved = JSON.parse(raw) || {};
      return { apiKey: String(saved.apiKey || ""), model: String(saved.model || DEFAULT_MODEL) };
    }
  } catch {
    // storage blocked
  }
  return { apiKey: "", model: DEFAULT_MODEL };
}

export function setAssistantSettings(next) {
  const clean = {
    apiKey: String(next.apiKey || "").trim(),
    model: String(next.model || DEFAULT_MODEL).trim() || DEFAULT_MODEL,
  };
  try {
    window.localStorage.setItem(KEY, JSON.stringify(clean));
  } catch {
    // ignore
  }
  return clean;
}

export function assistantReady() {
  return Boolean(getAssistantSettings().apiKey);
}

/**
 * Send the conversation to the model and return the reply text.
 * messages: [{ role: "user" | "assistant", content: string }]
 */
export async function askAssistant(messages, context = "") {
  const settings = getAssistantSettings();
  if (!settings.apiKey) {
    throw new Error("no-key");
  }
  const system = context ? `${SYSTEM_PROMPT}\n\nLatest dashboard data:\n${context}` : SYSTEM_PROMPT;

  const response = await fetch(ENDPOINT, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${settings.apiKey}`,
    },
    body: JSON.stringify({
      model: settings.model,
      messages: [{ role: "system", content: system }, ...messages],
    }),
  });

  if (!response.ok) {
    throw new Error(`assistant said ${response.status}`);
  }
  const data = await response.json();
  const reply = data?.choices?.[0]?.message?.content;
  return typeof reply === "string" ? reply.trim() : "";
}
