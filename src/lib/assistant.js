/**
 * CyberSentinel assistant — the CyberSentinel helper and Jarvis in one.
 *
 * It calls an OpenAI-compatible chat API (OpenRouter) with the key saved in
 * the Assistant settings, and it can use tools (the same ones Jarvis has):
 * time, weather, Wikipedia, calculator, unit conversion, world time,
 * long-term memory and notes. The latest dashboard data is passed as context
 * so it can answer questions about the scan results.
 */

const KEY = "cybersentinel.assistant.v1";
const FACTS_KEY = "cybersentinel.facts.v1";
const NOTES_KEY = "cybersentinel.notes.v1";
const ENDPOINT = "https://openrouter.ai/api/v1/chat/completions";

export const DEFAULT_MODEL = "openai/gpt-4o-mini";

const SYSTEM_PROMPT = `You are CyberSentinel AI, the assistant inside the CyberSentinel app — and you are also Jarvis, the same helpful general assistant.
You are ONE assistant with two skills:

1) CYBER-SECURITY (CyberSentinel):
- Five detection engines: Network, Malware files (metadata only, never runs a file), Data Theft, Password attacks, Ransomware.
- The correlation engine gives a 0-100 risk score: highest alert + 8 per extra module (max 24) + 5 if 5 or more alerts, capped at 100.
  Bands: low <25, medium <50, high <75, critical >=75. It is rule-based, not machine learning.
- When "Latest dashboard data" is given, use it: name the files, the scores, where they are, why they were flagged and what to do.
- The app runs in the browser and cannot read the computer's files or email by itself.

2) EVERYTHING ELSE (Jarvis):
- Answer any normal question: facts, maths, weather, definitions, ideas, small talk, schoolwork.
- Use the tools instead of guessing (weather, Wikipedia, calculator, unit conversion, world time, memory, notes).
- Never dump raw JSON; if a tool errors, say what failed in one line.

Always reply in the language the user writes in: English, Hindi, Hinglish, Marathi, Tamil or Bengali.
Keep answers short, friendly and easy for a school student.
Never ask for passwords, OTPs or personal data. Never help with anything harmful.`;

/* ------------------------------------------------------------------ storage */

function readJson(key, fallback) {
  try {
    const raw = window.localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function writeJson(key, value) {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // storage blocked
  }
}

export function getAssistantSettings() {
  const saved = readJson(KEY, {}) || {};
  return {
    apiKey: String(saved.apiKey || ""),
    model: String(saved.model || DEFAULT_MODEL),
  };
}

export function setAssistantSettings(next) {
  const clean = {
    apiKey: String(next.apiKey || "").trim(),
    model: String(next.model || DEFAULT_MODEL).trim() || DEFAULT_MODEL,
  };
  writeJson(KEY, clean);
  return clean;
}

export function assistantReady() {
  return Boolean(getAssistantSettings().apiKey);
}

/* -------------------------------------------------------------------- tools */

const getJson = (url) => fetch(url).then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))));

const WMO = {
  0: "clear sky", 1: "mainly clear", 2: "partly cloudy", 3: "overcast", 45: "fog",
  51: "light drizzle", 61: "light rain", 63: "rain", 65: "heavy rain", 71: "light snow",
  80: "showers", 95: "thunderstorm",
};

const TIMEZONES = {
  delhi: "Asia/Kolkata", mumbai: "Asia/Kolkata", india: "Asia/Kolkata", bhopal: "Asia/Kolkata",
  london: "Europe/London", paris: "Europe/Paris", tokyo: "Asia/Tokyo", dubai: "Asia/Dubai",
  "new york": "America/New_York", sydney: "Australia/Sydney",
};

const UNITS = {
  mm: 0.001, cm: 0.01, m: 1, km: 1000, inch: 0.0254, ft: 0.3048, mile: 1609.344,
  g: 0.001, kg: 1, lb: 0.45359237, oz: 0.0283495, kmh: 0.277778, mph: 0.44704,
};

const tools = {
  get_current_time() {
    return {
      now: new Date().toLocaleString(),
      weekday: new Date().toLocaleDateString(undefined, { weekday: "long" }),
    };
  },

  async get_weather({ city, days }) {
    const geo = await getJson(
      `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(city || "")}&count=1&language=en&format=json`,
    );
    const hit = (geo.results || [])[0];
    if (!hit) return { error: `could not find a place called ${city}` };
    const n = Math.max(1, Math.min(days || 1, 7));
    const fc = await getJson(
      `https://api.open-meteo.com/v1/forecast?latitude=${hit.latitude}&longitude=${hit.longitude}` +
        `&current=temperature_2m,relative_humidity_2m,apparent_temperature,weather_code,wind_speed_10m` +
        `&daily=temperature_2m_max,temperature_2m_min,precipitation_probability_max&forecast_days=${n}&timezone=auto`,
    );
    const cur = fc.current || {};
    const d = fc.daily || {};
    return {
      place: [hit.name, hit.admin1, hit.country].filter(Boolean).join(", "),
      now: {
        temperature_c: cur.temperature_2m,
        feels_like_c: cur.apparent_temperature,
        humidity_pct: cur.relative_humidity_2m,
        wind_kmh: cur.wind_speed_10m,
        conditions: WMO[cur.weather_code] || "unknown",
      },
      daily: (d.time || []).map((day, i) => ({
        date: day, max_c: d.temperature_2m_max[i], min_c: d.temperature_2m_min[i],
        rain_chance_pct: d.precipitation_probability_max[i],
      })),
    };
  },

  async wikipedia_search({ query }) {
    const d = await getJson(
      `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(query || "")}&srlimit=3&format=json&origin=*`,
    );
    return {
      results: ((d.query && d.query.search) || []).map((s) => ({
        title: s.title, snippet: (s.snippet || "").replace(/<[^>]+>/g, ""),
      })),
    };
  },

  remember_fact({ topic, detail }) {
    const facts = readJson(FACTS_KEY, {}) || {};
    facts[String(topic || "").toLowerCase()] = detail || "";
    writeJson(FACTS_KEY, facts);
    return { remembered: true };
  },

  recall_facts({ query }) {
    const facts = readJson(FACTS_KEY, {}) || {};
    const q = String(query || "").toLowerCase();
    return {
      facts: Object.keys(facts)
        .filter((t) => !q || t.includes(q) || facts[t].toLowerCase().includes(q))
        .map((t) => ({ topic: t, detail: facts[t] })),
    };
  },

  forget_fact({ topic }) {
    const facts = readJson(FACTS_KEY, {}) || {};
    const ok = delete facts[String(topic || "").toLowerCase()];
    writeJson(FACTS_KEY, facts);
    return { forgotten: Boolean(ok) };
  },

  save_note({ title, body }) {
    const notes = readJson(NOTES_KEY, []) || [];
    const id = notes.reduce((m, n) => Math.max(m, n.id), 0) + 1;
    notes.push({ id, title: title || "untitled", body: body || "" });
    writeJson(NOTES_KEY, notes);
    return { saved: true, id };
  },

  list_notes() {
    const notes = readJson(NOTES_KEY, []) || [];
    return { notes: notes.slice(-20).reverse() };
  },

  search_notes({ query }) {
    const notes = readJson(NOTES_KEY, []) || [];
    const q = String(query || "").toLowerCase();
    return { notes: notes.filter((n) => `${n.title} ${n.body}`.toLowerCase().includes(q)) };
  },

  delete_note({ note_id }) {
    const notes = readJson(NOTES_KEY, []) || [];
    const left = notes.filter((n) => n.id !== note_id);
    writeJson(NOTES_KEY, left);
    return { deleted: left.length < notes.length };
  },

  calculate({ expression }) {
    const e = String(expression || "").replace(/[^0-9+\-*/(). %]/g, "");
    try {
      // eslint-disable-next-line no-new-func
      const v = Function(`"use strict";return (${e})`)();
      return Number.isFinite(v) ? { result: v } : { error: "not a number" };
    } catch {
      return { error: "could not calculate that" };
    }
  },

  unit_convert({ value, from_unit, to_unit }) {
    const x = String(from_unit || "").toLowerCase();
    const y = String(to_unit || "").toLowerCase();
    const v = Number(value);
    if (x === "c" && y === "f") return { result: (v * 9) / 5 + 32 };
    if (x === "f" && y === "c") return { result: ((v - 32) * 5) / 9 };
    if (UNITS[x] && UNITS[y]) return { result: Number((v * UNITS[x] / UNITS[y]).toFixed(4)) };
    return { error: "unknown unit" };
  },

  world_time({ place }) {
    const key = String(place || "").toLowerCase().trim();
    const zone = TIMEZONES[key] || (key.includes("/") ? place : "Asia/Kolkata");
    try {
      return {
        place: place || zone,
        timezone: zone,
        time: new Date().toLocaleString("en-IN", { timeZone: zone }),
        weekday: new Date().toLocaleDateString("en-IN", { timeZone: zone, weekday: "long" }),
      };
    } catch {
      return { error: "unknown place" };
    }
  },

  capabilities() {
    return {
      tools: Object.keys(tools),
      limits: ["runs only in this browser", "cannot control the computer", "cannot read files or email by itself"],
    };
  },
};

const SCHEMAS = [
  { name: "get_current_time", description: "Current date and time", parameters: { type: "object", properties: {} } },
  { name: "get_weather", description: "Weather for a city", parameters: { type: "object", properties: { city: { type: "string" }, days: { type: "integer" } }, required: ["city"] } },
  { name: "wikipedia_search", description: "Search Wikipedia", parameters: { type: "object", properties: { query: { type: "string" } }, required: ["query"] } },
  { name: "remember_fact", description: "Store a durable fact about the user", parameters: { type: "object", properties: { topic: { type: "string" }, detail: { type: "string" } }, required: ["topic", "detail"] } },
  { name: "recall_facts", description: "Read stored facts", parameters: { type: "object", properties: { query: { type: "string" } } } },
  { name: "forget_fact", description: "Delete a stored fact", parameters: { type: "object", properties: { topic: { type: "string" } }, required: ["topic"] } },
  { name: "save_note", description: "Save a note", parameters: { type: "object", properties: { title: { type: "string" }, body: { type: "string" } }, required: ["title"] } },
  { name: "list_notes", description: "List notes", parameters: { type: "object", properties: {} } },
  { name: "search_notes", description: "Search notes", parameters: { type: "object", properties: { query: { type: "string" } }, required: ["query"] } },
  { name: "delete_note", description: "Delete a note by id", parameters: { type: "object", properties: { note_id: { type: "integer" } }, required: ["note_id"] } },
  { name: "calculate", description: "Arithmetic", parameters: { type: "object", properties: { expression: { type: "string" } }, required: ["expression"] } },
  { name: "unit_convert", description: "Convert units", parameters: { type: "object", properties: { value: { type: "number" }, from_unit: { type: "string" }, to_unit: { type: "string" } }, required: ["value", "from_unit", "to_unit"] } },
  { name: "world_time", description: "Time in a city", parameters: { type: "object", properties: { place: { type: "string" } } } },
  { name: "capabilities", description: "What this assistant can do", parameters: { type: "object", properties: {} } },
];

const TOOL_WIRE = SCHEMAS.map((s) => ({ type: "function", function: s }));

/* --------------------------------------------------------------------- chat */

function factLines() {
  const facts = readJson(FACTS_KEY, {}) || {};
  const lines = Object.keys(facts).map((t) => `- ${t}: ${facts[t]}`);
  return lines.length ? lines.join("\n") : "- (nothing stored yet)";
}

/**
 * Send the conversation to the model and return the reply text.
 * messages: [{ role: "user" | "assistant", content: string }]
 */
export async function askAssistant(messages, context = "") {
  const settings = getAssistantSettings();
  if (!settings.apiKey) throw new Error("no-key");

  const system = `${SYSTEM_PROMPT}

Long-term memory about the user:
${factLines()}
${context ? `

Latest dashboard data:
${context}` : ""}`;

  const wire = [{ role: "system", content: system }, ...messages];

  for (let round = 0; round < 5; round += 1) {
    const response = await fetch(ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${settings.apiKey}` },
      body: JSON.stringify({
        model: settings.model,
        messages: wire,
        tools: TOOL_WIRE,
        tool_choice: "auto",
      }),
    });
    if (!response.ok) throw new Error(`assistant said ${response.status}`);

    const data = await response.json();
    const message = data?.choices?.[0]?.message;
    if (!message) return "";

    if (!message.tool_calls || message.tool_calls.length === 0) {
      return String(message.content || "").trim();
    }

    wire.push(message);
    for (const call of message.tool_calls) {
      let out;
      try {
        const args = JSON.parse(call.function.arguments || "{}");
        const fn = tools[call.function.name];
        out = fn ? await fn(args) : { error: `unknown tool ${call.function.name}` };
      } catch (error) {
        out = { error: String(error.message || error) };
      }
      wire.push({ role: "tool", tool_call_id: call.id, content: JSON.stringify(out) });
    }
  }
  return "I kept using tools without settling. Try a simpler question.";
}
