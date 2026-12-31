/**
 * Connectors — optional sources of log records.
 *
 * CyberSentinel works with none of them: the demo generator and pasted JSON are
 * built in. Everything else is opt-in, off by default, and still never leaves
 * the browser: a connector only turns a file you pick into records.
 *
 * Adding a connector:
 *  1. add an entry to CONNECTORS below (id, kind, optional, available)
 *  2. add its two text keys to src/lib/locales/en.js
 *  3. make the UI use it (see AnalyzeView for the JSON / CSV loaders)
 */

const STORAGE_KEY = "cybersentinel.connectors.v1";

export const CONNECTORS = [
  {
    id: "demo",
    kind: "builtin",
    optional: false,
    available: true,
    nameKey: "conn.demo.name",
    descKey: "conn.demo.desc",
  },
  {
    id: "paste",
    kind: "builtin",
    optional: false,
    available: true,
    nameKey: "conn.paste.name",
    descKey: "conn.paste.desc",
  },
  {
    id: "json",
    kind: "optional",
    optional: true,
    available: true,
    nameKey: "conn.json.name",
    descKey: "conn.json.desc",
  },
  {
    id: "csv",
    kind: "optional",
    optional: true,
    available: true,
    nameKey: "conn.csv.name",
    descKey: "conn.csv.desc",
  },
  {
    id: "folder",
    kind: "optional",
    optional: true,
    available: true,
    nameKey: "conn.folder.name",
    descKey: "conn.folder.desc",
  },
  {
    id: "api",
    kind: "planned",
    optional: true,
    available: false,
    nameKey: "conn.api.name",
    descKey: "conn.api.desc",
  },
  {
    id: "gmail",
    kind: "planned",
    optional: true,
    available: false,
    nameKey: "conn.gmail.name",
    descKey: "conn.gmail.desc",
  },
];

let cache = null;

/** { connectorId: enabled } — built-ins are always on, optional ones start off. */
export function connectorState() {
  if (cache) return cache;

  const state = {};
  for (const connector of CONNECTORS) state[connector.id] = !connector.optional;

  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const saved = JSON.parse(raw);
      for (const connector of CONNECTORS) {
        if (typeof saved[connector.id] === "boolean" && connector.available) {
          state[connector.id] = saved[connector.id];
        }
      }
    }
  } catch {
    // Storage blocked: defaults apply for this session.
  }

  cache = state;
  return state;
}

export function isConnectorEnabled(id) {
  return Boolean(connectorState()[id]);
}

export function setConnectorEnabled(id, enabled) {
  const connector = CONNECTORS.find((item) => item.id === id);
  if (!connector || !connector.available) return connectorState();

  const state = connectorState();
  state[id] = Boolean(enabled);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Storage blocked: the toggle lasts for this session only.
  }
  return state;
}

/* --------------------------------------------------------------------- CSV */

/** Split CSV text into rows of cells, handling "quoted, fields" and "" escapes. */
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  const pushRow = () => {
    row.push(field);
    field = "";
    if (row.some((cell) => cell.trim() !== "")) rows.push(row);
    row = [];
  };

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') inQuotes = true;
    else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i += 1;
      pushRow();
    } else field += ch;
  }

  if (field !== "" || row.length > 0) pushRow();
  return rows;
}

/** Turn one CSV cell into a value: true/false, a number, or the text itself. */
export function coerceCell(value) {
  const text = String(value).trim();
  if (text === "") return "";
  if (text.toLowerCase() === "true") return true;
  if (text.toLowerCase() === "false") return false;
  const number = Number(text);
  return text !== "" && Number.isFinite(number) ? number : text;
}

/**
 * CSV text -> records (objects keyed by the header row).
 * The first row is the header; every later row becomes one record.
 */
export function csvToRecords(text) {
  const rows = parseCsv(text);
  if (rows.length < 2) return [];

  const header = rows[0].map((name) => name.trim());
  return rows.slice(1).map((cells) => {
    const record = {};
    header.forEach((name, index) => {
      if (name) record[name] = coerceCell(cells[index] ?? "");
    });
    return record;
  });
}
