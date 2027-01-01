import { useState } from "react";
import Icon from "./icons.jsx";
import { useI18n } from "../lib/i18n.jsx";
import { getAlerts } from "../lib/store.js";
import {
  DEFAULT_MODEL,
  askAssistant,
  getAssistantSettings,
  setAssistantSettings,
} from "../lib/assistant.js";

const SUGGESTIONS = ["assist.q1", "assist.q2", "assist.q3"];

export default function AssistantView() {
  const { t } = useI18n();
  const [settings, setSettings] = useState(getAssistantSettings);
  const [showSettings, setShowSettings] = useState(() => !getAssistantSettings().apiKey);
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function send(text) {
    const question = String(text || input).trim();
    if (!question || busy) return;

    setInput("");
    setError("");
    const next = [...messages, { role: "user", content: question }];
    setMessages(next);
    setBusy(true);

    const alerts = getAlerts();
    const context = alerts.length
      ? `Alerts on record: ${alerts.length}\n` +
        alerts
          .slice(0, 25)
          .map((alert) => `- ${alert.severity} ${alert.score}/100 ${alert.title} (where: ${alert.entity})`)
          .join("\n")
      : "No alerts on record yet.";

    try {
      const reply = await askAssistant(next, context);
      setMessages([...next, { role: "assistant", content: reply || "..." }]);
    } catch (err) {
      setError(
        err.message === "no-key" ? t("assist.noKey") : t("assist.failed", { message: err.message }),
      );
    } finally {
      setBusy(false);
    }
  }

  function save() {
    setSettings(setAssistantSettings(settings));
    setShowSettings(false);
  }

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>{t("assist.title")}</h1>
          <p className="muted">{t("assist.sub")}</p>
        </div>
        <button className="link" type="button" onClick={() => setShowSettings((v) => !v)}>
          {t("assist.settings")}
        </button>
      </div>

      {showSettings ? (
        <section className="panel">
          <div className="panel-head">
            <h2>{t("assist.settingsTitle")}</h2>
          </div>
          <p className="muted">{t("assist.settingsNote")}</p>
          <div className="mobile-row">
            <input
              type="password"
              placeholder={t("assist.keyPlaceholder")}
              value={settings.apiKey}
              onChange={(event) => setSettings({ ...settings, apiKey: event.target.value })}
            />
            <input
              placeholder={DEFAULT_MODEL}
              value={settings.model}
              onChange={(event) => setSettings({ ...settings, model: event.target.value })}
            />
            <button className="btn btn-primary" type="button" onClick={save}>
              {t("assist.save")}
            </button>
          </div>
        </section>
      ) : null}

      <section className="panel assistant-panel">
        {messages.length === 0 ? (
          <p className="muted">{t("assist.empty")}</p>
        ) : (
          <ul className="chat-list">
            {messages.map((message, index) => (
              <li key={index} className={`chat-${message.role}`}>
                <b>{message.role === "user" ? t("assist.you") : t("assist.bot")}</b>
                <p>{message.content}</p>
              </li>
            ))}
          </ul>
        )}

        {error ? <p className="mobile-error">{error}</p> : null}

        <div className="mobile-row">
          <input
            placeholder={t("assist.placeholder")}
            value={input}
            onChange={(event) => setInput(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") send();
            }}
          />
          <button className="btn btn-primary" type="button" onClick={() => send()} disabled={busy}>
            {busy ? <span className="spinner" /> : <Icon name="zap" size={16} />}
            {t("assist.send")}
          </button>
        </div>

        <div className="assist-suggestions">
          {SUGGESTIONS.map((key) => (
            <button key={key} className="chip" type="button" onClick={() => send(t(key))}>
              {t(key)}
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}
