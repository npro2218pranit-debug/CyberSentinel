import { useMemo, useState } from "react";
import Icon from "./icons.jsx";
import { SeverityBadge, formatNumber } from "./ui.jsx";
import { ENGINES, MODULE_IDS } from "../engines/index.js";
import { analyze } from "../lib/store.js";

function sampleText(moduleId) {
  const engine = ENGINES[moduleId];
  return JSON.stringify({ [engine.recordsKey]: [engine.sampleRecord] }, null, 2);
}

export default function AnalyzeView({ onAnalyzed, notify, onGoToAlerts }) {
  const [moduleId, setModuleId] = useState("network");
  const [text, setText] = useState(() => sampleText("network"));
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);

  const engine = useMemo(() => ENGINES[moduleId], [moduleId]);

  function changeModule(nextId) {
    setModuleId(nextId);
    setText(sampleText(nextId));
    setError("");
    setResult(null);
  }

  function handleAnalyse() {
    setError("");
    setResult(null);

    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (parseError) {
      setError(`That is not valid JSON: ${parseError.message}`);
      return;
    }

    const key = engine.recordsKey;
    let payload;
    if (Array.isArray(parsed)) {
      payload = { [key]: parsed };
    } else if (parsed && typeof parsed === "object" && Array.isArray(parsed[key])) {
      payload = parsed;
    } else {
      setError(
        `Expected a JSON array of records, or an object with a "${key}" array. Example: {"${key}": [ ... ]}`,
      );
      return;
    }

    if (payload[key].length === 0) {
      setError(`The "${key}" array is empty - add at least one record.`);
      return;
    }
    if (payload[key].length > 5000) {
      setError("Too many records in one request (limit 5000). Split the file into smaller parts.");
      return;
    }

    setBusy(true);
    try {
      const outcome = analyze(moduleId, payload, "manual");
      setResult(outcome);
      onAnalyzed();
      notify(
        outcome.alerts.length > 0 ? "success" : "info",
        `${engine.name}: ${outcome.alerts.length} alert(s) from ${formatNumber(outcome.run.events_analyzed)} record(s).`,
      );
    } catch (runError) {
      setError(`Analysis failed: ${runError.message}`);
    } finally {
      setBusy(false);
    }
  }

  function handleFile(event) {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      setText(String(reader.result || ""));
      setError("");
      setResult(null);
    };
    reader.onerror = () => setError("Could not read that file.");
    reader.readAsText(file);
    event.target.value = "";
  }

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>Analyse your own log records</h1>
          <p className="muted">
            Paste JSON records or load a .json file. Everything is analysed inside this browser tab
            - nothing is uploaded anywhere.
          </p>
        </div>
      </div>

      <div className="analyze-layout">
        <section className="panel">
          <div className="panel-head">
            <h2>Records to analyse</h2>
            <span className="chip">expects: {engine.recordsKey}</span>
          </div>

          <div className="form-row">
            <label htmlFor="module-select">Detection module</label>
            <select id="module-select" value={moduleId} onChange={(event) => changeModule(event.target.value)}>
              {MODULE_IDS.map((id) => (
                <option key={id} value={id}>
                  {ENGINES[id].name}
                </option>
              ))}
            </select>
          </div>

          <textarea
            className="code-input"
            spellCheck={false}
            value={text}
            onChange={(event) => setText(event.target.value)}
            rows={16}
            aria-label="JSON records"
          />

          {error ? (
            <div className="error-box">
              <Icon name="alert" size={16} />
              <span>{error}</span>
            </div>
          ) : null}

          <div className="form-actions">
            <button className="btn btn-primary" type="button" onClick={handleAnalyse} disabled={busy}>
              {busy ? <span className="spinner" /> : <Icon name="zap" size={16} />}
              {busy ? "Analysing..." : "Analyse records"}
            </button>
            <button className="btn btn-ghost" type="button" onClick={() => changeModule(moduleId)}>
              <Icon name="refresh" size={16} />
              Load sample
            </button>
            <label className="btn btn-ghost file-btn">
              <Icon name="upload" size={16} />
              Load .json file
              <input type="file" accept=".json,application/json,text/plain" onChange={handleFile} />
            </label>
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2>Result</h2>
            {result ? (
              <button className="link" type="button" onClick={onGoToAlerts}>
                Open in alerts
              </button>
            ) : null}
          </div>

          {!result ? (
            <div className="empty">
              <div className="empty-icon">
                <Icon name="target" size={26} />
              </div>
              <h3>No result yet</h3>
              <p>Analyse some records to see the alerts and the risk explanation.</p>
            </div>
          ) : (
            <>
              <div className="result-risk">
                <span className={`risk-level level-${result.risk.level}`}>
                  {result.risk.level.toUpperCase()}
                </span>
                <span className="result-score">{result.risk.score}/100</span>
                <span className="muted">
                  {formatNumber(result.run.events_analyzed)} records · {result.run.duration_ms} ms
                </span>
              </div>

              <ul className="reasons">
                {result.risk.explanation.map((line, index) => (
                  <li key={index}>{line}</li>
                ))}
              </ul>

              {result.alerts.length === 0 ? (
                <p className="muted">No detection rule fired on these records.</p>
              ) : (
                <ul className="result-alerts">
                  {result.alerts.map((alert) => (
                    <li key={alert.id}>
                      <div className="result-alert-head">
                        <SeverityBadge severity={alert.severity} small />
                        <b>{alert.title}</b>
                        <span className="alert-score">{alert.score}</span>
                      </div>
                      <p>{alert.summary}</p>
                      <ul className="reasons">
                        {alert.reasons.map((reason, index) => (
                          <li key={index}>{reason}</li>
                        ))}
                      </ul>
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  );
}
