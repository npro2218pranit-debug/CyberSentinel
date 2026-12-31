import { useMemo, useState } from "react";
import Icon from "./icons.jsx";
import { SeverityBadge, formatNumber } from "./ui.jsx";
import { ENGINES, MODULE_IDS } from "../engines/index.js";
import { analyze } from "../lib/store.js";
import { useI18n } from "../lib/i18n.jsx";
import { csvToRecords, isConnectorEnabled } from "../lib/connectors.js";

function sampleText(moduleId) {
  const engine = ENGINES[moduleId];
  return JSON.stringify({ [engine.recordsKey]: [engine.sampleRecord] }, null, 2);
}

export default function AnalyzeView({ onAnalyzed, notify, onGoToAlerts }) {
  const { t } = useI18n();
  const [moduleId, setModuleId] = useState("network");
  const [text, setText] = useState(() => sampleText("network"));
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);

  const engine = useMemo(() => ENGINES[moduleId], [moduleId]);
  const csvEnabled = isConnectorEnabled("csv");
  const folderEnabled = isConnectorEnabled("folder");
  const [folderFiles, setFolderFiles] = useState([]);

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
      setError(t("analyze.jsonError", { message: parseError.message }));
      return;
    }

    const key = engine.recordsKey;
    let payload;
    if (Array.isArray(parsed)) {
      payload = { [key]: parsed };
    } else if (parsed && typeof parsed === "object" && Array.isArray(parsed[key])) {
      payload = parsed;
    } else {
      setError(t("analyze.expected", { key }));
      return;
    }

    if (payload[key].length === 0) {
      setError(t("analyze.emptyArray", { key }));
      return;
    }
    if (payload[key].length > 5000) {
      setError(t("analyze.tooMany"));
      return;
    }

    setBusy(true);
    try {
      const outcome = analyze(moduleId, payload, "manual");
      setResult(outcome);
      onAnalyzed();
      notify(
        outcome.alerts.length > 0 ? "success" : "info",
        t("app.analyzed", {
          name: t(`module.${moduleId}.name`),
          n: outcome.alerts.length,
          records: formatNumber(outcome.run.events_analyzed),
        }),
      );
    } catch (runError) {
      setError(t("app.analysisFailed", { message: runError.message }));
    } finally {
      setBusy(false);
    }
  }


  async function pickFolder() {
    if (!window.showDirectoryPicker) {
      setError(t("analyze.folderUnsupported"));
      return;
    }
    try {
      const directory = await window.showDirectoryPicker();
      const found = [];
      for await (const [name, handle] of directory.entries()) {
        if (handle.kind === "file" && /\.(json|csv)$/i.test(name)) found.push(handle);
      }
      if (found.length === 0) {
        setError(t("analyze.folderEmpty"));
        return;
      }
      setFolderFiles(found);
      setError("");
    } catch {
      // The user closed the picker - nothing to do.
    }
  }

  async function openFromFolder(name) {
    const handle = folderFiles.find((item) => item.name === name);
    if (!handle) return;
    try {
      const file = await handle.getFile();
      const content = await file.text();
      if (/\.csv$/i.test(handle.name)) {
        const records = csvToRecords(content);
        if (records.length === 0) {
          setError(t("analyze.csvEmpty"));
          return;
        }
        setText(JSON.stringify({ [engine.recordsKey]: records }, null, 2));
      } else {
        setText(content);
      }
      setError("");
      setResult(null);
    } catch {
      setError(t("analyze.fileError"));
    }
  }

  function handleFile(event) {
    const file = event.target.files && event.target.files[0];
    if (!file) return;

    const isCsv = file.name.toLowerCase().endsWith(".csv");
    if (isCsv && !csvEnabled) {
      setError(t("analyze.csvDisabled"));
      event.target.value = "";
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const content = String(reader.result || "");
      if (isCsv) {
        // The CSV connector turns the file into JSON records so the user can
        // check and edit them before analysing.
        const records = csvToRecords(content);
        if (records.length === 0) {
          setError(t("analyze.csvEmpty"));
          return;
        }
        setText(JSON.stringify({ [engine.recordsKey]: records }, null, 2));
      } else {
        setText(content);
      }
      setError("");
      setResult(null);
    };
    reader.onerror = () => setError(t("analyze.fileError"));
    reader.readAsText(file);
    event.target.value = "";
  }

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>{t("analyze.title")}</h1>
          <p className="muted">{t("analyze.sub")}</p>
        </div>
      </div>

      <div className="analyze-layout">
        <section className="panel">
          <div className="panel-head">
            <h2>{t("analyze.records")}</h2>
            <span className="chip">{t("analyze.expects", { key: engine.recordsKey })}</span>
          </div>

          <div className="form-row">
            <label htmlFor="module-select">{t("analyze.module")}</label>
            <select
              id="module-select"
              value={moduleId}
              onChange={(event) => changeModule(event.target.value)}
            >
              {MODULE_IDS.map((id) => (
                <option key={id} value={id}>
                  {t(`module.${id}.name`)}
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
            aria-label={t("analyze.records")}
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
              {busy ? t("analyze.analysing") : t("analyze.analyse")}
            </button>
            <button className="btn btn-ghost" type="button" onClick={() => changeModule(moduleId)}>
              <Icon name="refresh" size={16} />
              {t("analyze.loadSample")}
            </button>
            <label className="btn btn-ghost file-btn">
              <Icon name="upload" size={16} />
              {t("analyze.loadFile")}
              <input type="file" accept=".json,application/json,text/plain" onChange={handleFile} />
            </label>
            {csvEnabled ? (
              <label className="btn btn-ghost file-btn">
                <Icon name="upload" size={16} />
                {t("analyze.loadCsv")}
                <input type="file" accept=".csv,text/csv" onChange={handleFile} />
              </label>
            ) : null}
            {folderEnabled ? (
              <button className="btn btn-ghost" type="button" onClick={pickFolder}>
                <Icon name="folder" size={16} />
                {t("analyze.pickFolder")}
              </button>
            ) : null}
          </div>

          {folderFiles.length > 0 ? (
            <div className="form-row">
              <label htmlFor="folder-file">{t("analyze.folderPick")}</label>
              <select
                id="folder-file"
                value=""
                onChange={(event) => openFromFolder(event.target.value)}
              >
                <option value="">{t("analyze.folderChoose")}</option>
                {folderFiles.map((handle) => (
                  <option key={handle.name} value={handle.name}>
                    {handle.name}
                  </option>
                ))}
              </select>
            </div>
          ) : null}
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2>{t("analyze.result")}</h2>
            {result ? (
              <button className="link" type="button" onClick={onGoToAlerts}>
                {t("analyze.openAlerts")}
              </button>
            ) : null}
          </div>

          {!result ? (
            <div className="empty">
              <div className="empty-icon">
                <Icon name="target" size={26} />
              </div>
              <h3>{t("analyze.noResult")}</h3>
              <p>{t("analyze.noResultText")}</p>
            </div>
          ) : (
            <>
              <div className="result-risk">
                <span className={`risk-level level-${result.risk.level}`}>
                  {t(`level.${result.risk.level}`)}
                </span>
                <span className="result-score">{result.risk.score}/100</span>
                <span className="muted">
                  {formatNumber(result.run.events_analyzed)} · {result.run.duration_ms} ms
                </span>
              </div>

              <ul className="reasons">
                {result.risk.explanation.map((line, index) => (
                  <li key={index}>{line}</li>
                ))}
              </ul>

              {result.alerts.length === 0 ? (
                <p className="muted">{t("analyze.noRule")}</p>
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
