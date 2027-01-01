import { useState } from "react";
import Icon, { MODULE_ICONS } from "./icons.jsx";
import { ENGINES, MODULE_IDS } from "../engines/index.js";
import { analyze, getAlerts } from "../lib/store.js";
import { useI18n } from "../lib/i18n.jsx";

/** How many rule lines each engine has in the language files (rules.<id>.0 … n). */
const RULE_COUNTS = { network: 5, malware: 6, data_theft: 5, password: 4, ransomware: 5 };

export default function ModulesView({ onAnalyzed, notify, onOpenModule }) {
  const { t } = useI18n();
  const [running, setRunning] = useState(null);
  const alerts = getAlerts();

  function runSample(moduleId) {
    const engine = ENGINES[moduleId];
    setRunning(moduleId);
    try {
      const payload = { [engine.recordsKey]: [engine.sampleRecord] };
      const result = analyze(moduleId, payload, "manual");
      onAnalyzed();
      notify(
        result.alerts.length > 0 ? "success" : "info",
        result.alerts.length > 0
          ? t("app.sampleHit", { name: t(`module.${moduleId}.name`), n: result.alerts.length })
          : t("app.sampleNone", { name: t(`module.${moduleId}.name`) }),
      );
    } catch (error) {
      notify("error", t("app.sampleFailed", { message: error.message }));
    } finally {
      setRunning(null);
    }
  }

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>{t("modules.title")}</h1>
          <p className="muted">{t("modules.sub")}</p>
        </div>
      </div>

      <div className="module-panels">
        {MODULE_IDS.map((moduleId) => {
          const engine = ENGINES[moduleId];
          const rules = Array.from({ length: RULE_COUNTS[moduleId] }, (_, index) =>
            t(`rules.${moduleId}.${index}`),
          );
          return (
            <section key={moduleId} className="panel module-panel">
              <div className="module-panel-head">
                <span className="module-icon big">
                  <Icon name={MODULE_ICONS[moduleId]} size={22} />
                </span>
                <div>
                  <h2>{t(`module.${moduleId}.name`)}</h2>
                  <p className="muted">{t(`module.${moduleId}.desc`)}</p>
                </div>
                <div className="module-head-right">
                  <span className="chip">
                    {t("modules.alertCount", {
                      n: alerts.filter((alert) => alert.module === moduleId).length,
                    })}
                  </span>
                  <button className="link" type="button" onClick={() => onOpenModule(moduleId)}>
                    {t("modules.viewAlerts")}
                  </button>
                </div>
              </div>

              <div className="module-panel-body">
                <div>
                  <h3>{t("modules.rules")}</h3>
                  <ul className="rules">
                    {rules.map((rule, index) => (
                      <li key={index}>{rule}</li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h3>{t("modules.sample")}</h3>
                  <pre className="code-block">{JSON.stringify(engine.sampleRecord, null, 2)}</pre>
                  <button
                    className="btn btn-ghost"
                    type="button"
                    onClick={() => runSample(moduleId)}
                    disabled={running === moduleId}
                  >
                    {running === moduleId ? (
                      <span className="spinner" />
                    ) : (
                      <Icon name="play" size={16} />
                    )}
                    {running === moduleId ? t("modules.analysing") : t("modules.runSample")}
                  </button>
                </div>
              </div>
            </section>
          );
        })}
      </div>
    </div>
  );
}
