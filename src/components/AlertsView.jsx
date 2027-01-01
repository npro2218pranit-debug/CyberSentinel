import { useEffect, useMemo, useState } from "react";
import Icon from "./icons.jsx";
import { EmptyState, SeverityBadge, ScoreBar, formatTime } from "./ui.jsx";
import { getAlert, getAlerts, resetData } from "../lib/store.js";
import { MODULE_IDS } from "../engines/index.js";
import { useI18n } from "../lib/i18n.jsx";

const SEVERITIES = ["verybad", "critical", "high", "medium", "low", "all"];

export default function AlertsView({ version, initialModule = "all", focusId = null }) {
  const { t } = useI18n();
  const [severity, setSeverity] = useState("verybad");
  const [module, setModule] = useState(initialModule);
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState(focusId);

  useEffect(() => {
    setModule(initialModule);
  }, [initialModule]);

  useEffect(() => {
    if (focusId) setSelectedId(focusId);
  }, [focusId]);

  const alerts = useMemo(
    () => getAlerts({ severity, module, search }),
    [version, severity, module, search],
  );

  const selected = selectedId
    ? alerts.find((alert) => alert.id === selectedId) || getAlert(selectedId)
    : null;

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>{t("alerts.title")}</h1>
          <p className="muted">{t("alerts.sub")}</p>
        </div>
        <div className="risk-actions">
          <span className="chip">{t("alerts.shown", { n: alerts.length })}</span>
          <button
            className="btn btn-ghost"
            type="button"
            onClick={() => {
              resetData();
              window.location.reload();
            }}
          >
            {t("alerts.clearAll")}
          </button>
        </div>
      </div>

      <div className="filter-bar">
        <div className="search-box">
          <Icon name="search" size={16} />
          <input
            type="search"
            placeholder={t("alerts.search")}
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </div>

        <select
          value={severity}
          onChange={(event) => setSeverity(event.target.value)}
          aria-label={t("alerts.allSeverities")}
        >
          {SEVERITIES.map((level) => (
            <option key={level} value={level}>
              {level === "all"
                ? t("alerts.allSeverities")
                : level === "verybad"
                  ? t("alerts.veryBad")
                  : t(`sev.${level}`)}
            </option>
          ))}
        </select>

        <select
          value={module}
          onChange={(event) => setModule(event.target.value)}
          aria-label={t("alerts.allModules")}
        >
          <option value="all">{t("alerts.allModules")}</option>
          {MODULE_IDS.map((id) => (
            <option key={id} value={id}>
              {t(`module.${id}.name`)}
            </option>
          ))}
        </select>
      </div>

      {alerts.length === 0 ? (
        <section className="panel">
          <EmptyState
            icon={<Icon name="check" size={26} />}
            title={t("alerts.emptyTitle")}
            text={t("alerts.emptyText")}
          />
        </section>
      ) : (
        <div className="alerts-layout">
          <ul className="alert-list panel alert-list-panel">
            {alerts.map((alert) => (
              <li key={alert.id}>
                <button
                  type="button"
                  className={`alert-row ${selected && selected.id === alert.id ? "selected" : ""}`}
                  onClick={() => setSelectedId(alert.id)}
                >
                  <span className={`alert-dot dot-${alert.severity}`} aria-hidden="true" />
                  <SeverityBadge severity={alert.severity} small />
                  <span className="alert-main">
                    <span className="alert-title">{alert.title}</span>
                    <span className="alert-sub">
                      <span className="alert-agent">{t(`module.${alert.module}.name`)}</span>{" "}
                      {alert.summary}
                    </span>
                  </span>
                  <span className="alert-meta">
                    <span className="alert-score">{alert.score}</span>
                    <span className="alert-time">{formatTime(alert.created_at)}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>

          <aside className="panel alert-detail">
            {selected ? (
              <>
                <div className="detail-head">
                  <SeverityBadge severity={selected.severity} />
                  <span className="chip">{t(`module.${selected.module}.name`)}</span>
                </div>
                <h2>{selected.title}</h2>
                <p className="detail-summary">{selected.summary}</p>

                <div className="simple-box">
                  <h3>{t("simple.title")}</h3>
                  <p>
                    <b>{t("simple.whatLabel")}</b>{" "}
                    {t(`simple.${selected.module}.what`, { entity: selected.entity })}
                  </p>
                  <p>
                    <b>{t("simple.whereLabel")}</b> <span className="mono">{selected.entity}</span>
                  </p>
                  <p>
                    <b>{t("simple.damageLabel")}</b> {t(`simple.${selected.module}.why`)}
                  </p>
                  <p className="simple-sev">{t(`simple.sev.${selected.severity}`)}</p>
                </div>

                <div className="detail-block">
                  <h3>{t("alerts.todo")}</h3>
                  <p>{selected.recommendation}</p>
                </div>

                <details className="more-details">
                  <summary>{t("alerts.more")}</summary>

                  <div className="detail-score">
                    <span className="muted">{t("alerts.ruleScore")}</span>
                    <b>{selected.score}/100</b>
                  </div>
                  <ScoreBar score={selected.score} severity={selected.severity} />

                  <div className="detail-block">
                    <h3>{t("alerts.why")}</h3>
                    <ul className="reasons">
                      {selected.reasons.map((reason, index) => (
                        <li key={index}>{reason}</li>
                      ))}
                    </ul>
                  </div>

                  <div className="detail-block">
                    <h3>{t("alerts.evidence")}</h3>
                    <dl className="evidence">
                      {Object.entries(selected.evidence || {}).map(([key, value]) => (
                        <div key={key}>
                          <dt>{key}</dt>
                          <dd>
                            {Array.isArray(value)
                              ? value.join(", ") || "-"
                              : value === null || value === undefined || value === ""
                                ? "-"
                                : typeof value === "object"
                                  ? JSON.stringify(value)
                                  : String(value)}
                          </dd>
                        </div>
                      ))}
                    </dl>
                  </div>
                </details>
              </>
            ) : (
              <EmptyState
                icon={<Icon name="search" size={24} />}
                title={t("alerts.pickTitle")}
                text={t("alerts.pickText")}
              />
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
