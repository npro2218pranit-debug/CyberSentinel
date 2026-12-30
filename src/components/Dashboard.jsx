import { useState } from "react";
import Icon, { MODULE_ICONS } from "./icons.jsx";
import { EmptyState, Gauge, SeverityBadge, formatNumber, formatTime, timeAgo } from "./ui.jsx";
import { useI18n } from "../lib/i18n.jsx";
import { getAlerts } from "../lib/store.js";
import {
  buildSmsText,
  getAlertSettings,
  normalisePhone,
  seriousAlerts,
  setAlertSettings,
  smsLink,
} from "../lib/notify.js";

function Stat({ label, value, icon }) {
  return (
    <div className="stat">
      <span className="stat-icon">
        <Icon name={icon} size={16} />
      </span>
      <span className="stat-value">{value}</span>
      <span className="stat-label">{label}</span>
    </div>
  );
}


/** Save a mobile number; when a critical alert fires, prepare the SMS. */
function MobileAlertsPanel({ risk }) {
  const { t } = useI18n();
  const [phone, setPhone] = useState(() => getAlertSettings().phone || "");
  const [saved, setSaved] = useState(() => Boolean(getAlertSettings().phone));
  const [error, setError] = useState("");

  const criticals = seriousAlerts(getAlerts({ severity: "critical" }));
  const text = buildSmsText(criticals.slice(0, 3), risk);
  const link = saved ? smsLink(phone, text) : "";

  function save() {
    const number = normalisePhone(phone);
    if (!number) {
      setError(t("dash.mobileInvalid"));
      return;
    }
    setAlertSettings({ phone: number });
    setPhone(number);
    setSaved(true);
    setError("");
  }

  function clear() {
    setAlertSettings({ phone: "" });
    setPhone("");
    setSaved(false);
    setError("");
  }

  return (
    <div className="panel mobile-panel">
      <h3>{t("dash.mobileTitle")}</h3>
      <p className="muted">{t("dash.mobileText")}</p>

      <div className="mobile-row">
        <input
          type="tel"
          inputMode="tel"
          placeholder={t("dash.mobilePlaceholder")}
          value={phone}
          aria-label={t("dash.mobileTitle")}
          onChange={(event) => {
            setPhone(event.target.value);
            setSaved(false);
          }}
        />
        <button className="btn btn-ghost" type="button" onClick={save}>
          {t("dash.mobileSave")}
        </button>
        {saved ? (
          <button className="btn btn-ghost" type="button" onClick={clear}>
            {t("dash.mobileClear")}
          </button>
        ) : null}
      </div>

      {error ? <p className="mobile-error">{error}</p> : null}

      {saved && criticals.length > 0 && link ? (
        <a className="btn btn-primary" href={link}>
          <Icon name="alert" size={16} />
          {t("dash.mobileSend", { n: criticals.length })}
        </a>
      ) : null}

      {saved && criticals.length === 0 ? (
        <p className="muted small-note">{t("dash.mobileNone")}</p>
      ) : null}

      <p className="mobile-note">{t("dash.mobileNote")}</p>
    </div>
  );
}

export default function Dashboard({
  dashboard,
  scanning,
  onDemoScan,
  onReset,
  onOpenModule,
  onOpenAlert,
}) {
  const { t } = useI18n();
  const { risk, totals, severity_counts, modules, recent_alerts, system } = dashboard;
  const hasData = totals.alerts > 0 || totals.runs > 0;
  const severityTotal =
    severity_counts.low + severity_counts.medium + severity_counts.high + severity_counts.critical;

  return (
    <div className="dashboard">
      <section className="hero">
        <div className="panel risk-panel">
          <div className="panel-head">
            <h2>{t("dash.risk")}</h2>
            <span className="chip">{t("risk.method")}</span>
          </div>

          <div className="risk-body">
            <Gauge
              score={risk.score}
              level={risk.level}
              label={`${t("dash.risk")} ${risk.score}/100`}
            />
            <div className="risk-info">
              <div className={`risk-level level-${risk.level}`}>{t(`level.${risk.level}`)}</div>
              <ul className="explain">
                {risk.explanation.map((line, index) => (
                  <li key={index}>{line}</li>
                ))}
              </ul>
            </div>
          </div>

          {risk.recommendations.length > 0 ? (
            <div className="recommend">
              <h3>{t("dash.recommend")}</h3>
              <ul>
                {risk.recommendations.map((item, index) => (
                  <li key={index}>{item}</li>
                ))}
              </ul>
            </div>
          ) : null}

          <p className="disclaimer">{t("risk.disclaimer")}</p>
        </div>

        <div className="hero-side">
          <div className="stat-grid">
            <Stat
              label={t("dash.statEvents")}
              value={formatNumber(totals.events_analyzed)}
              icon="activity"
            />
            <Stat label={t("dash.statThreats")} value={formatNumber(totals.alerts)} icon="alert" />
            <Stat label={t("dash.statRuns")} value={formatNumber(totals.runs)} icon="layers" />
            <Stat label={t("dash.statLast")} value={timeAgo(totals.last_scan_at, t)} icon="clock" />
          </div>

          <div className="panel severity-panel">
            <h3>{t("dash.severity")}</h3>
            <div className="severity-bar">
              {["low", "medium", "high", "critical"].map((level) => {
                const count = severity_counts[level] || 0;
                if (!count) return null;
                const width = severityTotal ? (count / severityTotal) * 100 : 0;
                return (
                  <span
                    key={level}
                    className={`sev-seg sev-${level}`}
                    style={{ width: `${width}%` }}
                    title={`${count} ${t(`sev.${level}`)}`}
                  />
                );
              })}
            </div>
            <div className="severity-legend">
              {["low", "medium", "high", "critical"].map((level) => (
                <span key={level} className={`legend-item sev-${level}`}>
                  <span className="legend-dot" />
                  {t(`sev.${level}`)} <b>{severity_counts[level] || 0}</b>
                </span>
              ))}
            </div>
          </div>

          <div className="panel demo-panel">
            <div>
              <h3>{t("dash.demoTitle")}</h3>
              <p>{t("dash.demoText")}</p>
            </div>
            <div className="demo-actions">
              <button className="btn btn-primary" type="button" onClick={onDemoScan} disabled={scanning}>
                {scanning ? <span className="spinner" /> : <Icon name="play" size={16} />}
                {scanning ? t("dash.scanning") : t("dash.runDemo")}
              </button>
              {hasData ? (
                <button className="btn btn-ghost" type="button" onClick={onReset}>
                  <Icon name="trash" size={16} />
                  {t("dash.clearData")}
                </button>
              ) : null}
            </div>
          </div>

          <MobileAlertsPanel risk={risk} />
        </div>
      </section>

      {!hasData ? (
        <section className="panel">
          <EmptyState
            icon={<Icon name="shield" size={28} />}
            title={t("dash.emptyTitle")}
            text={t("dash.emptyText")}
          >
            <button className="btn btn-primary" type="button" onClick={onDemoScan} disabled={scanning}>
              {scanning ? <span className="spinner" /> : <Icon name="play" size={16} />}
              {scanning ? t("dash.scanning") : t("dash.runDemo")}
            </button>
          </EmptyState>
        </section>
      ) : null}

      <section className="panel">
        <div className="panel-head">
          <h2>{t("dash.modules")}</h2>
          <span className="muted">{t("dash.engines")}</span>
        </div>
        <div className="module-grid">
          {modules.map((module) => (
            <button
              key={module.id}
              type="button"
              className={`module-card ${module.status}`}
              onClick={() => onOpenModule(module.id)}
            >
              <span className="module-top">
                <span className="module-icon">
                  <Icon name={MODULE_ICONS[module.id]} size={20} />
                </span>
                {module.alerts > 0 ? (
                  <SeverityBadge severity={module.top_severity} small />
                ) : (
                  <span className="badge badge-small badge-clear">{t("sev.clear")}</span>
                )}
              </span>
              <span className="module-name">{t(`module.${module.id}.name`)}</span>
              <span className="module-desc">{t(`module.${module.id}.desc`)}</span>
              <span className="module-foot">
                <span>
                  {module.alerts} {module.alerts === 1 ? t("dash.alertOne") : t("dash.alertMany")}
                </span>
                <span className="module-last">{timeAgo(module.last_run_at, t)}</span>
              </span>
            </button>
          ))}
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>{t("dash.recent")}</h2>
          <button className="link" type="button" onClick={() => onOpenModule("all")}>
            {t("dash.viewAll")}
          </button>
        </div>
        {recent_alerts.length === 0 ? (
          <EmptyState
            icon={<Icon name="check" size={24} />}
            title={t("dash.noAlerts")}
            text={t("dash.noAlertsText")}
          />
        ) : (
          <ul className="alert-list">
            {recent_alerts.map((alert) => (
              <li key={alert.id}>
                <button className="alert-row" type="button" onClick={() => onOpenAlert(alert.id)}>
                  <SeverityBadge severity={alert.severity} small />
                  <span className="alert-main">
                    <span className="alert-title">{alert.title}</span>
                    <span className="alert-sub">{alert.summary}</span>
                  </span>
                  <span className="alert-meta">
                    <span className="alert-score">{alert.score}</span>
                    <span className="alert-time">{formatTime(alert.created_at)}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="panel system-panel">
        <div className="panel-head">
          <h2>{t("dash.system")}</h2>
          <span className="chip chip-green">{t("dash.online")}</span>
        </div>
        <div className="system-grid">
          <div>
            <span className="muted">{t("dash.engineMode")}</span>
            <b>{t("dash.engineModeValue")}</b>
          </div>
          <div>
            <span className="muted">{t("dash.storage")}</span>
            <b>{system.storage === "local" ? t("dash.storageValue") : t("dash.storageBlocked")}</b>
          </div>
          <div>
            <span className="muted">{t("dash.runsStored")}</span>
            <b>{formatNumber(system.runs_stored)}</b>
          </div>
          <div>
            <span className="muted">{t("dash.alertsStored")}</span>
            <b>{formatNumber(system.alerts_stored)}</b>
          </div>
          <div>
            <span className="muted">{t("dash.processing")}</span>
            <b>{t("dash.processingValue")}</b>
          </div>
        </div>
      </section>
    </div>
  );
}
