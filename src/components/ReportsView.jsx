import { useState } from "react";
import Icon from "./icons.jsx";
import { EmptyState, SeverityBadge, formatNumber, formatTime } from "./ui.jsx";
import { getReport } from "../lib/store.js";
import { useI18n } from "../lib/i18n.jsx";

export default function ReportsView({ reports }) {
  const { t } = useI18n();
  const [openId, setOpenId] = useState(reports[0]?.id ?? null);
  const detail = openId ? getReport(openId) : null;

  function moduleLabel(moduleId) {
    return moduleId === "demo" ? t("reports.fullDemo") : t(`module.${moduleId}.name`);
  }

  if (reports.length === 0) {
    return (
      <div className="view">
        <div className="view-head">
          <div>
            <h1>{t("reports.title")}</h1>
            <p className="muted">{t("reports.sub")}</p>
          </div>
        </div>
        <section className="panel">
          <EmptyState
            icon={<Icon name="folder" size={26} />}
            title={t("reports.emptyTitle")}
            text={t("reports.emptyText")}
          />
        </section>
      </div>
    );
  }

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>{t("reports.title")}</h1>
          <p className="muted">{t("reports.sub")}</p>
        </div>
        <span className="chip">{t("reports.runs", { n: reports.length })}</span>
      </div>

      <div className="reports-layout">
        <ul className="panel report-list">
          {reports.map((report) => (
            <li key={report.id}>
              <button
                type="button"
                className={`report-row ${openId === report.id ? "selected" : ""}`}
                onClick={() => setOpenId(report.id)}
              >
                <span className={`report-dot level-${report.risk_level}`} />
                <span className="report-main">
                  <span className="report-title">{moduleLabel(report.module)}</span>
                  <span className="report-sub">
                    {t("reports.meta", {
                      time: formatTime(report.created_at),
                      records: formatNumber(report.events_analyzed),
                      alerts: `${report.alerts_created} ${report.alerts_created === 1 ? t("dash.alertOne") : t("dash.alertMany")}`,
                      source: report.source,
                    })}
                  </span>
                </span>
                <span className="report-score">
                  {report.risk_score}
                  <small>/100</small>
                </span>
              </button>
            </li>
          ))}
        </ul>

        <aside className="panel report-detail">
          {detail ? (
            <>
              <div className="detail-head">
                <span className="chip">{moduleLabel(detail.report.module)}</span>
                <span className="chip chip-muted">{t("reports.run", { n: detail.report.id })}</span>
              </div>
              <h2>
                {detail.report.risk_score}/100 - {t(`level.${detail.report.risk_level}`)}
              </h2>
              <p className="muted">
                {formatTime(detail.report.created_at)} ·{" "}
                {t("reports.analysed", {
                  records: formatNumber(detail.report.events_analyzed),
                  ms: detail.report.duration_ms,
                })}
              </p>

              <div className="detail-block">
                <h3>{t("reports.why")}</h3>
                <ul className="reasons">
                  {detail.report.risk.explanation.map((line, index) => (
                    <li key={index}>{line}</li>
                  ))}
                </ul>
              </div>

              {detail.report.risk.recommendations.length > 0 ? (
                <div className="detail-block">
                  <h3>{t("reports.steps")}</h3>
                  <ul className="reasons">
                    {detail.report.risk.recommendations.map((line, index) => (
                      <li key={index}>{line}</li>
                    ))}
                  </ul>
                </div>
              ) : null}

              <div className="detail-block">
                <h3>{t("reports.alertsInRun", { n: detail.alerts.length })}</h3>
                {detail.alerts.length === 0 ? (
                  <p className="muted">{t("reports.none")}</p>
                ) : (
                  <ul className="mini-alerts">
                    {detail.alerts.map((alert) => (
                      <li key={alert.id}>
                        <SeverityBadge severity={alert.severity} small />
                        <span>{alert.title}</span>
                        <b>{alert.score}</b>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </>
          ) : (
            <EmptyState
              icon={<Icon name="folder" size={24} />}
              title={t("reports.pickTitle")}
              text={t("reports.pickText")}
            />
          )}
        </aside>
      </div>
    </div>
  );
}
