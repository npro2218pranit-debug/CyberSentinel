import { useState } from "react";
import Icon from "./icons.jsx";
import { EmptyState, SeverityBadge, formatNumber, formatTime } from "./ui.jsx";
import { ENGINES } from "../engines/index.js";
import { getReport } from "../lib/store.js";

function moduleLabel(moduleId) {
  return moduleId === "demo" ? "Full demo scan (all 5 modules)" : ENGINES[moduleId]?.name || moduleId;
}

export default function ReportsView({ reports }) {
  const [openId, setOpenId] = useState(reports[0]?.id ?? null);
  const detail = openId ? getReport(openId) : null;

  if (reports.length === 0) {
    return (
      <div className="view">
        <div className="view-head">
          <div>
            <h1>Detection reports</h1>
            <p className="muted">Every analysis run is stored here with its risk result.</p>
          </div>
        </div>
        <section className="panel">
          <EmptyState
            icon={<Icon name="folder" size={26} />}
            title="No reports yet"
            text="Run the demo scan or analyse some logs, and the report will appear here."
          />
        </section>
      </div>
    );
  }

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>Detection reports</h1>
          <p className="muted">Every analysis run is stored here with its risk result and alerts.</p>
        </div>
        <span className="chip">{reports.length} runs</span>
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
                    {formatTime(report.created_at)} · {formatNumber(report.events_analyzed)} records ·{" "}
                    {report.alerts_created} alert{report.alerts_created === 1 ? "" : "s"} ·{" "}
                    {report.source}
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
                <span className="chip chip-muted">run #{detail.report.id}</span>
              </div>
              <h2>
                Risk {detail.report.risk_score}/100 - {detail.report.risk_level.toUpperCase()}
              </h2>
              <p className="muted">
                {formatTime(detail.report.created_at)} · {formatNumber(detail.report.events_analyzed)}{" "}
                records analysed in {detail.report.duration_ms} ms
              </p>

              <div className="detail-block">
                <h3>Why this score</h3>
                <ul className="reasons">
                  {detail.report.risk.explanation.map((line, index) => (
                    <li key={index}>{line}</li>
                  ))}
                </ul>
              </div>

              {detail.report.risk.recommendations.length > 0 ? (
                <div className="detail-block">
                  <h3>Recommended next steps</h3>
                  <ul className="reasons">
                    {detail.report.risk.recommendations.map((line, index) => (
                      <li key={index}>{line}</li>
                    ))}
                  </ul>
                </div>
              ) : null}

              <div className="detail-block">
                <h3>Alerts in this run ({detail.alerts.length})</h3>
                {detail.alerts.length === 0 ? (
                  <p className="muted">No rule fired on this data.</p>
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
              title="Pick a report"
              text="Select a run on the left to see its risk explanation."
            />
          )}
        </aside>
      </div>
    </div>
  );
}
