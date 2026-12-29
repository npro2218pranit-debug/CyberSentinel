import Icon, { MODULE_ICONS } from "./icons.jsx";
import { EmptyState, Gauge, SeverityBadge, formatNumber, formatTime, timeAgo } from "./ui.jsx";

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

export default function Dashboard({
  dashboard,
  scanning,
  onDemoScan,
  onReset,
  onOpenModule,
  onOpenAlert,
}) {
  const { risk, totals, severity_counts, modules, recent_alerts, system } = dashboard;
  const hasData = totals.alerts > 0 || totals.runs > 0;
  const severityTotal =
    severity_counts.low + severity_counts.medium + severity_counts.high + severity_counts.critical;

  return (
    <div className="dashboard">
      <section className="hero">
        <div className="panel risk-panel">
          <div className="panel-head">
            <h2>Overall security risk</h2>
            <span className="chip">{risk.method}</span>
          </div>

          <div className="risk-body">
            <Gauge score={risk.score} level={risk.level} />
            <div className="risk-info">
              <div className={`risk-level level-${risk.level}`}>{risk.level.toUpperCase()}</div>
              <ul className="explain">
                {risk.explanation.map((line, index) => (
                  <li key={index}>{line}</li>
                ))}
              </ul>
            </div>
          </div>

          {risk.recommendations.length > 0 ? (
            <div className="recommend">
              <h3>Recommended next steps</h3>
              <ul>
                {risk.recommendations.map((item, index) => (
                  <li key={index}>{item}</li>
                ))}
              </ul>
            </div>
          ) : null}

          <p className="disclaimer">{risk.disclaimer}</p>
        </div>

        <div className="hero-side">
          <div className="stat-grid">
            <Stat label="Events analysed" value={formatNumber(totals.events_analyzed)} icon="activity" />
            <Stat label="Threats detected" value={formatNumber(totals.alerts)} icon="alert" />
            <Stat label="Analysis runs" value={formatNumber(totals.runs)} icon="layers" />
            <Stat label="Last scan" value={timeAgo(totals.last_scan_at)} icon="clock" />
          </div>

          <div className="panel severity-panel">
            <h3>Alerts by severity</h3>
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
                    title={`${count} ${level}`}
                  />
                );
              })}
            </div>
            <div className="severity-legend">
              {["low", "medium", "high", "critical"].map((level) => (
                <span key={level} className={`legend-item sev-${level}`}>
                  <span className="legend-dot" />
                  {level} <b>{severity_counts[level] || 0}</b>
                </span>
              ))}
            </div>
          </div>

          <div className="panel demo-panel">
            <div>
              <h3>Safe demo scan</h3>
              <p>
                Runs all five engines on synthetic log data generated inside your browser. No real
                machine, file or network is touched.
              </p>
            </div>
            <div className="demo-actions">
              <button className="btn btn-primary" type="button" onClick={onDemoScan} disabled={scanning}>
                {scanning ? <span className="spinner" /> : <Icon name="play" size={16} />}
                {scanning ? "Scanning..." : "Run demo scan"}
              </button>
              {hasData ? (
                <button className="btn btn-ghost" type="button" onClick={onReset}>
                  <Icon name="trash" size={16} />
                  Clear data
                </button>
              ) : null}
            </div>
          </div>
        </div>
      </section>

      {!hasData ? (
        <section className="panel">
          <EmptyState
            icon={<Icon name="shield" size={28} />}
            title="No data analysed yet"
            text="Run the safe demo scan to see all five detection modules, the risk score and the explanations in action."
          >
            <button className="btn btn-primary" type="button" onClick={onDemoScan} disabled={scanning}>
              {scanning ? <span className="spinner" /> : <Icon name="play" size={16} />}
              {scanning ? "Scanning..." : "Run demo scan"}
            </button>
          </EmptyState>
        </section>
      ) : null}

      <section className="panel">
        <div className="panel-head">
          <h2>Detection modules</h2>
          <span className="muted">5 engines</span>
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
                  <span className="badge badge-small badge-clear">Clear</span>
                )}
              </span>
              <span className="module-name">{module.name}</span>
              <span className="module-desc">{module.description}</span>
              <span className="module-foot">
                <span>
                  {module.alerts} alert{module.alerts === 1 ? "" : "s"}
                </span>
                <span className="module-last">{timeAgo(module.last_run_at)}</span>
              </span>
            </button>
          ))}
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Recent security alerts</h2>
          <button className="link" type="button" onClick={() => onOpenModule("all")}>
            View all
          </button>
        </div>
        {recent_alerts.length === 0 ? (
          <EmptyState
            icon={<Icon name="check" size={24} />}
            title="No alerts yet"
            text="Alerts appear here as soon as a detection rule fires."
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
          <h2>System status</h2>
          <span className="chip chip-green">Online</span>
        </div>
        <div className="system-grid">
          <div>
            <span className="muted">Engine mode</span>
            <b>{system.engine_mode}</b>
          </div>
          <div>
            <span className="muted">Storage</span>
            <b>{system.storage}</b>
          </div>
          <div>
            <span className="muted">Runs stored</span>
            <b>{formatNumber(system.runs_stored)}</b>
          </div>
          <div>
            <span className="muted">Alerts stored</span>
            <b>{formatNumber(system.alerts_stored)}</b>
          </div>
          <div>
            <span className="muted">Processing</span>
            <b>{system.processing}</b>
          </div>
        </div>
      </section>
    </div>
  );
}
