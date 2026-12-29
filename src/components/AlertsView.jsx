import { useEffect, useMemo, useState } from "react";
import Icon from "./icons.jsx";
import { EmptyState, SeverityBadge, ScoreBar, formatTime } from "./ui.jsx";
import { getAlert, getAlerts } from "../lib/store.js";
import { ENGINES, MODULE_IDS } from "../engines/index.js";

const SEVERITIES = ["all", "critical", "high", "medium", "low"];

export default function AlertsView({ version, initialModule = "all", focusId = null }) {
  const [severity, setSeverity] = useState("all");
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

  const selected = selectedId ? alerts.find((alert) => alert.id === selectedId) || getAlert(selectedId) : null;

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>Security alerts</h1>
          <p className="muted">
            Every alert shows the reasons it fired, the evidence it looked at and what to do next.
          </p>
        </div>
        <span className="chip">{alerts.length} shown</span>
      </div>

      <div className="filter-bar">
        <div className="search-box">
          <Icon name="search" size={16} />
          <input
            type="search"
            placeholder="Search title, summary or entity"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </div>

        <select value={severity} onChange={(event) => setSeverity(event.target.value)} aria-label="Filter by severity">
          {SEVERITIES.map((level) => (
            <option key={level} value={level}>
              {level === "all" ? "All severities" : level[0].toUpperCase() + level.slice(1)}
            </option>
          ))}
        </select>

        <select value={module} onChange={(event) => setModule(event.target.value)} aria-label="Filter by module">
          <option value="all">All modules</option>
          {MODULE_IDS.map((id) => (
            <option key={id} value={id}>
              {ENGINES[id].short}
            </option>
          ))}
        </select>
      </div>

      {alerts.length === 0 ? (
        <section className="panel">
          <EmptyState
            icon={<Icon name="check" size={26} />}
            title="No alerts match these filters"
            text="Run the demo scan from the dashboard, or change the filters above."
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

          <aside className="panel alert-detail">
            {selected ? (
              <>
                <div className="detail-head">
                  <SeverityBadge severity={selected.severity} />
                  <span className="chip">{ENGINES[selected.module]?.name || selected.module}</span>
                </div>
                <h2>{selected.title}</h2>
                <p className="detail-summary">{selected.summary}</p>

                <div className="detail-score">
                  <span className="muted">Rule score</span>
                  <b>{selected.score}/100</b>
                </div>
                <ScoreBar score={selected.score} severity={selected.severity} />

                <div className="detail-block">
                  <h3>Why it was flagged</h3>
                  <ul className="reasons">
                    {selected.reasons.map((reason, index) => (
                      <li key={index}>{reason}</li>
                    ))}
                  </ul>
                </div>

                <div className="detail-block">
                  <h3>What to do</h3>
                  <p>{selected.recommendation}</p>
                </div>

                <div className="detail-block">
                  <h3>Evidence</h3>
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

                <div className="detail-block">
                  <h3>Affected entity</h3>
                  <p className="mono">{selected.entity}</p>
                </div>
              </>
            ) : (
              <EmptyState
                icon={<Icon name="search" size={24} />}
                title="Pick an alert"
                text="Select an alert on the left to see its explanation, evidence and recommendation."
              />
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
