/** Small shared UI pieces: severity badge, risk gauge, formatting helpers. */

export const SEVERITY_META = {
  low: { label: "Low", color: "#38bdf8", soft: "rgba(56, 189, 248, 0.12)" },
  medium: { label: "Medium", color: "#fbbf24", soft: "rgba(251, 191, 36, 0.12)" },
  high: { label: "High", color: "#fb923c", soft: "rgba(251, 146, 60, 0.14)" },
  critical: { label: "Critical", color: "#f87171", soft: "rgba(248, 113, 113, 0.16)" },
};

export function severityColor(level) {
  return (SEVERITY_META[level] || SEVERITY_META.low).color;
}

export function SeverityBadge({ severity, small = false }) {
  const meta = SEVERITY_META[severity] || SEVERITY_META.low;
  return (
    <span
      className={`badge ${small ? "badge-small" : ""}`}
      style={{ color: meta.color, background: meta.soft, borderColor: `${meta.color}44` }}
    >
      {meta.label}
    </span>
  );
}

export function Gauge({ score, level }) {
  const radius = 68;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score || 0));
  const dash = (clamped / 100) * circumference;
  const color = severityColor(level);

  return (
    <div className="gauge">
      <svg viewBox="0 0 180 180" role="img" aria-label={`Risk score ${clamped} out of 100`}>
        <circle className="gauge-track" cx="90" cy="90" r={radius} />
        <circle
          className="gauge-value"
          cx="90"
          cy="90"
          r={radius}
          stroke={color}
          strokeDasharray={`${dash} ${circumference}`}
        />
      </svg>
      <div className="gauge-center">
        <span className="gauge-score" style={{ color }}>
          {clamped}
        </span>
        <span className="gauge-unit">/ 100</span>
      </div>
    </div>
  );
}

export function formatTime(iso) {
  if (!iso) return "-";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "-";
  return date.toLocaleString("en-IN", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatNumber(value) {
  return new Intl.NumberFormat("en-IN").format(value || 0);
}

export function timeAgo(iso) {
  if (!iso) return "never";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "never";
  const seconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.floor(hours / 24);
  return `${days} d ago`;
}

export function EmptyState({ icon, title, text, children }) {
  return (
    <div className="empty">
      {icon ? <div className="empty-icon">{icon}</div> : null}
      <h3>{title}</h3>
      {text ? <p>{text}</p> : null}
      {children}
    </div>
  );
}

export function ScoreBar({ score, severity }) {
  const color = severityColor(severity);
  return (
    <div className="scorebar" title={`Rule score ${score}/100`}>
      <div className="scorebar-fill" style={{ width: `${score}%`, background: color }} />
    </div>
  );
}
