import Icon from "./icons.jsx";

const NAV = [
  { id: "dashboard", label: "Dashboard", icon: "activity" },
  { id: "alerts", label: "Alerts", icon: "alert" },
  { id: "modules", label: "Modules", icon: "layers" },
  { id: "reports", label: "Reports", icon: "folder" },
  { id: "analyze", label: "Analyze logs", icon: "upload" },
];

export default function Header({ view, onNavigate, alertCount }) {
  return (
    <header className="header">
      <div className="header-inner">
        <button className="brand" onClick={() => onNavigate("dashboard")} type="button">
          <span className="brand-mark">
            <Icon name="shieldCheck" size={22} />
          </span>
          <span className="brand-text">
            <span className="brand-name">CyberSentinel</span>
            <span className="brand-tag">AI-powered threat detection</span>
          </span>
        </button>

        <nav className="nav" aria-label="Main navigation">
          {NAV.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${view === item.id ? "active" : ""}`}
              onClick={() => onNavigate(item.id)}
            >
              <Icon name={item.icon} size={16} />
              <span>{item.label}</span>
              {item.id === "alerts" && alertCount > 0 ? (
                <span className="nav-count">{alertCount}</span>
              ) : null}
            </button>
          ))}
        </nav>

        <div className="header-status" title="Everything runs in your browser">
          <span className="dot" />
          <span>Local &amp; private</span>
        </div>
      </div>
    </header>
  );
}
