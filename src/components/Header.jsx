import Icon from "./icons.jsx";
import { useI18n } from "../lib/i18n.jsx";
import { getSession, signOut } from "../lib/account.js";

const NAV = [
  { id: "dashboard", key: "nav.dashboard", icon: "activity" },
  { id: "alerts", key: "nav.alerts", icon: "alert" },
  { id: "modules", key: "nav.modules", icon: "layers" },
  { id: "reports", key: "nav.reports", icon: "folder" },
  { id: "analyze", key: "nav.analyze", icon: "upload" },
  { id: "connectors", key: "nav.connectors", icon: "plug" },
  { id: "safety", key: "nav.safety", icon: "shieldCheck" },
  { id: "assistant", key: "nav.assistant", icon: "cpu" },
];

export default function Header({ view, onNavigate, alertCount }) {
  const { t, lang, setLang, languages } = useI18n();

  return (
    <header className="header">
      <div className="header-inner">
        <button className="brand" onClick={() => onNavigate("dashboard")} type="button">
          <span className="brand-mark">
            <Icon name="shieldCheck" size={22} />
          </span>
          <span className="brand-text">
            <span className="brand-name">CyberSentinel</span>
            <span className="brand-tag">{t("brand.tagline")}</span>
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
              <span>{t(item.key)}</span>
              {item.id === "alerts" && alertCount > 0 ? (
                <span className="nav-count">{alertCount}</span>
              ) : null}
            </button>
          ))}
        </nav>

        <label className="lang-picker">
          <Icon name="globe" size={16} />
          <span className="sr-only">{t("nav.language")}</span>
          <select
            value={lang}
            aria-label={t("nav.language")}
            onChange={(event) => setLang(event.target.value)}
          >
            {languages.map((language) => (
              <option key={language.code} value={language.code}>
                {language.native}
              </option>
            ))}
          </select>
        </label>

        <div className="header-status" title={t("brand.local")}>
          <span className="dot" />
          <span>{getSession() || t("brand.local")}</span>
        </div>
        {getSession() ? (
          <button
            className="link"
            type="button"
            onClick={() => {
              signOut();
              window.location.reload();
            }}
          >
            {t("auth.signOut")}
          </button>
        ) : null}
      </div>
    </header>
  );
}
