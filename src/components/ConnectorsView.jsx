import { useState } from "react";
import Icon from "./icons.jsx";
import { CONNECTORS, connectorState, setConnectorEnabled } from "../lib/connectors.js";
import { useI18n } from "../lib/i18n.jsx";
import {
  PERMISSIONS,
  getPermissions,
  getSecurityEmail,
  setPermission,
  setSecurityEmail,
} from "../lib/permissions.js";

const CONNECTOR_ICONS = {
  demo: "play",
  paste: "file",
  json: "file",
  csv: "file",
  api: "globe",
  gmail: "mail",
};

export default function ConnectorsView({ onGoToAnalyze }) {
  const { t } = useI18n();
  const [, bump] = useState(0);
  const state = connectorState();
  const perms = getPermissions();
  const [securityEmail, setSecurityEmailState] = useState(() => getSecurityEmail());

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>{t("conn.title")}</h1>
          <p className="muted">{t("conn.sub")}</p>
        </div>
        <span className="chip chip-green">{t("conn.note")}</span>
      </div>

      <section className="panel permissions-panel">
        <div className="panel-head">
          <h2>{t("perm.title")}</h2>
          <span className="chip">{t("perm.note")}</span>
        </div>
        <div className="permission-grid">
          {PERMISSIONS.map((perm) => {
            const on = Boolean(perms[perm.id]);
            return (
              <div key={perm.id} className="permission-card">
                <div>
                  <strong>{t(perm.nameKey)}</strong>
                  <p className="muted small">{t(perm.descKey)}</p>
                  {perm.id === "email" ? (
                    <div className="mobile-row permission-email">
                      <input
                        type="email"
                        placeholder={t("perm.emailExtraPlaceholder")}
                        value={securityEmail}
                        onChange={(event) => setSecurityEmailState(event.target.value)}
                      />
                      <button
                        type="button"
                        className="btn btn-ghost"
                        onClick={() => {
                          const saved = setSecurityEmail(securityEmail);
                          setSecurityEmailState(saved);
                          bump((value) => value + 1);
                        }}
                      >
                        {t("perm.emailExtraSave")}
                      </button>
                    </div>
                  ) : null}
                </div>
                <button
                  type="button"
                  className={`btn ${on ? "btn-ghost" : "btn-primary"}`}
                  onClick={() => {
                    setPermission(perm.id, !on);
                    bump((value) => value + 1);
                  }}
                >
                  {on ? t("perm.on") : t("perm.off")}
                </button>
              </div>
            );
          })}
        </div>
      </section>

      <div className="connector-grid">
        {CONNECTORS.map((connector) => {
          const enabled = Boolean(state[connector.id]);
          return (
            <section
              key={connector.id}
              className={`panel connector-card ${enabled ? "on" : ""}`}
            >
              <div className="connector-head">
                <span className="module-icon">
                  <Icon name={CONNECTOR_ICONS[connector.id] || "file"} size={20} />
                </span>
                <span
                  className={`badge badge-small ${
                    connector.kind === "builtin" ? "badge-clear" : ""
                  }`}
                >
                  {t(`conn.kind.${connector.kind}`)}
                </span>
              </div>

              <h2>{t(connector.nameKey)}</h2>
              <p className="muted">{t(connector.descKey)}</p>

              <div className="connector-foot">
                {!connector.available ? (
                  <span className="chip">{t("conn.plannedBadge")}</span>
                ) : connector.optional ? (
                  <button
                    type="button"
                    className={`btn ${enabled ? "btn-ghost" : "btn-primary"}`}
                    onClick={() => {
                      setConnectorEnabled(connector.id, !enabled);
                      bump((value) => value + 1);
                    }}
                  >
                    {enabled ? t("conn.disable") : t("conn.enable")}
                  </button>
                ) : (
                  <span className="chip chip-green">{t("conn.alwaysOn")}</span>
                )}
              </div>
            </section>
          );
        })}
      </div>

      <p className="connector-footnote muted">
        {t("conn.where")}{" "}
        <button className="link" type="button" onClick={onGoToAnalyze}>
          {t("conn.goAnalyze")}
        </button>
      </p>
    </div>
  );
}
