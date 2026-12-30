import { useMemo, useState } from "react";
import Icon from "./icons.jsx";
import { useI18n } from "../lib/i18n.jsx";
import { runSafetyChecks, virusTotalLink } from "../lib/safety.js";

const CHECK_IDS = ["https", "csp", "network", "thirdParty", "storage"];
const TIP_COUNT = 5;

export default function SafetyView() {
  const { t } = useI18n();
  const [hash, setHash] = useState("");
  const checks = useMemo(() => runSafetyChecks(), []);
  const allOk = checks.every((check) => check.ok);
  const link = virusTotalLink(hash);

  return (
    <div className="view">
      <div className="view-head">
        <div>
          <h1>{t("safety.title")}</h1>
          <p className="muted">{t("safety.sub")}</p>
        </div>
        <span className={`chip ${allOk ? "chip-green" : ""}`}>
          {allOk ? t("safety.allGood") : t("safety.someFail")}
        </span>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h2>{t("safety.checksTitle")}</h2>
        </div>
        <ul className="check-list">
          {CHECK_IDS.map((id) => {
            const check = checks.find((item) => item.id === id);
            const ok = Boolean(check && check.ok);
            return (
              <li key={id} className={ok ? "check-ok" : "check-bad"}>
                <span className="check-icon">
                  <Icon name={ok ? "shieldCheck" : "alert"} size={18} />
                </span>
                <span className="check-main">
                  <span className="check-title">{t(`safety.check.${id}.title`)}</span>
                  <span className="check-detail muted">
                    {t(`safety.check.${id}.${ok ? "ok" : "bad"}`)}
                  </span>
                </span>
                <span className={`badge badge-small ${ok ? "badge-clear" : ""}`}>
                  {ok ? t("safety.pass") : t("safety.fail")}
                </span>
              </li>
            );
          })}
        </ul>
      </section>

      <div className="safety-grid">
        <section className="panel">
          <div className="panel-head">
            <h2>{t("safety.tipsTitle")}</h2>
          </div>
          <ul className="list text">
            {Array.from({ length: TIP_COUNT }, (_, index) => (
              <li key={index}>{t(`safety.tip.${index}`)}</li>
            ))}
          </ul>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2>{t("safety.vtTitle")}</h2>
          </div>
          <p className="muted">{t("safety.vtNote")}</p>
          <div className="mobile-row">
            <input
              type="text"
              placeholder={t("safety.vtPlaceholder")}
              value={hash}
              aria-label={t("safety.vtTitle")}
              onChange={(event) => setHash(event.target.value)}
            />
            {link ? (
              <a className="btn btn-primary" href={link} target="_blank" rel="noreferrer noopener">
                {t("safety.vtOpen")}
              </a>
            ) : (
              <button className="btn btn-ghost" type="button" disabled>
                {t("safety.vtOpen")}
              </button>
            )}
          </div>
          <p className="mobile-note">{t("safety.vtWhy")}</p>
        </section>
      </div>
    </div>
  );
}
