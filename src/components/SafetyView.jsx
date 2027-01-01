import { useMemo, useState } from "react";
import Icon from "./icons.jsx";
import { useI18n } from "../lib/i18n.jsx";
import { runSafetyChecks, virusTotalLink } from "../lib/safety.js";
import { clearLock, getLock, setPin } from "../lib/lock.js";
import { checkPassword, getSession, hasPassword, setPassword } from "../lib/account.js";

const CHECK_IDS = ["https", "csp", "network", "thirdParty", "storage"];
const TIP_COUNT = 5;

function AppLockPanel({ onLock }) {
  const { t } = useI18n();
  const [pin, setPin] = useState("");
  const [on, setOn] = useState(() => getLock().enabled);
  const [error, setError] = useState("");

  function save() {
    if (!setPin(pin)) {
      setError(t("safety.lockBadPin"));
      return;
    }
    setPin("");
    setError("");
    setOn(true);
  }

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>{t("safety.lockTitle")}</h2>
        <span className={`chip ${on ? "chip-green" : ""}`}>
          {on ? t("safety.lockOn") : t("safety.lockOff")}
        </span>
      </div>
      <p className="muted">{t("safety.lockText")}</p>

      <div className="mobile-row">
        <input
          type="password"
          inputMode="numeric"
          placeholder={t("safety.lockPinPlaceholder")}
          value={pin}
          aria-label={t("safety.lockTitle")}
          onChange={(event) => setPin(event.target.value)}
        />
        <button className="btn btn-primary" type="button" onClick={save}>
          {t("safety.lockSet")}
        </button>
        {on ? (
          <>
            <button className="btn btn-ghost" type="button" onClick={onLock}>
              {t("safety.lockNow")}
            </button>
            <button
              className="btn btn-ghost"
              type="button"
              onClick={() => {
                clearLock();
                setOn(false);
              }}
            >
              {t("safety.lockRemove")}
            </button>
          </>
        ) : null}
      </div>

      {error ? <p className="mobile-error">{error}</p> : null}
      <p className="mobile-note">{t("safety.lockNote")}</p>
    </section>
  );
}


function PasswordPanel() {
  const { t } = useI18n();
  const email = getSession();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [message, setMessage] = useState("");

  if (!email) return null;

  function save() {
    if (hasPassword(email) && !checkPassword(email, current)) {
      setMessage(t("auth2.wrongCurrent"));
      return;
    }
    if (String(next).length < 6) {
      setMessage(t("auth2.passwordTooShort"));
      return;
    }
    setPassword(email, next);
    setCurrent("");
    setNext("");
    setMessage(t("auth2.passwordChanged"));
  }

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>{t("auth2.passwordTitle")}</h2>
        <span className="chip">{email}</span>
      </div>
      <p className="muted">
        {hasPassword(email) ? t("auth2.passwordHave") : t("auth2.passwordNone")}
      </p>
      <div className="mobile-row">
        {hasPassword(email) ? (
          <input
            type="password"
            placeholder={t("auth2.currentPassword")}
            value={current}
            onChange={(event) => setCurrent(event.target.value)}
          />
        ) : null}
        <input
          type="password"
          placeholder={t("auth2.newPassword")}
          value={next}
          onChange={(event) => setNext(event.target.value)}
        />
        <button className="btn btn-primary" type="button" onClick={save}>
          {hasPassword(email) ? t("auth2.changePassword") : t("auth2.setPassword")}
        </button>
      </div>
      {message ? <p className="small">{message}</p> : null}
    </section>
  );
}

export default function SafetyView({ onLock }) {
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

      <PasswordPanel />

      <AppLockPanel onLock={onLock} />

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
