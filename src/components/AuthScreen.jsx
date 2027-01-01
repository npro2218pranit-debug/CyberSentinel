import { useEffect, useState } from "react";
import Icon from "./icons.jsx";
import { useI18n } from "../lib/i18n.jsx";
import {
  checkPassword,
  checkQuickCode,
  createAccount,
  getSavedEmail,
  hasAccount,
  hasPassword,
  makeOtp,
  normaliseEmail,
  normalisePhone,
  setQuickCode,
  setSession,
  setSavedEmail,
} from "../lib/account.js";
import { getMailerSettings, mailerConfigured, sendCodeEmail, setMailerSettings } from "../lib/mailer.js";

export default function AuthScreen({ onDone }) {
  const { t } = useI18n();

  const [mode, setMode] = useState("welcome");
  const [email, setEmail] = useState(() => getSavedEmail());
  const [phone, setPhone] = useState("");
  const [channel, setChannel] = useState("email");
  const [sentCode, setSentCode] = useState("");
  const [entered, setEntered] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");
  const [cooldown, setCooldown] = useState(0);
  const [remember, setRemember] = useState(true);
  const [mail, setMail] = useState(getMailerSettings());

  useEffect(() => {
    if (cooldown <= 0) return undefined;
    const timer = window.setInterval(() => setCooldown((value) => Math.max(0, value - 1)), 1000);
    return () => window.clearInterval(timer);
  }, [cooldown]);

  function go(next) {
    setError("");
    setEntered("");
    setMode(next);
  }

  async function deliver(toEmail, code, noteKey) {
    if (!mailerConfigured()) {
      setError(t("auth2.notSent"));
      return false;
    }
    const result = await sendCodeEmail(toEmail, code);
    if (!result.ok) {
      setError(t("auth2.notSent"));
      return false;
    }
    setInfo(t(noteKey, { email: toEmail }));
    setCooldown(30);
    return true;
  }

  /* --------------------------------------------------------------- sign up */

  async function startSignUp() {
    const clean = normaliseEmail(email);
    if (!clean) return setError(t("auth2.badEmail"));
    if (hasAccount(clean)) return setError(t("auth2.exists"));
    if (phone && !normalisePhone(phone)) return setError(t("auth2.badPhone"));

    const code = makeOtp();
    setSentCode(code);
    if (await deliver(clean, code, "auth2.sentTo")) go("signupCode");
  }

  async function verifySignUp() {
    if (entered.trim() !== sentCode) {
      setError(t("auth2.wrongCode"));
      return;
    }
    createAccount({ email, phone, channel });

    // the second code: quick login, sent to the same email
    const quick = makeOtp();
    setQuickCode(email, quick);
    setSentCode(quick);
    await deliver(normaliseEmail(email), quick, "auth2.quickSent");
    go("quickDone");
  }

  async function resendSignUp() {
    const code = makeOtp();
    setSentCode(code);
    await deliver(normaliseEmail(email), code, "auth2.sentTo");
  }

  /* --------------------------------------------------------------- sign in */

  async function startQuickLogin() {
    const clean = normaliseEmail(email);
    if (!clean) return setError(t("auth2.badEmail"));
    if (!hasAccount(clean)) return setError(t("auth2.noAccount"));
    go("quickLogin");
  }

  function verifyQuickLogin() {
    if (!checkQuickCode(email, entered.trim())) return setError(t("auth2.wrongCode"));
    finishLogin();
  }

  function verifyPasswordLogin() {
    if (!hasPassword(email)) return setError(t("auth2.noPassword"));
    if (!checkPassword(email, password)) return setError(t("auth2.wrongPassword"));
    finishLogin();
  }

  function finishLogin() {
    const clean = normaliseEmail(email);
    setSession(clean);
    if (remember) setSavedEmail(clean);
    onDone();
  }

  /* -------------------------------------------------------------- settings */

  function saveMailer() {
    setMailerSettings(mail);
    setInfo(t("auth2.saved"));
    setError("");
  }

  /* ---------------------------------------------------------------- render */

  return (
    <div className="lock-screen">
      <div className="lock-card panel">
        <span className="brand-mark lock-mark">
          <Icon name="shieldCheck" size={26} />
        </span>
        <h1>{t("auth2.title")}</h1>
        <p className="muted">{t("auth2.sub")}</p>

        {mode === "welcome" ? (
          <>
            <button className="btn btn-primary" type="button" onClick={() => go("signup")}>
              {t("auth2.create")}
            </button>
            <button className="btn btn-ghost" type="button" onClick={() => go("signin")}>
              {t("auth2.have")}
            </button>
            <button className="link" type="button" onClick={() => go("settings")}>
              {t("auth2.settings")}
            </button>
          </>
        ) : null}

        {mode === "signup" ? (
          <>
            <input
              className="lock-input"
              type="email"
              placeholder={t("auth2.email")}
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
            <input
              className="lock-input"
              type="tel"
              placeholder={t("auth2.phone")}
              value={phone}
              onChange={(event) => setPhone(event.target.value)}
            />
            <label className="muted small" htmlFor="channel">
              {t("auth2.channel")}
            </label>
            <select
              id="channel"
              className="lock-input"
              value={channel}
              onChange={(event) => setChannel(event.target.value)}
            >
              <option value="email">{t("auth2.channelEmail")}</option>
              <option value="phone">{t("auth2.channelPhone")}</option>
            </select>
            <p className="mobile-note">{t("auth2.smsNote")}</p>
            {error ? <p className="mobile-error">{error}</p> : null}
            <button className="btn btn-primary" type="button" onClick={startSignUp}>
              {t("auth2.send")}
            </button>
            <button className="link" type="button" onClick={() => go("welcome")}>
              {t("auth2.back")}
            </button>
          </>
        ) : null}

        {mode === "signupCode" ? (
          <>
            <h2 className="lock-code-title">{t("auth2.codeTitle")}</h2>
            <p className="muted small">{info}</p>
            <input
              className="lock-input"
              inputMode="numeric"
              placeholder={t("auth2.codePlaceholder")}
              value={entered}
              onChange={(event) => setEntered(event.target.value)}
            />
            {error ? <p className="mobile-error">{error}</p> : null}
            <button className="btn btn-primary" type="button" onClick={verifySignUp}>
              {t("auth2.verify")}
            </button>
            <button
              className="btn btn-ghost"
              type="button"
              disabled={cooldown > 0}
              onClick={resendSignUp}
            >
              {cooldown > 0 ? t("auth2.resendIn", { n: cooldown }) : t("auth2.resend")}
            </button>
            <button className="link" type="button" onClick={() => go("signup")}>
              {t("auth2.back")}
            </button>
          </>
        ) : null}

        {mode === "quickDone" ? (
          <>
            <h2 className="lock-code-title">{t("auth2.quickDoneTitle")}</h2>
            <p className="muted small">{info}</p>
            <p className="small">{t("auth2.quickDoneSub")}</p>
            <button className="btn btn-primary" type="button" onClick={() => finishLogin()}>
              {t("auth2.continue")}
            </button>
          </>
        ) : null}

        {mode === "signin" ? (
          <>
            <button className="btn btn-primary" type="button" onClick={startQuickLogin}>
              {t("auth2.quickLogin")}
            </button>
            <button className="btn btn-ghost" type="button" onClick={() => go("passwordLogin")}>
              {t("auth2.emailLogin")}
            </button>
            <input
              className="lock-input"
              type="email"
              placeholder={t("auth2.email")}
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
            {error ? <p className="mobile-error">{error}</p> : null}
            <button className="link" type="button" onClick={() => go("welcome")}>
              {t("auth2.back")}
            </button>
          </>
        ) : null}

        {mode === "quickLogin" ? (
          <>
            <h2 className="lock-code-title">{t("auth2.quickTitle")}</h2>
            <p className="muted small">{t("auth2.quickSub")}</p>
            <input
              className="lock-input"
              inputMode="numeric"
              placeholder={t("auth2.codePlaceholder")}
              value={entered}
              onChange={(event) => setEntered(event.target.value)}
            />
            {error ? <p className="mobile-error">{error}</p> : null}
            <button className="btn btn-primary" type="button" onClick={verifyQuickLogin}>
              {t("auth2.login")}
            </button>
            <button className="link" type="button" onClick={() => go("signin")}>
              {t("auth2.back")}
            </button>
          </>
        ) : null}

        {mode === "passwordLogin" ? (
          <>
            <h2 className="lock-code-title">{t("auth2.emailLogin")}</h2>
            <input
              className="lock-input"
              type="email"
              placeholder={t("auth2.email")}
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
            <input
              className="lock-input"
              type="password"
              placeholder={t("auth2.passwordPlaceholder")}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
            {error ? <p className="mobile-error">{error}</p> : null}
            <button className="btn btn-primary" type="button" onClick={verifyPasswordLogin}>
              {t("auth2.login")}
            </button>
            <button className="link" type="button" onClick={() => go("signin")}>
              {t("auth2.back")}
            </button>
          </>
        ) : null}

        {mode === "settings" ? (
          <>
            <h2 className="lock-code-title">{t("auth2.settingsTitle")}</h2>
            <p className="muted small">{t("auth2.settingsNote")}</p>
            <input
              className="lock-input"
              placeholder={t("auth2.serviceId")}
              value={mail.serviceId}
              onChange={(event) => setMail({ ...mail, serviceId: event.target.value })}
            />
            <input
              className="lock-input"
              placeholder={t("auth2.templateId")}
              value={mail.templateId}
              onChange={(event) => setMail({ ...mail, templateId: event.target.value })}
            />
            <input
              className="lock-input"
              placeholder={t("auth2.publicKey")}
              value={mail.publicKey}
              onChange={(event) => setMail({ ...mail, publicKey: event.target.value })}
            />
            {info ? <p className="small">{info}</p> : null}
            <button className="btn btn-primary" type="button" onClick={saveMailer}>
              {t("auth2.save")}
            </button>
            <button className="link" type="button" onClick={() => go("welcome")}>
              {t("auth2.back")}
            </button>
          </>
        ) : null}

        <label className="small muted auth-remember">
          <input
            type="checkbox"
            checked={remember}
            onChange={(event) => setRemember(event.target.checked)}
          />
          {t("auth2.saveEmail")}
        </label>
      </div>
    </div>
  );
}
