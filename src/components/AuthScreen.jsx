import { useState } from "react";
import Icon from "./icons.jsx";
import { useI18n } from "../lib/i18n.jsx";
import {
  getAccount,
  hasAccount,
  makeOtp,
  normaliseEmail,
  setSession,
  signUp,
} from "../lib/account.js";

export default function AuthScreen({ onDone }) {
  const { t } = useI18n();
  const [mode, setMode] = useState("choose"); // choose | signup | signin | otp
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [code, setCode] = useState("");
  const [entered, setEntered] = useState("");
  const [error, setError] = useState("");

  function go(next) {
    setError("");
    setEntered("");
    setMode(next);
  }

  function beginSignUp() {
    const clean = normaliseEmail(email);
    if (!clean) {
      setError(t("auth.badEmail"));
      return;
    }
    if (hasAccount(clean)) {
      setError(t("auth.exists"));
      return;
    }
    signUp(clean, phone);
    setEmail(clean);
    setCode(makeOtp());
    go("otp");
  }

  function beginSignIn() {
    const clean = normaliseEmail(email);
    if (!clean) {
      setError(t("auth.badEmail"));
      return;
    }
    if (!hasAccount(clean)) {
      setError(t("auth.noAccount"));
      return;
    }
    setEmail(clean);
    setCode(makeOtp());
    go("otp");
  }

  function verify() {
    if (entered.trim() === code) {
      setSession(email);
      onDone();
      return;
    }
    setError(t("auth.wrongCode"));
  }

  const account = getAccount(email);

  return (
    <div className="lock-screen">
      <div className="lock-card panel">
        <span className="brand-mark lock-mark">
          <Icon name="shieldCheck" size={26} />
        </span>
        <h1>{t("auth.title")}</h1>
        <p className="muted">{t("auth.sub")}</p>

        {mode === "choose" ? (
          <>
            <button className="btn btn-primary" type="button" onClick={() => go("signup")}>
              {t("auth.new")}
            </button>
            <button className="btn btn-ghost" type="button" onClick={() => go("signin")}>
              {t("auth.have")}
            </button>
            <button className="link" type="button" onClick={onDone}>
              {t("auth.guest")}
            </button>
          </>
        ) : null}

        {mode === "signup" || mode === "signin" ? (
          <>
            <input
              className="lock-input"
              type="email"
              placeholder={t("auth.email")}
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
            {mode === "signup" ? (
              <input
                className="lock-input"
                type="tel"
                placeholder={t("auth.phone")}
                value={phone}
                onChange={(event) => setPhone(event.target.value)}
              />
            ) : null}
            {error ? <p className="mobile-error">{error}</p> : null}
            <button
              className="btn btn-primary"
              type="button"
              onClick={mode === "signup" ? beginSignUp : beginSignIn}
            >
              {t("auth.send")}
            </button>
            <button className="link" type="button" onClick={() => go("choose")}>
              {t("auth.back")}
            </button>
          </>
        ) : null}

        {mode === "otp" ? (
          <>
            <h2 className="lock-code-title">{t("auth.codeTitle")}</h2>
            <p className="muted small">{t("auth.codeSub", { email })}</p>
            <p className="lock-code">{t("auth.codeShown", { code })}</p>
            {account && account.phone ? (
              <a
                className="btn btn-ghost"
                href={`sms:${account.phone}?body=${encodeURIComponent(`CyberSentinel code: ${code}`)}`}
              >
                <Icon name="mail" size={16} />
                {t("auth.smsLink")}
              </a>
            ) : null}
            <p className="mobile-note">{t("auth.phoneNote")}</p>

            <input
              className="lock-input"
              inputMode="numeric"
              placeholder={t("auth.codePlaceholder")}
              value={entered}
              onChange={(event) => setEntered(event.target.value)}
            />
            {error ? <p className="mobile-error">{error}</p> : null}
            <button className="btn btn-primary" type="button" onClick={verify}>
              {t("auth.verify")}
            </button>
            <button className="link" type="button" onClick={() => go("choose")}>
              {t("auth.back")}
            </button>
          </>
        ) : null}
      </div>
    </div>
  );
}
