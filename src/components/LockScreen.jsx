import { useState } from "react";
import Icon from "./icons.jsx";
import { useI18n } from "../lib/i18n.jsx";
import {
  checkPin,
  identityClues,
  isSuspicious,
  makeCode,
  registerWrong,
  resetWrong,
} from "../lib/lock.js";
import { getAlertSettings, smsLink } from "../lib/notify.js";

export default function LockScreen({ onUnlock }) {
  const { t } = useI18n();
  const [pin, setPin] = useState("");
  const [error, setError] = useState("");
  const [step, setStep] = useState("pin"); // "pin" | "code"
  const [code, setCode] = useState("");
  const [entered, setEntered] = useState("");
  const [attempts, setAttempts] = useState(0);

  const clues = identityClues();
  const suspicious = isSuspicious({ ...clues, wrongAttempts: Math.max(clues.wrongAttempts, attempts) });
  const phone = getAlertSettings().phone;

  function unlockWithPin() {
    if (checkPin(pin)) {
      resetWrong();
      onUnlock();
      return;
    }
    const wrong = registerWrong();
    setAttempts(wrong);
    setPin("");
    setError(t("lock.wrong"));
    if (wrong >= 3) startCode();
  }

  function startCode() {
    setCode(makeCode());
    setEntered("");
    setStep("code");
    setError("");
  }

  function verifyCode() {
    if (entered.trim() === code) {
      resetWrong();
      onUnlock();
      return;
    }
    setError(t("lock.codeWrong"));
  }

  return (
    <div className="lock-screen">
      <div className="lock-card panel">
        <span className="brand-mark lock-mark">
          <Icon name="shieldCheck" size={26} />
        </span>
        <h1>{t("lock.title")}</h1>
        <p className="muted">{t("lock.sub")}</p>

        <div className="lock-agent">
          <span className="chip">{t("lock.agent")}</span>
          <p className="muted small">
            {suspicious ? t("lock.agentSuspicious") : t("lock.agentOk")}
          </p>
        </div>

        {step === "pin" ? (
          <>
            <input
              className="lock-input"
              type="password"
              inputMode="numeric"
              placeholder={t("lock.pinPlaceholder")}
              value={pin}
              onChange={(event) => setPin(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") unlockWithPin();
              }}
            />
            {error ? <p className="mobile-error">{error}</p> : null}
            <button className="btn btn-primary" type="button" onClick={unlockWithPin}>
              {t("lock.unlock")}
            </button>
            <button className="link" type="button" onClick={startCode}>
              {t("lock.forgot")}
            </button>
          </>
        ) : (
          <>
            <h2 className="lock-code-title">{t("lock.codeTitle")}</h2>
            <p className="muted small">{t("lock.codeSub")}</p>

            {phone ? (
              <a
                className="btn btn-ghost"
                href={smsLink(phone, `CyberSentinel unlock code: ${code}`)}
              >
                <Icon name="mail" size={16} />
                {t("lock.codeSend")}
              </a>
            ) : (
              <p className="lock-code">{t("lock.codeNoPhone", { code })}</p>
            )}

            <input
              className="lock-input"
              type="text"
              inputMode="numeric"
              placeholder={t("lock.codePlaceholder")}
              value={entered}
              onChange={(event) => setEntered(event.target.value)}
            />
            {error ? <p className="mobile-error">{error}</p> : null}
            <button className="btn btn-primary" type="button" onClick={verifyCode}>
              {t("lock.codeVerify")}
            </button>
          </>
        )}
      </div>
    </div>
  );
}
