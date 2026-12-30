/**
 * React glue for the languages.
 *
 * <LanguageProvider> keeps the chosen language (saved in localStorage, so it
 * survives a reload), sets <html lang>, and gives every component `t()`.
 *
 *   const { t } = useI18n();
 *   <h2>{t("dash.risk")}</h2>
 */

import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { LANGUAGES, MESSAGES, isLanguage, translate } from "./messages.js";

const STORAGE_KEY = "cybersentinel.language.v1";
const LanguageContext = createContext(null);

/** Saved choice first, then the browser's own language, then English. */
function detectLanguage() {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved && isLanguage(saved)) return saved;

    const browser = String(navigator.language || "en").slice(0, 2).toLowerCase();
    if (isLanguage(browser)) return browser;
  } catch {
    // Storage blocked: just use English.
  }
  return "en";
}

export function LanguageProvider({ children }) {
  const [lang, setLangState] = useState(detectLanguage);

  useEffect(() => {
    document.documentElement.lang = lang;
    try {
      window.localStorage.setItem(STORAGE_KEY, lang);
    } catch {
      // Storage blocked: the choice lasts for this tab only.
    }
  }, [lang]);

  const value = useMemo(
    () => ({
      lang,
      languages: LANGUAGES,
      setLang(next) {
        if (isLanguage(next)) setLangState(next);
      },
      t(key, vars) {
        return translate(lang, key, vars);
      },
    }),
    [lang],
  );

  return <LanguageContext.Provider value={value}>{children}</LanguageContext.Provider>;
}

export function useI18n() {
  const context = useContext(LanguageContext);
  if (!context) throw new Error("useI18n must be used inside <LanguageProvider>");
  return context;
}

export { MESSAGES };
