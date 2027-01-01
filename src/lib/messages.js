/**
 * Language registry for CyberSentinel.
 *
 * Every language is one file in ./locales with the same keys as en.js.
 * `translate(language, key, vars)` returns the text for the chosen language,
 * and falls back to English for any missing key, so a half-translated language
 * never shows a blank label.
 */

import en from "./locales/en.js";
import hi from "./locales/hi.js";
import mr from "./locales/mr.js";
import ta from "./locales/ta.js";
import bn from "./locales/bn.js";
import hg from "./locales/hg.js";

/** Add a language: create locales/<code>.js, import it here, add a row. */
export const LANGUAGES = [
  { code: "hi", name: "Hindi", native: "हिन्दी" },
  { code: "en", name: "English", native: "English" },
  // Hinglish is informal (Roman script), not an official language - it is here
  // because most of our users already think in it.
  { code: "hg", name: "Hinglish", native: "Hinglish" },
  { code: "mr", name: "Marathi", native: "मराठी" },
  { code: "ta", name: "Tamil", native: "தமிழ்" },
  { code: "bn", name: "Bengali", native: "বাংলা" },
];

export const DEFAULT_LANGUAGE = "en";

export const MESSAGES = { en, hi, mr, ta, bn, hg };

export function isLanguage(code) {
  return Object.prototype.hasOwnProperty.call(MESSAGES, code);
}

/**
 * Translate one key, filling `{name}` placeholders.
 * translate("hi", "alerts.shown", { n: 5 }) -> "5 दिखाए गए"
 */
export function translate(language, key, vars = {}) {
  const table = MESSAGES[language] || MESSAGES[DEFAULT_LANGUAGE];
  let text = table[key];
  if (text === undefined) text = MESSAGES[DEFAULT_LANGUAGE][key];
  if (text === undefined) return key;

  for (const [name, value] of Object.entries(vars)) {
    text = text.replaceAll(`{${name}}`, String(value));
  }
  return text;
}
