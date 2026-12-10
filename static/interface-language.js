"use strict";

// The interface language and direction, set before the page is drawn, and the translation functions every page script
// uses (SOCifyLocale). Kept small because it blocks rendering. The English catalogue (localization.js) is large and only
// the English interface needs it: this script writes it into the page as a deferred script, so it downloads alongside
// the page and runs before every page script, in order. The Arabic interface never downloads it.
(() => {
  const storageKey = "socify-interface-language";
  // The choice is kept in browser storage and in a year-long cookie the server also reads; where storage is refused (a
  // private window, a blocked site) the cookie alone carries it, so the language switch still works there.
  const remember = (value) => { document.cookie = `socify-language=${value}; Path=/; Max-Age=31536000; SameSite=Lax${location.protocol === "https:" ? "; Secure" : ""}`; };
  let language = (navigator.language || "ar").toLowerCase().startsWith("ar") ? "ar" : "en";
  const cookie = /(?:^|;\s*)socify-language=(ar|en)(?:;|$)/.exec(document.cookie);
  if (cookie) language = cookie[1];
  try {
    const saved = localStorage.getItem(storageKey);
    if (saved === "ar" || saved === "en") language = saved;
  } catch (_) { /* Browser storage may be restricted; the cookie above stands in for it. */ }
  document.documentElement.lang = language;
  document.documentElement.dir = language === "ar" ? "rtl" : "ltr";
  remember(language);
  // Until the shell's marked copy is in the page's language, an English page keeps it hidden (socify.css: html[lang=en]
  // without .ui-ready), so it never flashes Arabic while the catalogue loads. translateShell() marks the page ready; so
  // does a catalogue that fails to load, and the page then stays usable in Arabic.
  const ready = () => document.documentElement.classList.add("ui-ready");
  if (language === "en" && document.readyState === "loading") {
    // The catalogue's address comes from the page (a fingerprinted static link); anything else is not written.
    const source = document.currentScript?.dataset.englishCatalog || "";
    if (/^\/static\/localization\.js(?:\?v=[0-9a-f]{1,64})?$/.test(source)) {
      // A script's load error does not bubble, but a capturing listener on the window sees it (no inline onerror: the
      // Content-Security-Policy refuses inline handlers).
      window.addEventListener("error", (event) => {
        if (event.target instanceof HTMLScriptElement && event.target.src.includes("/static/localization.js")) {
          console.error("LANGUAGE_CATALOGUE_UNAVAILABLE", event.target.src);
          ready();
        }
      }, true);
      document.write(`<script src="${source}" defer></script>`);
    } else ready();
  } else ready();

  // The catalogue sets window.SOCifyEnglishCatalog when it runs; until then (and in Arabic) text stays as authored.
  const catalog = () => window.SOCifyEnglishCatalog || { english: {}, errors: {} };
  // One Arabic word can need two English ones (a cancelled request is not a revoked token): a call names its context
  // and the catalogue's "word|context" entry wins over the word's own; Arabic reads as written either way.
  function text(value, context) {
    if (language !== "en") return value;
    const { english } = catalog();
    return (context ? english[`${value}|${context}`] : undefined) ?? english[value] ?? value;
  }
  function template(parts, ...values) {
    const key = parts.reduce((result, part, index) => result + part + (index < values.length ? `{${index}}` : ""), "");
    return text(key).replace(/\{(\d+)\}/g, (_, index) => String(values[Number(index)]));
  }
  // A refusal in English: the message's own entry names the specific reason and wins; the code's sentence, which names
  // only the class of refusal, stands in for a message the catalogue does not know (one a newer server words otherwise).
  function error(code, message) {
    if (language !== "en") return message;
    const { english, errors } = catalog();
    return english[message] ?? errors[code] ?? `Request could not be completed${code ? ` (${String(code).replaceAll("_", " ").toLowerCase()})` : ""}. Check the entered values and your access, then try again.`;
  }
  function translateShell() {
    const account = document.querySelector("[data-account-name]");
    if (account) {
      const name = account.getAttribute(`data-name-${language}`) || account.dataset.name;
      account.textContent = name;
      document.querySelector("[data-account-initial]").textContent = [...name][0] || "";
    }
    // Only explicitly marked template text is translated, once. Dynamic case
    // records, report values, account names and evidence remain untouched.
    for (const element of document.querySelectorAll("[data-ui-copy]")) {
      const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
      let item;
      while ((item = walker.nextNode())) {
        if (item.parentElement.closest("[data-user-content],script,style")) continue;
        const original = item.textContent;
        const trimmed = original.trim();
        if (trimmed) {
          const translated = item.parentElement.tagName === "TITLE" ? trimmed.split(" | ").map(text).join(" | ") : text(trimmed);
          // A function replacement: a translation containing $& or $1 is inserted as written, not as a pattern.
          item.textContent = original.replace(trimmed, () => translated);
        }
      }
    }
    for (const element of document.querySelectorAll("[data-ui-attributes]")) {
      for (const attribute of ["aria-label", "placeholder", "title", "content"]) {
        if (element.hasAttribute(attribute)) element.setAttribute(attribute, text(element.getAttribute(attribute)));
      }
    }
    for (const toggle of document.querySelectorAll("[data-language-toggle]")) {
      toggle.textContent = language === "ar" ? "English" : "العربية";
      toggle.lang = language === "ar" ? "en" : "ar";
      toggle.setAttribute("aria-label", language === "ar" ? "Switch interface to English" : "تغيير لغة الواجهة إلى العربية");
      toggle.addEventListener("click", () => {
        if (window.SOCifyDrafts && !SOCifyDrafts.confirmDiscard()) return;
        const next = language === "ar" ? "en" : "ar";
        try { localStorage.setItem(storageKey, next); } catch (_) { /* The cookie records the choice on its own. */ }
        remember(next);
        window.location.reload();
      });
    }
  }
  // Numbers and dates use Western digits in both languages, so one screen never mixes two digit systems.
  const locale = language === "ar" ? "ar-u-nu-latn" : "en";
  window.SOCifyLocale = Object.freeze({ language, locale, text, template, error });
  // Deferred scripts (the catalogue among them) have all run when DOMContentLoaded fires, so the shell is translated then;
  // the page is shown even if translating fails.
  const show = () => { try { translateShell(); } finally { ready(); } };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", show, { once: true });
  else show();
})();
