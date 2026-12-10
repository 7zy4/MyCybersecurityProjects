"use strict";

// Signs in without reloading the page, so a second step (the MFA code) keeps the typed email and password.
// Without JavaScript, or when the request cannot be made, the form posts to the server as before.
(() => {
  const form = document.getElementById("auth-form");
  if (!form) return;
  const mfa = form.querySelector("details.auth-mfa");
  const codeField = document.getElementById("mfa_code");
  const submit = form.querySelector("button[type=submit]");
  const hintKey = "socify-login-mfa";
  const messages = {
    INVALID_CREDENTIALS: "تعذر تسجيل الدخول. تحقق من البريد وكلمة المرور.",
    MFA_REQUIRED: "أدخل رمز المصادقة متعددة العوامل أو رمز الاسترداد الخاص بك.",
    INVALID_MFA_CODE: "رمز المصادقة غير صحيح. تحقق من الرمز وتوقيت جهازك.",
    LOGIN_RATE_LIMITED: "محاولات دخول كثيرة. انتظر انتهاء مدة الحماية ثم أعد المحاولة دون تكرار الطلب.",
    // The same sentence as the server's (socify.auth.MFA_LOCKED_MESSAGE): retrying cannot help, an administrator can.
    MFA_LOCKED: "أُوقف التحقق بالرمز لهذا الحساب بعد رموز خاطئة متتالية كثيرة؛ اطلب من مسؤول الفريق إعادة فتحه",
  };
  // A refusal this page does not know reads as the server's own message (in the reader's language), never as a wrong
  // password; only a refusal without one falls back to that.
  const fallback = "تعذر تسجيل الدخول. تحقق من البريد وكلمة المرور.";
  // The wait with its noun in the right form (Arabic has one for one, two, three to ten and more; English for one and
  // more): the same rule as countText in the app's pages, which this page does not load.
  const WAIT_FORMS = {
    one: "محاولات دخول خاطئة كثيرة لهذا الحساب. أعد المحاولة بعد ثانية واحدة.",
    two: "محاولات دخول خاطئة كثيرة لهذا الحساب. أعد المحاولة بعد ثانيتين.",
    few: "محاولات دخول خاطئة كثيرة لهذا الحساب. أعد المحاولة بعد {0} ثوانٍ.",
    other: "محاولات دخول خاطئة كثيرة لهذا الحساب. أعد المحاولة بعد {0} ثانية.",
  };
  const plural = new Intl.PluralRules("ar");
  const waitText = (seconds) => SOCifyLocale.text(WAIT_FORMS[plural.select(seconds)] ?? WAIT_FORMS.other).replace("{0}", seconds.toLocaleString(SOCifyLocale.locale));

  function remembered() {
    try { return localStorage.getItem(hintKey) === "1"; } catch (_) { return false; }
  }
  function remember() {
    // Only the fact that this browser signs in with a code is kept, never the code or the account.
    try { localStorage.setItem(hintKey, "1"); } catch (_) { /* Storage may be blocked; the field still opens now. */ }
  }
  function show(text, error = true) {
    for (const old of form.querySelectorAll(".notice")) old.remove();
    const notice = document.createElement("div");
    notice.className = error ? "notice error" : "notice";
    // The request for a code is the next step, not a failure: announced politely and drawn in the plain notice tone.
    notice.setAttribute("role", error ? "alert" : "status");
    notice.dataset.loginMessage = "";
    notice.textContent = text;
    form.querySelector("label[for=email]").before(notice);
  }
  function target() {
    const next = form.elements.next?.value || "";
    // The server already vetted this value; the browser repeats the check with the same character set.
    let decoded = "";
    try { decoded = decodeURIComponent(next); } catch (_) { return "/cases"; }
    return /^\/(?![/\\])[A-Za-z0-9\-._~!$&'()*+,;=:@%/?]*$/.test(next) && !/^\/(\/|\\)/.test(decoded) ? next : "/cases";
  }
  if (mfa && remembered()) mfa.open = true;

  let pending = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (pending) return;
    pending = true;
    submit.disabled = true;
    const data = new FormData(form);
    const body = { email: data.get("email"), password: data.get("password") };
    const code = String(data.get("mfa_code") || "").trim();
    if (code) body.mfa_code = code;
    let response;
    let payload = null;
    try {
      response = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { Accept: "application/json", "Content-Type": "application/json", "X-CSRFToken": String(data.get("csrf_token") || ""), "X-SOCify-Language": SOCifyLocale.language },
        body: JSON.stringify(body),
      });
      payload = await response.json();
    } catch (_) {
      form.submit();
      return;
    }
    if (response.ok) {
      // A session the account policy holds (a temporary password, MFA the server requires of a manager) goes straight
      // to the profile page, which settles it; every other page would lead there anyway.
      window.location.assign(payload?.session_restriction ? "/profile" : target());
      return;
    }
    const errorCode = payload?.error?.code;
    if (!errorCode || errorCode.startsWith("CSRF_")) {
      // The server's own form handling renews an expired page token and explains what happened.
      form.submit();
      return;
    }
    pending = false;
    submit.disabled = false;
    const wait = Number(payload.error.details?.retry_after);
    show(Number.isSafeInteger(wait) && wait > 0
      ? waitText(wait)
      : SOCifyLocale.error(errorCode, messages[errorCode] || payload.error.message || fallback), errorCode !== "MFA_REQUIRED");
    if (errorCode === "MFA_REQUIRED" && mfa && codeField) {
      remember();
      mfa.open = true;
      codeField.focus();
    } else if (["INVALID_MFA_CODE", "MFA_KEY_MISMATCH"].includes(errorCode) && codeField) {
      // The server cannot read the account's code set-up (MFA_KEY_MISMATCH): a recovery code still signs in, typed in
      // the same field, so the message's advice leads straight to it.
      if (mfa) mfa.open = true;
      codeField.select();
      codeField.focus();
    }
  });
})();
