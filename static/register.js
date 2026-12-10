"use strict";

const registrationError = document.querySelector("[data-registration-error]");
if (registrationError) registrationError.textContent = SOCifyLocale.error(registrationError.dataset.registrationError, registrationError.textContent.trim());

const invitationField = document.getElementById("invitation_token");
function receiveInvitation() {
  const invitationUrl = new URL(window.location.href);
  const invitationFragment = new URLSearchParams(invitationUrl.hash.slice(1));
  const invitationValue = invitationFragment.get("invitation_token") || invitationUrl.searchParams.get("invitation_token");
  if (invitationField && typeof invitationValue === "string" && /^[A-Za-z0-9_-]{32,200}$/.test(invitationValue)) {
    invitationField.value = invitationValue;
    if (registrationError?.dataset.registrationError === "INVALID_INVITATION") registrationError.hidden = true;
    invitationUrl.searchParams.delete("invitation_token");
    if (invitationFragment.has("invitation_token")) invitationUrl.hash = "";
    window.history.replaceState(null, "", invitationUrl.pathname + invitationUrl.search + invitationUrl.hash);
  }
}
receiveInvitation();
window.addEventListener("hashchange", receiveInvitation);

// The rule's upper bound is the hash function's 72 bytes (72 Latin letters, 36 Arabic ones), not the field's 128
// characters: the field takes 128 so a pasted password is never cut short (the sign-in field takes as much). Past 72 bytes
// the browser says so at once, in the server's own words, and the form is not sent.
const passwordField = document.getElementById("password");
if (passwordField) {
  passwordField.addEventListener("input", () => {
    const over = new TextEncoder().encode(passwordField.value).length > 72;
    const wasOver = passwordField.getAttribute("aria-invalid") === "true";
    passwordField.setCustomValidity(over ? SOCifyLocale.text("يجب ألا تتجاوز كلمة المرور 72 بايت بترميز UTF-8") : "");
    if (over) passwordField.setAttribute("aria-invalid", "true"); else passwordField.removeAttribute("aria-invalid");
    if (over && !wasOver) passwordField.reportValidity();
  });
}
