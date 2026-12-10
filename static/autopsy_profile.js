"use strict";

function securityForm(fields, action, submitLabel, { stacked = false } = {}) {
  const form = node("form", { class: stacked ? "form-grid form-stack" : "form-grid" });
  const controls = Object.create(null);
  for (const spec of fields) {
    const input = node("input", { name: spec.name, type: spec.type || "text", required: true, maxlength: spec.max || 128, minlength: spec.min || 1, autocomplete: spec.autocomplete || "off", inputmode: spec.inputmode });
    controls[spec.name] = input;
    const hint = spec.hint ? node("small", { class: "field-hint", id: uniqueId("hint"), text: spec.hint }) : null;
    if (hint) input.setAttribute("aria-describedby", hint.id);
    // A new password's upper bound is 72 bytes (72 Latin letters, 36 Arabic ones), not the field's 128 characters, which
    // leave a pasted password whole: past it the browser says so at once, in the server's own words.
    if (spec.bytes) input.addEventListener("input", () => {
      const over = new TextEncoder().encode(input.value).length > spec.bytes;
      const wasOver = input.getAttribute("aria-invalid") === "true";
      input.setCustomValidity(over ? SOCifyLocale.text("يجب ألا تتجاوز كلمة المرور 72 بايت بترميز UTF-8") : "");
      if (over) input.setAttribute("aria-invalid", "true"); else input.removeAttribute("aria-invalid");
      if (over && !wasOver) input.reportValidity();
    });
    form.append(field(spec.label, hint ? node("span", { class: "field-control" }, [input, hint]) : input));
  }
  // A refusal is an error: announced at once (role="alert") beside the form it belongs to, with focus back in the field
  // it is about, ready for the person to type again.
  const status = node("p", { role: "alert", class: "notice span-2", hidden: true });
  const submit = node("button", { type: "submit", class: "button primary", text: submitLabel });
  form.append(status, submit);
  form.addEventListener("submit", async (event) => {
    event.preventDefault(); submit.disabled = true; status.textContent = ""; status.hidden = true;
    let retry = null;
    try { await action(Object.fromEntries(Object.entries(controls).map(([name, input]) => [name, input.value])), form); }
    catch (error) { status.textContent = error.message; status.hidden = false; retry = controls[securityFieldFor(error)] || null; }
    finally { submit.disabled = false; for (const input of Object.values(controls)) if (input.type === "password") input.value = ""; retry?.focus(); }
  });
  return form;
}

// The field a refusal is about: the code for a wrong, used or locked code; the current password for a wrong one (or when
// the setup it would start already exists); the new password for one the rule refuses. A refused re-check names which of
// the two was wrong only in its message, so the code's own sentence is compared in the reader's language.
function securityFieldFor(error) {
  if (error?.field) return error.field;
  // MFA_KEY_MISMATCH: the server cannot read the code set-up; a recovery code, typed in the code field, still confirms.
  if (["MFA_LOCKED", "INVALID_MFA_CODE", "MFA_KEY_MISMATCH"].includes(error?.code)) return "code";
  if (error?.code === "REAUTHENTICATION_FAILED" && error.message === SOCifyLocale.error(error.code, "رمز المصادقة غير صحيح أو سبق استخدامه")) return "code";
  if (["REAUTHENTICATION_FAILED", "CURRENT_PASSWORD_INCORRECT", "MFA_ALREADY_ENABLED"].includes(error?.code)) return "current_password";
  if (["INVALID_PASSWORD_CHANGE", "WEAK_PASSWORD"].includes(error?.code)) return "new_password";
  return null;
}

// What the password rule refuses, said before the person types one (socify.password_policy), on this page and on the
// registration page alike.
const PASSWORD_RULE_HINT = "12 محرفًا على الأقل دون احتساب المسافات، و72 بايت على الأكثر (72 حرفًا لاتينيًا أو 36 حرفًا عربيًا). تُرفض كلمة مرور شائعة، أو تحتوي بريدك أو اسمك أو اسم فريقك أو اسم المنتج، أو تكرر مقطعًا قصيرًا، أو تتسلسل فيها الأحرف أو الأرقام أو المفاتيح المتجاورة.";

// A confirmation that has to outlive a reload (the display name is drawn by the server in the sidebar): kept for this tab
// only and shown once by the next profile page.
const PROFILE_NOTICE = "socify:profile-notice";
function profileNoticeAfterReload(text) {
  try { sessionStorage.setItem(PROFILE_NOTICE, text); } catch (_) { /* Without storage the reload still shows the change itself. */ }
  location.reload();
}
function profileShowPendingNotice() {
  let text = null;
  try { text = sessionStorage.getItem(PROFILE_NOTICE); sessionStorage.removeItem(PROFILE_NOTICE); } catch (_) { /* Storage may be blocked. */ }
  if (text) showMessage(SOCifyLocale.text(text), "success");
}

// The sessions of this person: each time its own isolated element, the current one marked beside its number, and a
// session in a client team (through a linked MSSP account) named by that team, so it can be ended from here too.
function profileSessionLabel(item) {
  const parts = [String(item.id)];
  if (item.is_current) parts.push(SOCifyLocale.text("الحالية"));
  if (item.is_linked) parts.push(metaPair(SOCifyLocale.text("لدى العميل"), node("bdi", { "data-user-content": "true", text: item.team_name || "—" })));
  return parts.length > 1 ? metaLine(parts, "") : item.id;
}

// Ending a session cannot be undone, so it is confirmed. Ending this browser's own session signs it out at once: an
// unsaved draft on the page is offered first (SOCifyDrafts), then the session itself.
async function profileRevokeSession(item) {
  if (item.is_current) {
    if (window.SOCifyDrafts && !SOCifyDrafts.confirmDiscard()) return;
    if (!window.confirm(SOCifyLocale.text("هذه جلستك الحالية: إلغاؤها يخرجك من المنصة الآن وتعود إلى تسجيل الدخول. هل تريد المتابعة؟"))) return;
  } else if (!window.confirm(SOCifyLocale.template`إلغاء الجلسة ${item.id}؟ يخرج من يستخدمها من المنصة فورًا.`)) return;
  try {
    await api(`/api/auth/sessions/${item.id}`, { method: "DELETE" });
    if (item.is_current) window.location.assign("/login"); else await window.SOCifyAutopsy.profile();
  } catch (error) { handleError(error); }
}

function profileSessions(sessions) {
  const revoke = (item) => {
    const control = button(SOCifyLocale.text("إلغاء الجلسة"), () => profileRevokeSession(item));
    // One such button per row: its name says which session it ends.
    control.setAttribute("aria-label", `${SOCifyLocale.text("إلغاء الجلسة")}: ${item.id}${item.is_current ? ` (${SOCifyLocale.text("الحالية")})` : ""}`);
    return control;
  };
  // A revoked session reads with the same verb as the button that revokes it (never the case status "Cancelled").
  return panel(SOCifyLocale.text("جلساتي"), table([{ label: SOCifyLocale.text("الجلسة"), value: profileSessionLabel }, { label: SOCifyLocale.text("بدأت"), value: (item) => timeNode(item.created_at) }, { label: SOCifyLocale.text("آخر نشاط"), value: (item) => timeNode(item.last_seen_at) }, { label: SOCifyLocale.text("تنتهي"), value: (item) => timeNode(item.expires_at) }, { label: SOCifyLocale.text("الحالة"), value: (item) => item.revoked_at ? SOCifyLocale.text("ملغاة", "session") : SOCifyLocale.text("نشطة") }, { label: SOCifyLocale.text("إدارة"), value: (item) => !item.revoked_at ? revoke(item) : "—" }], sessions.items), true);
}

// Multi-factor authentication: set it up (password, then the code from a local app, then the recovery codes shown once),
// or remove it with the password and a code. after(message) runs once the change is saved.
function profileMfaPanel(status, after) {
  const mfa = node("div", { class: "panel-body" }, status.enabled ? node("p", {}, metaLine([SOCifyLocale.text("المصادقة متعددة العوامل مفعّلة"), metaPair(SOCifyLocale.text("رموز استرداد غير مستخدمة"), String(status.recovery_codes_remaining))], "")) : node("p", { text: status.pending ? SOCifyLocale.text("إعداد المصادقة لم يكتمل. ابدأ إعدادًا جديدًا ثم أكد الرمز من تطبيقك المحلي.") : SOCifyLocale.text("المصادقة متعددة العوامل غير مفعّلة.") }));
  if (!status.enabled) {
    mfa.append(securityForm([{ name: "current_password", label: SOCifyLocale.text("كلمة المرور الحالية لبدء الإعداد"), type: "password", autocomplete: "current-password" }], async (body) => {
      const enrollment = await api("/api/auth/mfa/enroll", { method: "POST", body });
      let dialog;
      const secret = node("input", { readonly: true, value: enrollment.secret, dir: "ltr", autocomplete: "off", "aria-label": SOCifyLocale.text("مفتاح إعداد المصادقة") });
      const verify = securityForm([{ name: "code", label: SOCifyLocale.text("رمز التطبيق المحلي من ستة أرقام"), min: 6, max: 6, inputmode: "numeric", autocomplete: "one-time-code" }], async (payload) => {
        const enabled = await api("/api/auth/mfa/verify", { method: "POST", body: payload });
        dialog.close();
        const codes = node("textarea", { readonly: true, rows: 10, dir: "ltr", "aria-label": SOCifyLocale.text("رموز الاسترداد لمرة واحدة") }, enabled.backup_codes.join("\n"));
        const recovery = autopsyModal(SOCifyLocale.text("احفظ رموز الاسترداد في مكان آمن داخل الشركة؛ تظهر مرة واحدة"), node("div", {}, [node("p", { text: SOCifyLocale.text("كل رمز يستخدم مرة واحدة. لا تحفظها في ملاحظات قضية أو ترسلها في تقرير.") }), codes]));
        recovery.addEventListener("close", () => { codes.value = ""; after("فُعّلت المصادقة متعددة العوامل").catch(handleError); }, { once: true });
      }, SOCifyLocale.text("تأكيد وتفعيل المصادقة"));
      dialog = autopsyModal(SOCifyLocale.text("أدخل هذا المفتاح يدويًا في تطبيق مصادقة محلي ثم تحقق من الرمز"), node("div", {}, [node("p", { text: SOCifyLocale.text("المفتاح سري لحسابك. لا يرسل إلى أي خدمة خارجية ولا يحتاج إلى مولد QR خارجي.") }), secret, verify]));
      dialog.addEventListener("close", () => { secret.value = ""; }, { once: true });
    }, SOCifyLocale.text("بدء إعداد MFA")));
  } else {
    // A server that requires MFA of managers refuses to remove it (MFA_REQUIRED_FOR_ROLE); the refusal shows on this form.
    mfa.append(securityForm([{ name: "current_password", label: SOCifyLocale.text("كلمة المرور الحالية"), type: "password", autocomplete: "current-password" }, { name: "code", label: SOCifyLocale.text("رمز MFA أو رمز استرداد غير مستخدم"), max: 64, autocomplete: "one-time-code" }], async (body) => { await api("/api/auth/mfa", { method: "DELETE", body }); await after("أُلغيت المصادقة متعددة العوامل"); }, SOCifyLocale.text("إلغاء MFA بعد التحقق")));
  }
  return panel(SOCifyLocale.text("المصادقة متعددة العوامل"), mfa, true);
}

function profilePasswordPanel(after) {
  return panel(SOCifyLocale.text("تغيير كلمة المرور"), node("div", { class: "panel-body" }, securityForm([{ name: "current_password", label: SOCifyLocale.text("كلمة المرور الحالية"), type: "password", autocomplete: "current-password" }, { name: "new_password", label: SOCifyLocale.text("كلمة المرور الجديدة"), hint: SOCifyLocale.text(PASSWORD_RULE_HINT), type: "password", min: 12, bytes: 72, autocomplete: "new-password" }, { name: "confirmation", label: SOCifyLocale.text("تأكيد كلمة المرور الجديدة"), type: "password", min: 12, bytes: 72, autocomplete: "new-password" }], async (body) => {
    if (body.new_password !== body.confirmation) throw Object.assign(new Error(SOCifyLocale.text("تأكيد كلمة المرور غير مطابق")), { field: "confirmation" });
    await api("/api/profile/password", { method: "POST", body: { current_password: body.current_password, new_password: body.new_password } });
    await after("تم تغيير كلمة المرور وإلغاء الجلسات الأخرى");
  }, SOCifyLocale.text("حفظ كلمة المرور وإلغاء الجلسات الأخرى"), { stacked: true })), true);
}

// A session the account policy holds (state.restriction, from /api/auth/me): the profile page shows why, and only the
// step that settles it, with the person's sessions. Once it is settled the page reloads with everything open again (the
// shell's own parts were left out while it was held), or with the next step when MFA is still required.
async function profileRestricted() {
  const step = state.restriction;
  const reasons = {
    password_change: "وضع مسؤول الخادم كلمة مرورك أو أعاد ضبط دخولك، فقد يعرفها غيرك. اختر كلمة مرور جديدة لتتابع العمل؛ لا تُتاح صفحة أخرى قبل ذلك.",
    mfa_enrolment: "يلزم هذا الخادم المديرين ومسؤولي الفرق بالمصادقة متعددة العوامل. فعّلها هنا لتتابع العمل؛ لا تُتاح صفحة أخرى قبل ذلك.",
  };
  // The last step settled says so, and that the rest of the platform is open again.
  const unlocked = {
    "تم تغيير كلمة المرور وإلغاء الجلسات الأخرى": "تم تغيير كلمة المرور؛ يمكنك متابعة العمل الآن",
    "فُعّلت المصادقة متعددة العوامل": "فُعّلت المصادقة متعددة العوامل؛ يمكنك متابعة العمل الآن",
  };
  const settled = async (message) => {
    const me = await api("/api/auth/me");
    profileNoticeAfterReload(me.session_restriction ? message : unlocked[message] || message);
  };
  const root = node("div", {}, [pageHead(SOCifyLocale.text("الملف الشخصي"), null), node("p", { class: "notice warning", role: "note", "data-session-restriction": step, text: SOCifyLocale.text(reasons[step] || reasons.password_change) })]);
  const [status, sessions] = await Promise.all([step === "mfa_enrolment" ? api("/api/auth/mfa/status") : null, api("/api/auth/sessions")]);
  root.append(step === "mfa_enrolment" ? profileMfaPanel(status, settled) : profilePasswordPanel(settled), profileSessions(sessions));
  finish(root);
  profileShowPendingNotice();
  root.querySelector("form input")?.focus();
}

window.SOCifyAutopsy.profile = async () => {
  begin("profile");
  if (state.restriction) return profileRestricted();
  const root = node("div", {}, pageHead(SOCifyLocale.text("الملف الشخصي"), null));
  if (state.user?.is_delegate) {
    // A linked MSSP account is kept in step from the provider-side account: its name, password and MFA change there.
    const sessions = await api("/api/auth/sessions");
    root.append(panel(SOCifyLocale.text("حساب مرتبط بمزود الخدمة"), node("div", { class: "panel-body" }, [
      node("p", { class: "notice" }, SOCifyLocale.text("اسم هذا الحساب وكلمة مروره ومصادقته تدار في فريق مزود الخدمة.")),
      state.user.provider_name ? node("p", {}, metaPair(SOCifyLocale.text("مزود الخدمة"), node("bdi", { "data-user-content": "true", text: state.user.provider_name }))) : null,
    ]), true));
    root.append(profileSessions(sessions));
    finish(root);
    profileShowPendingNotice();
    return;
  }
  const [status, sessions] = await Promise.all([api("/api/auth/mfa/status"), api("/api/auth/sessions")]);
  const names = node("form", { class: "form-grid", "data-display-name-form": true });
  for (const [key, title, direction] of [["name_ar", "الاسم بالعربية", "rtl"], ["name_en", "الاسم بالإنجليزية", "ltr"]]) {
    names.append(field(SOCifyLocale.text(title), node("input", { name: key, maxlength: 100, value: state.user[key] || "", placeholder: state.user.account_name, dir: direction, autocomplete: "off" })));
  }
  const nameStatus = node("p", { role: "alert", class: "notice span-2", hidden: true });
  const saveName = node("button", { type: "submit", class: "button primary", text: SOCifyLocale.text("حفظ الاسم") });
  names.append(nameStatus, saveName);
  names.addEventListener("submit", async event => {
    event.preventDefault(); saveName.disabled = true; nameStatus.hidden = true;
    // The sidebar's name is drawn by the server, so the page reloads; the confirmation is shown after it.
    try { await api("/api/profile/display-name", { method: "PUT", body: Object.fromEntries(new FormData(names)) }); profileNoticeAfterReload("حُفظ اسم العرض"); }
    catch (error) { nameStatus.textContent = error.message; nameStatus.hidden = false; saveName.disabled = false; }
  });
  root.append(panel(SOCifyLocale.text("اسم العرض"), node("div", { class: "panel-body" }, names), true));
  // After a saved change the page is drawn again (the MFA state, the sessions the change ended) and says what was done.
  const saved = async (message) => { await window.SOCifyAutopsy.profile(); showMessage(SOCifyLocale.text(message), "success"); };
  root.append(profileMfaPanel(status, saved));
  root.append(profilePasswordPanel(saved));
  root.append(profileSessions(sessions));
  finish(root);
  profileShowPendingNotice();
};
