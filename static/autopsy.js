"use strict";

const autopsy = { catalog: null, team: null, current: null };
window.addEventListener("hashchange", () => autopsy.taskNavigation?.());
const autopsyLabels = {
  pending: SOCifyLocale.text("لم تبدأ"), reviewed: SOCifyLocale.text("تمت المراجعة"),
  asset: SOCifyLocale.text("الأصول والأجهزة"), indicator: SOCifyLocale.text("المؤشرات"), timeline: SOCifyLocale.text("الخط الزمني"), war_room: SOCifyLocale.text("غرفة التحقيق"), hypothesis: SOCifyLocale.text("الفرضيات"), response: SOCifyLocale.text("إجراءات الاستجابة"), corrective: SOCifyLocale.text("الإجراءات التصحيحية"), foothold: SOCifyLocale.text("أقدم اختراق مثبت"), root_cause: SOCifyLocale.text("الأسباب الجذرية"), escalation: SOCifyLocale.text("التصعيد"), playbook: SOCifyLocale.text("إجراء القضية"), reputation: SOCifyLocale.text("نتائج السمعة المستوردة"), analysis: SOCifyLocale.text("نتائج التحليل"),
  title: SOCifyLocale.text("العنوان"), name: SOCifyLocale.text("الاسم"), type: SOCifyLocale.text("النوع"), role: SOCifyLocale.text("دور الأصل"), address: SOCifyLocale.text("العنوان"), owner: SOCifyLocale.text("مالك الأصل"), operating_system: SOCifyLocale.text("نظام التشغيل"), importance: SOCifyLocale.text("أهمية الأصل"), assessment: SOCifyLocale.text("التقييم"), details: SOCifyLocale.text("التفاصيل والأدلة"), value: SOCifyLocale.text("القيمة"), classification: SOCifyLocale.text("التصنيف"), status: SOCifyLocale.text("الحالة"), confidence: SOCifyLocale.text("الثقة من 0 إلى 100"), source: SOCifyLocale.text("المصدر"), expires_at: SOCifyLocale.text("تنتهي في"), description: SOCifyLocale.text("الوصف"), event_time: SOCifyLocale.text("وقت الحدث"), category: SOCifyLocale.text("الفئة"), tags: SOCifyLocale.text("الوسوم مفصولة بفاصلة"), body: SOCifyLocale.text("الملاحظة أو القرار"), visibility: SOCifyLocale.text("نطاق الملاحظة"), statement: SOCifyLocale.text("الفرضية"), phase: SOCifyLocale.text("المرحلة"), performed_by: SOCifyLocale.text("من نفذ الإجراء"), performed_at: SOCifyLocale.text("وقت التنفيذ"), owner_id: SOCifyLocale.text("المسؤول"), due_at: SOCifyLocale.text("الموعد المستهدف"), validation: SOCifyLocale.text("التحقق من الفاعلية"), asset_id: SOCifyLocale.text("الأصل المرتبط"), first_observed_at: SOCifyLocale.text("أول نشاط مثبت"), limitations: SOCifyLocale.text("حدود الأدلة والاستنتاج"), conclusion: SOCifyLocale.text("استنتاج التحقيق"), whys: SOCifyLocale.text("تحليل 5 Whys"), evidence_id: SOCifyLocale.text("الدليل المرتبط"), to_user: SOCifyLocale.text("مستقبل التصعيد"), from_user: SOCifyLocale.text("رافع التصعيد"), raised_at: SOCifyLocale.text("وقت رفع التصعيد"), acknowledged_at: SOCifyLocale.text("وقت الإقرار"), responded_at: SOCifyLocale.text("وقت الاستجابة"), from_level: SOCifyLocale.text("من المستوى"), to_level: SOCifyLocale.text("إلى المستوى"), reason: SOCifyLocale.text("سبب فتح القضية"), priority: SOCifyLocale.text("الأولوية"), objective: SOCifyLocale.text("هدف التحقيق"), attack_outcome: SOCifyLocale.text("نتيجة الهجوم"), alert_verdict: SOCifyLocale.text("قرار صحة التنبيه"),
  new: SOCifyLocale.text("مسودة"), open: SOCifyLocale.text("فرز أولي"), triaged: SOCifyLocale.text("تم الفرز"), investigating: SOCifyLocale.text("قيد التحقيق"), escalated: SOCifyLocale.text("مصعّدة"), contained: SOCifyLocale.text("تم الاحتواء"), remediated: SOCifyLocale.text("تمت المعالجة"), recovered: SOCifyLocale.text("تم التعافي"), awaiting_review: SOCifyLocale.text("بانتظار المراجعة"), closed: SOCifyLocale.text("مغلقة"), reopened: SOCifyLocale.text("أعيد فتحها"), cancelled: SOCifyLocale.text("ملغاة"),
  alert_review: SOCifyLocale.text("مراجعة تنبيه"), suspicious_activity: SOCifyLocale.text("نشاط مشتبه به"), threat_hunt: SOCifyLocale.text("صيد تهديد"), user_report: SOCifyLocale.text("بلاغ مستخدم"), forensic_review: SOCifyLocale.text("فحص أدلة رقمية"), other: SOCifyLocale.text("أخرى"), internal: SOCifyLocale.text("داخلي"), confidential: SOCifyLocale.text("سري"), restricted: SOCifyLocale.text("مقيد"), successful: SOCifyLocale.text("ناجح"), blocked: SOCifyLocale.text("فاشل أو محجوب"), partial: SOCifyLocale.text("نجاح جزئي"), unknown: SOCifyLocale.text("غير معروف"), malicious: SOCifyLocale.text("خبيث مؤكد"), benign: SOCifyLocale.text("نشاط حميد"), false_positive: SOCifyLocale.text("إيجابي كاذب"), undetermined: SOCifyLocale.text("غير محسوم"),
  confirmed: SOCifyLocale.text("متأثر مؤكد"), suspected: SOCifyLocale.text("مشتبه"), checked_clear: SOCifyLocale.text("فُحص ضمن نطاق موثق"), unexamined: SOCifyLocale.text("لم يُفحص"), suspected_attacker: SOCifyLocale.text("مهاجم محتمل"), defender: SOCifyLocale.text("مدافع أو هدف"), affected: SOCifyLocale.text("متأثر"), intermediary: SOCifyLocale.text("وسيط"), web_server: SOCifyLocale.text("خادم ويب"), application_server: SOCifyLocale.text("خادم تطبيق"), database: SOCifyLocale.text("قاعدة بيانات"), workstation: SOCifyLocale.text("جهاز مستخدم"), router: SOCifyLocale.text("راوتر"), switch: SOCifyLocale.text("محول شبكة"), firewall: SOCifyLocale.text("جدار ناري"), security_appliance: SOCifyLocale.text("جهاز أمني"), container: SOCifyLocale.text("حاوية"), cloud_asset: SOCifyLocale.text("أصل سحابي موثق"), critical: SOCifyLocale.text("حرجة"), high: SOCifyLocale.text("عالية"), medium: SOCifyLocale.text("متوسطة"), low: SOCifyLocale.text("منخفضة"), urgent: SOCifyLocale.text("عاجلة"),
  monitoring: SOCifyLocale.text("المراقبة"), raised: SOCifyLocale.text("أُرسل"), acknowledged: SOCifyLocale.text("تم الاستلام"), returned: SOCifyLocale.text("أعيد مع سبب"), resolved: SOCifyLocale.text("تمت الاستجابة"), planned: SOCifyLocale.text("مخطط"), in_progress: SOCifyLocale.text("جارٍ"), succeeded: SOCifyLocale.text("نجح"), failed: SOCifyLocale.text("فشل"), not_applicable: SOCifyLocale.text("غير منطبق"), completed: SOCifyLocale.text("مكتمل"), validated: SOCifyLocale.text("تم التحقق"), containment: SOCifyLocale.text("الاحتواء"), eradication: SOCifyLocale.text("الإزالة"), recovery: SOCifyLocale.text("التعافي"), acknowledgement: SOCifyLocale.text("إقرار الاستلام"), triage: SOCifyLocale.text("الفرز"), detection: SOCifyLocale.text("الرصد"), team: SOCifyLocale.text("الفريق"), private: SOCifyLocale.text("خاصة بالمؤلف والمدير"), observed: SOCifyLocale.text("حدث مرصود"), action: SOCifyLocale.text("إجراء"), supported: SOCifyLocale.text("مؤيدة بأدلة"), refuted: SOCifyLocale.text("دُحضت"), observable: SOCifyLocale.text("قيمة مرصودة"), ioc: SOCifyLocale.text("مؤشر اختراق مثبت"), active: SOCifyLocale.text("نشط"), expired: SOCifyLocale.text("منتهي"), revoked: SOCifyLocale.text("مسحوب"),
  compromised_credentials: SOCifyLocale.text("اعتماد مخترق"), misconfiguration: SOCifyLocale.text("ضعف إعداد"), exploited_vulnerability: SOCifyLocale.text("استغلال ثغرة"), phishing: SOCifyLocale.text("تصيد أو هندسة اجتماعية"), excessive_privileges: SOCifyLocale.text("صلاحيات زائدة"), monitoring_gap: SOCifyLocale.text("فجوة مراقبة"), supply_chain: SOCifyLocale.text("سلسلة توريد")
};

// Roles read as their job titles in the Saudi Cybersecurity Workforce Framework (SCyWF 1.5:2026, NCA), with the
// framework's job role ID. The same table as socify/roles.py; tests/unit/test_role_catalog.py keeps them identical.
const socifyRoles = {
  "soc_manager": { "code": "LWD-L-002", "title": "مدير الأمن السيبراني" },
  "admin": { "code": "PD-D-002", "title": "أخصائي البنية التحتية للأمن السيبراني" },
  "l1_analyst": { "code": "PD-D-001", "title": "محلل دفاع الأمن السيبراني من المستوى الأول" },
  "analyst": { "code": "PD-D-001", "title": "محلل دفاع الأمن السيبراني" },
  "l2_responder": { "code": "PD-IR-001", "title": "أخصائي استجابة للحوادث السيبرانية" },
  "investigator": { "code": "PD-IR-002", "title": "أخصائي التحليل الجنائي الرقمي" },
  "reviewer": { "code": "GRCL-GRC-002", "title": "أخصائي الالتزام في الأمن السيبراني" },
  "auditor": { "code": "GRCL-GRC-005", "title": "مدقق الأمن السيبراني" },
  "instructor": { "code": "LWD-WD-003", "title": "مدرب الأمن السيبراني" }
};
for (const [slug, role] of Object.entries(socifyRoles)) autopsyLabels[slug] = SOCifyLocale.text(role.title);
// Escalation levels, case responsibilities and playbook step roles name the role that holds them.
Object.assign(autopsyLabels, { l1: autopsyLabels.l1_analyst, l2: autopsyLabels.l2_responder, investigation: autopsyLabels.investigator, management: autopsyLabels.soc_manager, manager: autopsyLabels.soc_manager });

// The framework's job role ID beside a title: a left-to-right code, so it never reorders the Arabic around it.
function roleCode(slug) {
  const code = socifyRoles[slug]?.code;
  return code ? node("bdi", { dir: "ltr", class: "role-code", title: SOCifyLocale.text("رمز الدور في إطار سيوف"), text: code }) : null;
}

// The administrator role's official title reads with the short name the product's messages, the sign-in page and the
// operator's script give that role, so a person told to ask the team administrator can find who holds it.
const socifyRoleShortNames = { admin: "مسؤول الفريق" };

function roleBadge(slug) {
  const short = socifyRoleShortNames[slug];
  return node("span", { class: "role-badge" }, [node("span", { class: "badge", text: autopsyLabel(slug) }), short ? node("span", { class: "cell-meta", text: SOCifyLocale.text(short) }) : null, roleCode(slug)]);
}

// A recorded key in the reader's words. A key this table does not know (one a newer server added) reads through the
// shared labels (auditLabel), so it is never shown as raw snake_case; anything else (text, a number) as it is.
function autopsyLabel(value) {
  if (Object.prototype.hasOwnProperty.call(autopsyLabels, value)) return autopsyLabels[value];
  return typeof value === "string" && /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(value) ? auditLabel(value) : value;
}
function caseResponsibilityLabel(value) { return value === "owner" ? SOCifyLocale.text("مسؤول القضية") : autopsyLabel(value); }

function autopsyEditPanel(title, content, wide = false) {
  return panel(title, node("details", { class: "context-editor" }, [
    node("summary", { class: "button ghost compact", text: SOCifyLocale.text("تعديل") }), content
  ]), wide);
}

const autopsySeverities = new Set(["critical", "high", "medium", "low"]);
// Severity and case status tags keep one size whatever the label length, so columns and cards line up.
function autopsyBadge(value, context = "") {
  const label = context === "case" && value === "resolved" ? SOCifyLocale.text("بانتظار الإغلاق") : autopsyLabel(value);
  const token = String(value || "unknown").replace(/[^a-z_]/g, "");
  const kind = autopsySeverities.has(token) ? " badge-severity" : context === "case" ? " badge-status" : "";
  return node("span", { class: `badge ${token}${kind}`, text: label || "—", title: label || "" });
}

Object.assign(autopsyLabels, { identity_provider: SOCifyLocale.text("مزود الهوية"), user_account: SOCifyLocale.text("حساب مستخدم"), email_gateway: SOCifyLocale.text("بوابة البريد"), mobile_device: SOCifyLocale.text("جهاز محمول"), storage: SOCifyLocale.text("نظام تخزين"), virtual_machine: SOCifyLocale.text("آلة افتراضية"), industrial_device: SOCifyLocale.text("جهاز صناعي"), unpatched_software: SOCifyLocale.text("برمجيات غير محدثة"), weak_authentication: SOCifyLocale.text("مصادقة ضعيفة"), insecure_remote_access: SOCifyLocale.text("وصول بعيد غير آمن"), insufficient_segmentation: SOCifyLocale.text("تقسيم شبكي غير كاف"), data_exposure: SOCifyLocale.text("انكشاف بيانات"), process_gap: SOCifyLocale.text("فجوة في الإجراءات") });
autopsyLabels.reason = SOCifyLocale.text("السبب");
autopsyLabels.address = SOCifyLocale.text("عنوان الشبكة");
Object.assign(autopsyLabels, { handoff_to: SOCifyLocale.text("العضو البديل للمسؤوليات"), assignee: SOCifyLocale.text("المحلل المسؤول"), instructions: SOCifyLocale.text("المطلوب تحليله وتسليمه"), email: SOCifyLocale.text("البريد الإلكتروني الداخلي"), task_id: SOCifyLocale.text("المهمة المرتبطة"), decision: SOCifyLocale.text("القرار الموثق") });
Object.assign(autopsyLabels, { previous_shift: SOCifyLocale.text("المناوبة السابقة"), responsibility: SOCifyLocale.text("مسؤولية العضو") });
Object.assign(autopsyLabels, { member_access_revoked: SOCifyLocale.text("سحب وصول عضو"), member_assigned: SOCifyLocale.text("إسناد مسؤولية عضو"), shift_handed_off: SOCifyLocale.text("تسليم المناوبة") });
Object.assign(autopsyLabels, { root_cause_id: SOCifyLocale.text("السبب الجذري المرتبط"), why_id: SOCifyLocale.text("فرع السبب المرتبط") });

function autopsySelect(name, values, current = "") {
  return node("select", { name }, values.map((value) => node("option", { value, selected: value === current, text: autopsyLabel(value) })));
}

function autopsyCaseURL(caseId, changes = {}) {
  const tool = window.SOCifyWorkspace?.selection.required ? {logs:"log-management",reports:"reports"}[changes.tab] : null;
  const path = tool ? `/${tool}` : `/cases/${caseId}`;
  if(tool) changes = {...changes,case_id:caseId,tab:null};
  const target = new URL(path, window.location.origin);
  if (window.location.pathname === path) target.search = window.location.search;
  for (const [key, value] of Object.entries(changes)) {
    if (value === null || value === "") target.searchParams.delete(key);
    else target.searchParams.set(key, String(value));
  }
  return target.pathname + target.search;
}

function autopsyCaseListURL() {
  const current = new URLSearchParams(window.location.search);
  const target = new URL("/cases", window.location.origin);
  if (current.get("list_q")) target.searchParams.set("q", current.get("list_q"));
  if (current.get("list_page")) target.searchParams.set("page", current.get("list_page"));
  return target.pathname + target.search;
}

// A row's action ("Open", "Claim") named with the row it acts on: a list of them reads as distinct controls, and the
// accessible name still starts with the visible label. A control with no text of its own (a checkbox in a labelled
// field) passes the label it shows beside it.
function autopsyRowAction(control, subject, label = control.textContent.trim()) {
  if (subject) control.setAttribute("aria-label", `${label}: ${subject}`);
  return control;
}

function autopsyChoice(name, values, current = "", required = false) {
  const id = uniqueId(`choice-${name}`);
  const input = node("input", { name, list: id, required, autocomplete: "off", class: "search-choice", placeholder: SOCifyLocale.text("اختر من القائمة أو اكتب للبحث") });
  const choices = values.map((entry) => typeof entry === "object" ? { ...entry, label: displayText(entry.label) } : { value: entry, label: displayText(autopsyLabel(entry)) });
  const labelCounts = new Map();
  for (const entry of choices) labelCounts.set(entry.label, (labelCounts.get(entry.label) || 0) + 1);
  // Two choices that read the same are told apart by their order among the namesakes ("Name (option 2)") in the reader's
  // language, never by their stored value (a record number or an internal key).
  const seen = new Map();
  for (const entry of choices) {
    if (labelCounts.get(entry.label) < 2) continue;
    const order = (seen.get(entry.label) || 0) + 1;
    seen.set(entry.label, order);
    entry.label = SOCifyLocale.template`${entry.label} (الخيار ${order})`;
  }
  const selected = choices.find((entry) => String(entry.value) === String(current));
  input.value = selected?.label || "";
  const list = node("datalist", { id }, choices.map((entry) => node("option", { value: entry.label })));
  input.autopsyValue = () => {
    if (!input.value.trim() && !required) return null;
    const entry = choices.find((item) => item.label === input.value);
    if (!entry) throw new Error(SOCifyLocale.template`اختر قيمة معروفة للحقل ${autopsyLabel(name)}`);
    return entry.value;
  };
  // A form rebuilt from a draft carries what was chosen by its value: "(option 2)" counts namesakes in this list's
  // order, which another list (a member who joined meanwhile) can change, so the words alone could pick someone else.
  input.autopsyChosen = () => choices.find((item) => item.label === input.value);
  input.autopsyChoose = (value) => {
    const entry = choices.find((item) => String(item.value) === String(value));
    input.value = entry?.label || "";
    return Boolean(entry);
  };
  let highlighted = -1;
  const menuId = `${id}-menu`;
  const menu = node("div", { id: menuId, role: "listbox", class: "choice-menu", hidden: true, "aria-label": autopsyLabel(name) });
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-controls", menuId);
  input.setAttribute("aria-expanded", "false");
  input.setAttribute("aria-autocomplete", "list");
  const expanded = (open) => {
    menu.hidden = !open;
    if (!open) highlighted = -1;
    input.setAttribute("aria-expanded", String(open));
    toggle.setAttribute("aria-expanded", String(open));
    // Keep the datalist contract for consumers, while one branded popup owns interaction.
    for (const option of list.options) option.disabled = open;
  };
  const close = () => expanded(false);
  const show = (all = false) => {
    const query = all ? "" : input.value.trim().toLocaleLowerCase();
    const matches = choices.filter((entry) => entry.label.toLocaleLowerCase().includes(query)).slice(0, 100);
    menu.replaceChildren(...matches.map((entry, index) => {
      const option = node("button", { type: "button", tabindex: "-1", role: "option", id: `${menuId}-${index}`, "aria-selected": String(input.value === entry.label), text: entry.label });
      option.addEventListener("focus", () => { highlighted = index; });
      option.addEventListener("mousedown", (event) => event.preventDefault());
      option.addEventListener("click", () => { input.value = entry.label; input.dispatchEvent(new Event("input", { bubbles: true })); input.dispatchEvent(new Event("change", { bubbles: true })); close(); input.focus(); });
      return option;
    }));
    expanded(matches.length > 0);
  };
  input.addEventListener("input", () => { if (!input.value.trim() || choices.some((entry) => entry.label === input.value)) close(); else show(); });
  input.addEventListener("keydown", (event) => {
    if (["ArrowDown", "ArrowUp"].includes(event.key)) {
      event.preventDefault();
      show(!input.value.trim() || choices.some((entry) => entry.label === input.value));
      const options = [...menu.children];
      (event.key === "ArrowDown" ? options[0] : options.at(-1))?.focus();
    } else if (event.key === "Enter" && !menu.hidden && highlighted >= 0) { event.preventDefault(); menu.children[highlighted]?.click(); }
    else if (event.key === "Escape") { event.preventDefault(); close(); }
  });
  menu.addEventListener("keydown", (event) => {
    const options = [...menu.children];
    const index = options.indexOf(document.activeElement);
    if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
      event.preventDefault();
      const next = event.key === "Home" ? 0 : event.key === "End" ? options.length - 1 : (index + (event.key === "ArrowDown" ? 1 : -1) + options.length) % options.length;
      options[next]?.focus();
    } else if (event.key === "Escape") { event.preventDefault(); close(); input.focus(); }
    else if (event.key === "Tab") close();
  });
  input.addEventListener("blur", (event) => { if (!menu.contains(event.relatedTarget)) close(); });
  const toggle = node("button", { type: "button", class: "choice-toggle", "aria-label": SOCifyLocale.text("عرض الخيارات"), "aria-controls": menuId, "aria-expanded": "false", text: "⌄" });
  toggle.addEventListener("mousedown", (event) => event.preventDefault());
  toggle.addEventListener("click", () => { if (menu.hidden) { input.focus(); show(true); } else close(); });
  const control = node("span", { class: "choice-control" }, [input, toggle, list, menu]);
  control.addEventListener("focusout", (event) => { if (!control.contains(event.relatedTarget)) close(); });
  return { control, input };
}

// title: text, or a node when it holds a person's own text (a member's name) that needs its own isolate.
// Closing gives focus back to the control that opened the dialog. When the page was redrawn under the dialog (a source
// created, an action that refreshed the case), that control is gone or disabled: focus goes to its counterpart in the new
// page (the same id, name or label, as a redrawn page restores it), else to the page's heading, never to the document's
// start.
function autopsyModal(title, content) {
  // A control that started the work and was disabled for it has already handed the keyboard to the page: the dialog
  // then counts as opened from nowhere in particular.
  const previous = document.activeElement === document.body ? null : document.activeElement;
  const memory = rememberFocus();
  const returnFocus = () => {
    if (previous?.isConnected && !previous.disabled && previous.getClientRects().length) { previous.focus(); return; }
    const active = document.activeElement;
    if (active && active !== document.body && active.isConnected) return;
    // Opened from another dialog that is still open: its own heading, since nothing outside it can take focus.
    const holder = previous?.isConnected ? previous.closest("dialog[open]") : null;
    const heading = holder ? holder.querySelector("h2") : memory ? null : workspace.querySelector("h1");
    if (heading) { heading.tabIndex = -1; heading.focus(); }
    else if (memory) restoreFocus(memory);
    else if (!holder) workspace.focus();
  };
  const saving = () => Boolean(dialog.querySelector('form[data-saving="true"]'));
  const closeButton = button(SOCifyLocale.text("إغلاق"), () => { if (!saving() && SOCifyDrafts.confirmDiscard(dialog)) dialog.close(); });
  const dialog = node("dialog", { class: "autopsy-modal", "aria-label": title instanceof Node ? title.textContent : title }, [node("div", { class: "workspace-head" }, [node("h2", ...labelled({}, title)), closeButton]), content]);
  document.body.append(dialog);
  const observer = new MutationObserver(() => { closeButton.disabled = saving(); });
  observer.observe(dialog, { subtree: true, attributes: true, attributeFilter: ["data-saving"] });
  dialog.addEventListener("cancel", event => { if (saving() || !SOCifyDrafts.confirmDiscard(dialog)) event.preventDefault(); });
  dialog.addEventListener("close", () => { observer.disconnect(); dialog.remove(); returnFocus(); }, { once: true });
  dialog.showModal();
  return dialog;
}

// The server decides which changes need the person's password again (REAUTHENTICATION_REQUIRED). The change is sent
// once without it; when asked, the password is requested in a small dialog and the change is sent again with it. A wrong
// password (REAUTHENTICATION_FAILED) keeps the dialog open with the server's sentence in it and focus back in the field,
// and asks again until the person cancels or the server stops further attempts (REAUTH_RATE_LIMITED, shown as any other
// refusal). The password is never stored, kept in a draft or sent anywhere else. Cancelling keeps the original refusal.
function askPassword(title, attempt) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const input = node("input", { type: "password", name: "current_password", required: true, maxlength: 128, autocomplete: "current-password" });
    const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
    const confirm = node("button", { type: "submit", class: "button primary", text: SOCifyLocale.text("تأكيد") });
    const form = node("form", { class: "form-grid" }, [field(SOCifyLocale.text("كلمة مرورك"), input), errors, node("div", { class: "action-row span-2" }, confirm)]);
    const dialog = autopsyModal(title, form);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (form.dataset.saving) return;
      const value = input.value;
      input.value = "";
      errors.hidden = true;
      // While the change is on its way the dialog cannot be closed (autopsyModal) and is not sent twice.
      form.dataset.saving = "true";
      confirm.disabled = true;
      try {
        const result = await attempt(value);
        settled = true;
        dialog.close();
        resolve({ result });
      } catch (error) {
        if (error?.code === "REAUTHENTICATION_FAILED") {
          errors.textContent = error.message;
          errors.hidden = false;
          return;
        }
        settled = true;
        dialog.close();
        reject(error);
      } finally {
        delete form.dataset.saving;
        confirm.disabled = false;
        if (!settled) input.focus();
      }
    });
    dialog.addEventListener("close", () => { input.value = ""; if (!settled) resolve(null); }, { once: true });
    input.focus();
  });
}

// A background job (a sample's analysis, a log scan) followed where it was started. Its status line stays in place and
// only its text changes, so each state is announced; the rest is redrawn with the focused control (Cancel, Retry) put
// back, or focus on the job's content when that control is gone. A failed refresh offers a retry and forgets the drawn
// state, so the next answer is drawn even when it equals the last one; a result that is no longer there says so.
// spec: classes { root, status, body }; state(job): the status text; notices(job): the lines under it; result: the
// result dialog's title and view(record); changed(): what else to redraw when the job moves.
function autopsyJobView(caseId, initial, spec) {
  const t = SOCifyLocale.text;
  const changed = spec.changed || (() => {});
  const status = node("p", { role: "status", class: spec.classes.status || null });
  const body = node("div", { class: spec.classes.body });
  const root = node("div", { class: spec.classes.root }, [status, body]);
  let signature = null, timer;
  const redraw = (...parts) => {
    const settle = holdFocus(root);
    body.replaceChildren(...parts);
    settle();
  };
  async function refresh() {
    if (!root.isConnected) return;
    try { render(await api(`/api/cases/${caseId}/jobs/${initial.id}`, { background: true })); }
    catch (error) { clearTimeout(timer); signature = null; status.textContent = error.message; redraw(autopsyAction(t("إعادة المحاولة"), refresh)); }
  }
  function render(job) {
    clearTimeout(timer);
    const next = JSON.stringify(job);
    if (next !== signature) {
      signature = next;
      status.textContent = spec.state(job);
      const parts = spec.notices(job);
      const action = (label, route) => autopsyAction(label, async () => { await api(`/api/cases/${caseId}/jobs/${job.id}/${route}`, { method: "POST", body: {} }); await refresh(); await changed(); });
      if (job.can_cancel) parts.push(action(t("إلغاء المعالجة"), "cancel"));
      if (job.can_retry) parts.push(action(t("إعادة المحاولة"), "retry"));
      if (job.state === "completed" && job.result_record_id) parts.push(autopsyAction(t("عرض النتيجة"), async () => {
        const records = await api(`/api/cases/${caseId}/records?kind=analysis&limit=1&before=${job.result_record_id + 1}`);
        const record = records.items.find((item) => item.id === job.result_record_id);
        if (!record) throw new Error(t("النتيجة غير متاحة"));
        root.closest("dialog")?.close();
        autopsyModal(spec.result.title, spec.result.view(record));
      }));
      redraw(...parts);
      if (["completed", "cancelled", "failed"].includes(job.state)) Promise.resolve(changed()).catch(handleError);
    }
    if (["queued", "processing"].includes(job.state)) timer = setTimeout(refresh, 1500);
  }
  render(initial);
  return root;
}

async function withPasswordStepUp(send) {
  try {
    return await send({});
  } catch (error) {
    if (error?.code !== "REAUTHENTICATION_REQUIRED") throw error;
    const confirmed = await askPassword(error.message, (password) => send({ current_password: password }));
    if (confirmed === null) throw error;
    return confirmed.result;
  }
}

function autopsyReferenceChoice(name, source, required = false) {
  const id = uniqueId("reference");
  const entry = item => ({ value: item.id, label: `${source.kind === "task" ? item.display_title : source.kind === "event" ? item.title : item.payload.conclusion.slice(0, 160)} | ${item.id}`, record: item });
  let chosen = source.initial ? entry(source.initial) : null, options = [], cursor = null, requestId = 0, timer;
  let lastQuery = "", retryAction;
  const input = node("input", { name, required, autocomplete: "off", class: "search-choice", value: chosen?.label || "", role: "combobox", "aria-controls": id, "aria-expanded": "false", "aria-autocomplete": "list" });
  const list = node("div", { id, role: "listbox", "aria-label": autopsyLabel(name) });
  const message = node("p", { role: "status", class: "notice", hidden: true });
  const failure = node("p", { role: "alert", class: "notice", hidden: true });
  const retry = button(SOCifyLocale.text("إعادة المحاولة"), () => retryAction?.()); retry.hidden = true;
  const more = button(SOCifyLocale.text("عرض المزيد"), () => load(lastQuery, cursor, true)); more.hidden = true;
  const popup = node("div", { class: "choice-menu", hidden: true }, [list, message, failure, retry, more]);
  const close = () => { clearTimeout(timer); popup.hidden = true; input.setAttribute("aria-expanded", "false"); toggle.setAttribute("aria-expanded", "false"); };
  const open = () => { popup.hidden = false; input.setAttribute("aria-expanded", "true"); toggle.setAttribute("aria-expanded", "true"); };
  const select = value => {
    chosen = value;
    input.value = value.label;
    source.onSelect?.(value.record);
    close(); input.focus();
    input.dispatchEvent(new Event("change", { bubbles: true }));
  };
  function render() {
    list.replaceChildren(...options.map(value => {
      const option = node("button", { type: "button", tabindex: "-1", role: "option", "aria-selected": String(chosen?.value === value.value), text: value.label });
      option.addEventListener("mousedown", event => event.preventDefault());
      option.addEventListener("click", () => select(value));
      return option;
    }));
  }
  async function load(query, next = null, append = false, focusFirst = false) {
    clearTimeout(timer);
    const request = ++requestId;
    lastQuery = query;
    failure.hidden = retry.hidden = more.hidden = true;
    message.textContent = SOCifyLocale.text("جارٍ التحميل…"); message.hidden = false;
    list.setAttribute("aria-busy", "true"); open();
    if (!append) { options = []; render(); }
    retryAction = () => load(query, next, append, focusFirst);
    try {
      const path = source.kind === "event"
        ? `/api/cases/${source.caseId}/timeline?${new URLSearchParams({ q: query, page: String(next || 1), limit: "25" })}`
        : source.kind === "task"
        ? `/api/cases/${source.caseId}/tasks?${new URLSearchParams({ q: query, page: String(next || 1) })}`
        : `/api/cases/${source.caseId}/records?${new URLSearchParams({ kind: source.kind, q: query, limit: "25", ...(next ? { before: next } : {}) })}`;
      const data = await api(path);
      if (request !== requestId) return;
      const incoming = data.items.map(entry);
      options = append ? [...options, ...incoming.filter(value => !options.some(existing => existing.value === value.value))] : incoming;
      cursor = source.kind === "event" ? data.has_next ? data.page + 1 : null : source.kind === "task" ? data.page * data.page_size < data.total ? data.page + 1 : null : data.next_before;
      render(); more.hidden = !cursor;
      message.textContent = SOCifyLocale.text("لا نتائج مطابقة"); message.hidden = options.length > 0;
      if (focusFirst && !popup.hidden) list.querySelector("[role=option]")?.focus();
    } catch (error) {
      if (request !== requestId) return;
      failure.textContent = error.message; failure.hidden = retry.hidden = false; message.hidden = true;
    } finally { if (request === requestId) list.setAttribute("aria-busy", "false"); }
  }
  input.autopsyValue = () => {
    if (!input.value.trim() && !required) return null;
    const found = chosen?.label === input.value ? chosen : options.find(value => value.label === input.value);
    if (!found) throw new Error(SOCifyLocale.template`اختر قيمة معروفة للحقل ${autopsyLabel(name)}`);
    return found.value;
  };
  input.addEventListener("input", () => {
    requestId++; chosen = null; source.onSelect?.(null);
    options = []; render(); more.hidden = true;
    clearTimeout(timer);
    if (input.value.trim()) timer = setTimeout(() => load(input.value.trim()), 200);
    else close();
  });
  input.addEventListener("keydown", event => {
    if (["ArrowDown", "ArrowUp"].includes(event.key)) {
      event.preventDefault(); load(chosen?.label === input.value ? "" : input.value.trim(), null, false, true);
    } else if (event.key === "Escape") { event.preventDefault(); close(); }
  });
  list.addEventListener("keydown", event => {
    const controls = [...list.querySelectorAll("[role=option]")], index = controls.indexOf(document.activeElement);
    if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
      event.preventDefault();
      const next = event.key === "Home" ? 0 : event.key === "End" ? controls.length - 1 : (index + (event.key === "ArrowDown" ? 1 : -1) + controls.length) % controls.length;
      controls[next]?.focus();
    } else if (event.key === "Escape") { event.preventDefault(); close(); input.focus(); }
  });
  const toggle = button("⌄", () => { if (popup.hidden) { input.focus(); load(""); } else close(); });
  toggle.className = "choice-toggle"; toggle.setAttribute("aria-label", SOCifyLocale.text("عرض الخيارات"));
  toggle.setAttribute("aria-controls", id); toggle.setAttribute("aria-expanded", "false");
  toggle.addEventListener("mousedown", event => event.preventDefault());
  const control = node("span", { class: "choice-control" }, [input, toggle, popup]);
  control.addEventListener("focusout", event => { if (!control.contains(event.relatedTarget)) close(); });
  return { control, input };
}

function autopsyForm(schema, submit, initial = {}, { submitLabel = SOCifyLocale.text("حفظ"), freezeWhileSaving = false } = {}) {
  const form = node("form", { class: "form-grid" });
  const getters = {};
  const choiceFields = new Map();
  form.choiceValue = key => {
    try { return getters[key]?.(); } catch (_) { return null; }
  };
  form.replaceChoice = (key, choices, selected = "") => {
    const previous = choiceFields.get(key);
    if (!previous) return;
    const replacement = autopsyChoice(key, choices, selected, schema[key].required);
    // The new box keeps the name field() gave the old one: it is read by the caption beside it, not by the whole label.
    const caption = previous.input.getAttribute("aria-labelledby");
    if (caption) replacement.input.setAttribute("aria-labelledby", caption);
    previous.control.replaceWith(replacement.control);
    choiceFields.set(key, replacement); getters[key] = replacement.input.autopsyValue;
  };
  for (const [key, spec] of Object.entries(schema)) {
    let control;
    if (spec.whys) {
      const rows = node("div");
      const MAXIMUM_WHYS = 10;
      const limitHint = node("p", { class: "field-hint", id: uniqueId("whys-limit"), hidden: true, text: SOCifyLocale.text("بلغ التحليل الحد الأعلى: 10 أسئلة") });
      let addWhy = null;
      // As in the playbook step editor: each step's legend carries its number, the name the parent choices give it
      // ("Question 2"), and its delete button names it too, renumbered after a delete; at the limit the add button is
      // disabled and says why.
      const renumber = () => {
        [...rows.children].forEach((row, index) => {
          const label = SOCifyLocale.template`السؤال ${index + 1}`;
          row.querySelector("legend").textContent = label;
          row.querySelector(".why-step-remove").setAttribute("aria-label", `${SOCifyLocale.text("حذف الخطوة")}: ${label}`);
        });
        if (!addWhy) return;
        const full = rows.children.length >= MAXIMUM_WHYS;
        addWhy.disabled = full;
        limitHint.hidden = !full;
      };
      const add = (value = {}) => {
        const identifier = value.id || `why-${randomKey()}`;
        const question = node("input", { value: value.question || SOCifyLocale.text("لماذا حدث ذلك؟"), required: true, maxlength: 500 });
        const answer = node("textarea", { id: uniqueId("why-answer"), required: true, maxlength: 2000 }, value.answer || "");
        const answerTopics = [SOCifyLocale.text("اختر محور الإجابة"), SOCifyLocale.text("بيانات اعتماد مخترقة"), SOCifyLocale.text("إعداد غير آمن"), SOCifyLocale.text("ثغرة غير معالجة"), SOCifyLocale.text("رسالة تصيد"), SOCifyLocale.text("صلاحيات زائدة"), SOCifyLocale.text("فجوة في المراقبة"), SOCifyLocale.text("إجراء تشغيلي غير مكتمل"), SOCifyLocale.text("اعتماد من سلسلة التوريد"), SOCifyLocale.text("خطأ بشري"), SOCifyLocale.text("الأدلة غير كافية"), SOCifyLocale.text("سبب آخر موثق")];
        const answerChoice = node("select", { "aria-label": SOCifyLocale.text("محور الإجابة") }, answerTopics.map((text, index) => node("option", { value: index ? text : "", text })));
        const validateAnswer = () => answer.setCustomValidity(answerTopics.slice(1).some((topic) => answer.value.trim() === `${topic}:`) ? SOCifyLocale.text("وثق الإجابة والأدلة بعد محور الإجابة") : "");
        answer.addEventListener("input", validateAnswer);
        answerChoice.addEventListener("change", () => { if (answerChoice.value && !answer.value.trim()) { answer.value = `${answerChoice.value}: `; answer.focus(); } validateAnswer(); });
        const answerLabel = field(SOCifyLocale.text("الإجابة"), answer);
        answerLabel.setAttribute("for", answer.id);
        const answerField = node("div", { class: "answer-control" }, [field(SOCifyLocale.text("محور الإجابة"), answerChoice), node("small", { text: SOCifyLocale.text("اختر محورًا ثم وثق الإجابة والأدلة. الاختيار وحده لا يثبت السبب.") }), answerLabel]);
        const assessment = autopsySelect("why_assessment", ["unverified", "hypothesis", "supported", "refuted"], value.assessment || (value.evidence_id ? "supported" : "unverified"));
        const evidence = autopsyChoice("evidence_id", (autopsy.current?.evidence || []).map((item) => ({ value: item.id, label: `${item.title} | ${item.id}` })), value.evidence_id);
        const parent = node("select", { name: "why_parent" });
        const row = node("fieldset", { class: "why-step" }, [node("legend"), field(SOCifyLocale.text("السؤال"), question), answerField, field(SOCifyLocale.text("التقييم"), assessment), field(SOCifyLocale.text("الدليل"), evidence.control), field(SOCifyLocale.text("السبب السابق في الشجرة"), parent)]);
        row.whyId = identifier;
        row.whyParent = parent;
        const refresh = () => [...rows.children].forEach((item) => {
          const selected = item.whyParent.value || item.whyInitialParent || "";
          item.whyParent.replaceChildren(node("option", { value: "", text: SOCifyLocale.text("جذر مستقل") }), ...[...rows.children].flatMap((other, index) => other === item ? [] : [node("option", { value: other.whyId, text: SOCifyLocale.template`السؤال ${index + 1}`, selected: other.whyId === selected })]));
        });
        row.whyInitialParent = value.parent_id;
        parent.addEventListener("change", () => { row.whyInitialParent = parent.value; });
        row.autopsyValue = () => ({ id: identifier, question: question.value, answer: answer.value, assessment: assessment.value, ...(parent.value ? { parent_id: parent.value } : {}), ...(evidence.input.autopsyValue() ? { evidence_id: evidence.input.autopsyValue() } : {}) });
        // A step that holds an answer, a question of its own or chosen evidence is deleted only once the person confirms;
        // focus then moves to the next step, else to the add button.
        const remove = button(SOCifyLocale.text("حذف الخطوة"), () => {
          const written = answer.value.trim() || question.value.trim() !== SOCifyLocale.text("لماذا حدث ذلك؟") || evidence.input.value.trim();
          if (written && !window.confirm(SOCifyLocale.text("حذف هذه الخطوة وما كُتب فيها؟"))) return;
          const next = row.nextElementSibling;
          row.remove();
          refresh();
          renumber();
          (next?.querySelector("input") || addWhy)?.focus();
        });
        remove.classList.add("why-step-remove");
        row.append(remove);
        rows.append(row);
        refresh();
        renumber();
      };
      (initial[key] || []).forEach(add);
      addWhy = button(SOCifyLocale.text("إضافة سؤال لماذا"), () => {
        if (rows.children.length < MAXIMUM_WHYS) add();
        // The step that reaches the limit disables this button: focus moves to that new step instead of being lost.
        if (addWhy.disabled) rows.lastElementChild?.querySelector("input")?.focus();
      });
      addWhy.setAttribute("aria-describedby", limitHint.id);
      control = node("fieldset", { class: "span-2" }, [node("legend", { text: autopsyLabel(key) }), rows, addWhy, limitHint]);
      renumber();
      getters[key] = () => [...rows.children].map((row) => row.autopsyValue());
      form.append(control);
      continue;
    }
    let choices = spec.choices;
    if (spec.user) choices = autopsy.team.members.filter((member) => member.is_active && (!(spec.case_member || key === "owner_id") || ["admin", "soc_manager"].includes(member.role) || autopsy.current?.members.some((item) => item.user_id === member.id))).map((member) => ({ value: member.id, label: `${member.name} | ${autopsyLabel(member.role)}` }));
    if (spec.evidence) choices = (autopsy.current?.evidence || []).map((evidence) => ({ value: evidence.id, label: `${evidence.title} | ${evidence.id}` }));
    if (spec.asset) choices = (autopsy.assets || []).map((record) => ({ value: record.id, label: `${record.payload.name} | ${record.id}` }));
    if (spec.reference || spec.task) {
      const choice = autopsyReferenceChoice(key, { kind: "task", caseId: autopsy.current.id, ...spec.reference }, spec.required);
      control = choice.control;
      getters[key] = choice.input.autopsyValue;
    } else if (choices) {
      const choice = autopsyChoice(key, choices, initial[key], spec.required);
      choiceFields.set(key, choice);
      control = choice.control;
      getters[key] = choice.input.autopsyValue;
    } else if (spec.timestamp) {
      const time = utcDateTime({ name: key, required: spec.required });
      time.input.value = utcFieldValue(initial[key]);
      control = time.control;
      getters[key] = () => utcFromField(time.input.value);
    } else {
      const long = !spec.integer && (spec.max || 0) > 1000;
      const input = long ? node("textarea", { name: key, maxlength: spec.max, required: spec.required }, initial[key] || "") : node("input", { name: key, type: spec.integer ? "number" : "text", min: spec.min, max: spec.integer ? spec.max : null, maxlength: !spec.integer ? spec.max : null, required: spec.required, value: spec.list ? (initial[key] || []).join(", ") : initial[key] ?? "" });
      control = input;
      getters[key] = () => !input.value ? null : spec.integer ? Number(input.value) : spec.list ? input.value.split(",").map((value) => value.trim()).filter(Boolean) : input.value;
    }
    const caption = `${spec.label || autopsyLabel(key)}${spec.required ? " *" : ""}`;
    form.append(field(caption, control, (spec.max || 0) > 1000));
  }
  const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
  const save = node("button", { type: "submit", class: "button primary", text: submitLabel });
  form.append(errors, node("div", { class: "action-row span-2" }, save));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    // Disabling the pressed button (and, in a case form, every field) drops the keyboard to the page: a refused save
    // puts it back where it was, beside the message that says why.
    const memory = rememberFocus(form);
    let refused = false;
    save.disabled = true;
    save.setAttribute("aria-busy", "true");
    save.textContent = SOCifyLocale.text("جارٍ الحفظ…");
    form.dataset.saving = "true";
    const frozen = freezeWhileSaving || form.dataset.libraryForm || form.dataset.caseForm ? [...form.querySelectorAll("input,textarea,select,button")].filter(control => !control.disabled) : [];
    try {
      const values = Object.fromEntries(Object.entries(getters).map(([key, getter]) => [key, getter()]).filter(([, value]) => value !== null));
      frozen.forEach(control => { control.disabled = true; });
      await submit(values);
      errors.hidden = true;
      errors.textContent = "";
      SOCifyDrafts.saved(form);
    } catch (error) { errors.hidden = false; errors.textContent = error.message; refused = true; }
    finally {
      if (!form.dataset.caseCommitted) frozen.forEach(control => { control.disabled = false; });
      delete form.dataset.saving;
      save.disabled = Boolean(form.dataset.caseNeedsReview || form.dataset.caseUnavailable);
      save.removeAttribute("aria-busy");
      save.textContent = form.dataset.caseCommitted ? SOCifyLocale.text("تحديث القضية") : submitLabel;
      // Only when the keyboard was lost: a handler that moved it on purpose (to the field at fault) keeps that place.
      const lost = !document.activeElement || document.activeElement === document.body;
      if (refused && memory && lost && form.isConnected) restoreFocus(memory, form);
    }
  });
  return SOCifyDrafts.track(form);
}

// Retain operation metadata and payload digests only; never persist draft contents.
const autopsyWriteIntents = new Map();
async function autopsyWriteIntent(scope, body, { preserveBaseVersion = true } = {}) {
  const { version: selectedVersion, ...withoutVersion } = body;
  const version = preserveBaseVersion ? selectedVersion : undefined;
  const content = preserveBaseVersion ? withoutVersion : body;
  const canonical = JSON.stringify(content, (_, value) => value && typeof value === "object" && !Array.isArray(value)
    ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]])) : value);
  const digest = await contentDigest(canonical);
  const storageKey = `socify:${scope}:${state.user.workspace_id}:${state.user.id}:${digest}`;
  let intent = autopsyWriteIntents.get(storageKey);
  if (!intent) {
    try { intent = JSON.parse(sessionStorage.getItem(storageKey)); } catch (_) { /* In-memory recovery remains available. */ }
    if (!intent || !/^[a-f0-9-]{36}$/.test(intent.key) || (version !== undefined && !Number.isSafeInteger(intent.version))) intent = { key: randomKey(), version };
    autopsyWriteIntents.set(storageKey, intent);
    try { sessionStorage.setItem(storageKey, JSON.stringify(intent)); } catch (_) { /* Storage may be disabled. */ }
  }
  return { key: intent.key, body: { ...content, ...(version !== undefined ? { version: intent.version } : {}) }, received: id => {
    intent.result_id = id;
    try { sessionStorage.setItem(storageKey, JSON.stringify(intent)); } catch (_) { /* Retained in memory until navigation. */ }
  }, acknowledged: () => {
    autopsyWriteIntents.delete(storageKey);
    try { sessionStorage.removeItem(storageKey); } catch (_) { /* No draft data was stored. */ }
  } };
}

function autopsyAcknowledgeCaseIntake(ids) {
  const visible = new Set(ids);
  const prefix = `socify:case-create:${state.user.workspace_id}:${state.user.id}:`;
  const keys = new Set(autopsyWriteIntents.keys());
  try { Object.keys(sessionStorage).forEach(key => keys.add(key)); } catch (_) { /* Storage may be disabled. */ }
  for (const key of keys) {
    if (!key.startsWith(prefix)) continue;
    let intent = autopsyWriteIntents.get(key);
    try { intent ||= JSON.parse(sessionStorage.getItem(key)); } catch (_) { /* Ignore invalid metadata. */ }
    if (!visible.has(intent?.result_id)) continue;
    autopsyWriteIntents.delete(key);
    try { sessionStorage.removeItem(key); } catch (_) { /* The document has acknowledged its result. */ }
  }
}

function autopsyNewCase(unassigned = false, destination = "overview") {
  // The creator names the case in both languages; each interface language then shows its own name.
  const form = autopsyForm({ title: { required: true, max: 255, label: SOCifyLocale.text("اسم القضية بالعربية") }, title_en: { required: true, max: 255, label: SOCifyLocale.text("اسم القضية بالإنجليزية") }, reason: { required: true, choices: autopsy.catalog.reasons }, objective: { required: true, max: 2000 }, classification: { required: true, choices: autopsy.catalog.classifications } }, async (body) => {
    const controls = [...form.querySelectorAll("input,textarea,select,button")].filter(control => !control.disabled);
    controls.forEach(control => { control.disabled = true; });
    try {
      const payload = unassigned ? { ...body, assignee: null } : body;
      const intent = await autopsyWriteIntent("case-create", payload);
      const created = await api("/api/cases", { method: "POST", headers: { "Idempotency-Key": intent.key }, body: intent.body });
      intent.received(created.id);
      SOCifyDrafts.saved(form);
      window.location.assign(unassigned ? "/cases" : `/cases/${created.id}${destination === "logs" ? "?tab=logs" : ""}`);
    } finally { controls.forEach(control => { control.disabled = false; }); }
  }, { reason: "alert_review", objective: SOCifyLocale.text("التحقيق الأولي السريع وتحديد المؤشرات والإجراء المناسب"), classification: "confidential" });
  form.querySelector("[name=title_en]")?.setAttribute("dir", "ltr");
  autopsyModal(unassigned ? SOCifyLocale.text("إيداع قضية مفتوحة في طابور الفريق") : SOCifyLocale.text("إنشاء قضية سريعة وبدء التحقيق"), form);
}

async function autopsyCases(page = null, query = null) {
  const location = new URL(window.location.href);
  page = page ?? Number(location.searchParams.get("page") || 1);
  if (!Number.isSafeInteger(page) || page < 1 || page > 1000000) page = 1;
  query = query ?? location.searchParams.get("q") ?? "";
  if (page > 1) location.searchParams.set("page", String(page)); else location.searchParams.delete("page");
  if (query) location.searchParams.set("q", query); else location.searchParams.delete("q");
  window.history.replaceState(null, "", location.pathname + location.search);
  begin("cases");
  const [data, claimable, onboarding, approvals, deadlines] = await Promise.all([
    api(`/api/cases?page=${page}&page_size=25&q=${encodeURIComponent(query)}`),
    permission("cases.update") ? optional(api("/api/cases/claimable"), { items: [] }) : Promise.resolve({ items: [] }),
    window.SOCifyOnboarding ? window.SOCifyOnboarding.panel() : Promise.resolve(null),
    window.SOCifyContainment ? window.SOCifyContainment.pendingPanel() : Promise.resolve(null),
    window.SOCifyCompliance ? window.SOCifyCompliance.deadlineItems() : Promise.resolve({ items: [] })
  ]);
  const regulatory = window.SOCifyCompliance ? window.SOCifyCompliance.deadlinesPanel(deadlines) : null;
  const search = node("input", { name: "q", type: "search", value: query, maxlength: 200, placeholder: SOCifyLocale.text("الاسم أو المرجع") });
  const filters = node("form", { class: "filter-row", "aria-label": SOCifyLocale.text("بحث القضايا") }, [field(SOCifyLocale.text("بحث"), search), node("button", { type: "submit", class: "button ghost", text: SOCifyLocale.text("بحث") })]);
  filters.addEventListener("submit", (event) => { event.preventDefault(); autopsyCases(1, search.value).catch(handleError); });
  const headActions = permission("cases.create")
    ? [
        button(SOCifyLocale.text("إنشاء قضية"), () => autopsyNewCase(false), "primary"),
        button(SOCifyLocale.text("إيداع في طابور الفريق"), () => autopsyNewCase(true))
      ]
    : [];
  const root = node("div", { class: "cases-view" }, [pageHead(SOCifyLocale.text("القضايا"), null, headActions), onboarding, approvals, regulatory, filters]);
  if (claimable.items?.length) {
    root.append(panel(SOCifyLocale.text("قضايا متاحة لاستلام الملكية"), cardTable([
      { label: SOCifyLocale.text("المرجع"), value: (row) => node("bdi", { class: "case-reference", text: row.reference }) },
      { label: SOCifyLocale.text("القضية"), value: "title", card: "lead" },
      { label: SOCifyLocale.text("الخطورة"), value: (row) => autopsyBadge(row.severity) },
      { label: SOCifyLocale.text("أنشأها"), value: (row) => row.creator_name || "—" },
      { label: SOCifyLocale.text("إجراء"), card: "action", value: (row) => autopsyRowAction(button(SOCifyLocale.text("استلام الملكية"), async () => {
        await api(`/api/cases/${row.id}/claim`, { method: "POST", body: {} });
        window.location.assign(`/cases/${row.id}`);
      }, "primary"), row.title) }
    ], claimable.items, "case-table claimable-case-table"), true));
  }
  if (window.SOCifyWorkspace?.selection.required) root.append(window.SOCifyWorkspace.chooser(data.items));
  if (!window.SOCifyWorkspace?.selection.required) root.append(data.items.length ? cardTable([
    { label: SOCifyLocale.text("المرجع"), value: (row) => ltrText(row.reference, { class: "case-reference" }) },
    // The title is the team's own text: its first letter sets its direction, so "Phishing at HQ?" keeps its "?" at its end.
    { label: SOCifyLocale.text("القضية"), card: "lead", value: (row) => node("a", { class: "case-link", href: autopsyCaseURL(row.id, { list_q: query, list_page: page }), "data-user-content": "true", text: row.title }) },
    { label: SOCifyLocale.text("الحالة"), value: (row) => autopsyBadge(row.status, "case") },
    { label: SOCifyLocale.text("الخطورة"), value: (row) => autopsyBadge(row.severity) },
    { label: SOCifyLocale.text("الأدلة"), value: "evidence_count" },
    { label: SOCifyLocale.text("المسؤول"), value: (row) => personChip(row.assignee_name) },
    { label: SOCifyLocale.text("فتح"), card: "action", value: (row) => autopsyRowAction(linkedButton(SOCifyLocale.text("فتح"), autopsyCaseURL(row.id, { list_q: query, list_page: page })), row.title) }
  ], data.items, "case-table") : emptyState(SOCifyLocale.text("لا توجد قضايا في النطاق المصرح"),null));
  const pages = node("div", { class: "action-row pagination" }, node("p", {}, metaLine([countText(data.total, CASE_FORMS), SOCifyLocale.template`الصفحة ${page}`], "")));
  if (page > 1) pages.append(button(SOCifyLocale.text("السابق"), () => autopsyCases(page - 1, query).catch(handleError)));
  if (page * 25 < data.total) pages.append(button(SOCifyLocale.text("التالي"), () => autopsyCases(page + 1, query).catch(handleError)));
  root.append(pages);
  finish(root);
  announceResults(SOCifyLocale.template`${countText(data.total, CASE_FORMS)}، الصفحة ${page}`);
  if (regulatory) window.SOCifyCompliance.decorate(root, deadlines);
  autopsyAcknowledgeCaseIntake([...data.items, ...(claimable.items || [])].map(item => item.id));
}

function autopsyRecordCard(record) {
  if (record.kind === "reputation") return autopsyReputationCard(record);
  if(record.kind === "analysis" && record.payload.analysis_type === "local_detection") {
    return node("article", { class: "card record-card" }, [node("h3", { text: SOCifyLocale.text("نتيجة فحص السجلات") }), autopsyDetectionResult(record, autopsy.current.id), node("p", {}, timeNode(record.updated_at))]);
  }
  if(record.kind==="analysis"&&(record.payload.method==="quick_static_triage"||record.payload.engine==="SOCify local static analysis/1")) {
    return node("article",{class:"card record-card sample-record"},[record.payload.filename?userText(record.payload.filename,"h3"):node("h3",{text:SOCifyLocale.text("نتيجة الفحص")}),autopsySampleView(record.payload),node("p",{},timeNode(record.updated_at))]);
  }
  if (record.kind === "analysis" && (/^(email_static_triage|eml_static_v1|v[0-9]+_email_static_triage)$/.test(record.payload.method))) {
    return node("article", { class: "card record-card email-record" }, [userText(record.payload.title, "h3"), autopsyEmailView(record.payload), node("p", {}, timeNode(record.updated_at))]);
  }
  // An indicator is named by its value; other records by their title or name, else by their kind.
  const heading = record.payload.title || record.payload.name || (record.kind === "indicator" && record.payload.value) || autopsyLabel(record.kind);
  const rows = node("tbody");
  const values = node("table", { class: "alert-property-table", "aria-label": heading }, rows);
  Object.entries(record.payload).forEach(([key, value]) => {
    if (value === null || value === "" || ((key === "title" || key === "name" || key === "value") && value === heading)) return;
    const spec = autopsy.catalog.record_schemas[record.kind]?.[key];
    // Root-cause questions as an ordered list; each answer, assessment, evidence and parent is its own isolated part.
    const whyItem = (item) => {
      const parent = value.findIndex(other => other?.id === item.parent_id);
      const assessment = item.assessment === "hypothesis" ? SOCifyLocale.text("الفرضية") : autopsyLabel(item.assessment);
      return node("li", {}, metaLine([
        node("bdi", { dir: "auto", "data-user-content": true, text: `${item.question}: ${item.answer || ""}` }),
        assessment || null,
        item.evidence_id ? SOCifyLocale.template`دليل ${item.evidence_id}` : null,
        item.parent_id && parent >= 0 ? SOCifyLocale.template`مرتبط بالسؤال ${parent + 1}` : null,
      ], ""));
    };
    let display = Array.isArray(value) && value.some(item => item?.question)
      ? node("ol", { class: "record-whys" }, value.map(item => (item?.question ? whyItem(item) : node("li", { dir: "auto", "data-user-content": true, text: typeof item === "object" ? JSON.stringify(item) : item }))))
      : Array.isArray(value) ? value.map(item => (typeof item !== "object" || item === null ? item : JSON.stringify(item))).join("\n") : typeof value === "object" ? JSON.stringify(value) : spec?.choices ? autopsyLabel(value) : value;
    if (key.endsWith("_at") || key === "event_time") display = timeNode(value);
    if (record.kind === "corrective" && key === "status" && value === "open") display = SOCifyLocale.text("مفتوح");
    let content = node("td", {}, display instanceof Node ? display : node("span", { dir: "auto", ...(!spec?.choices ? { "data-user-content": true } : {}), text: display }));
    if (autopsy.catalog.record_schemas[record.kind]?.[key]?.user || (record.kind === "escalation" && key === "from_user")) content = node("td", { "data-user-content": true, text: autopsy.team.members.find(member => member.id === value)?.name || SOCifyLocale.text("المستخدم غير متاح") });
    if (key === "evidence_id") {
      const evidence = (autopsy.current?.evidence || []).find(item => String(item.id) === String(value));
      content = node("td", {}, evidence
        ? metaLine([node("bdi", { "data-user-content": true, dir: "auto", text: evidence.title }), node("bdi", { dir: "ltr", text: String(value) })], "")
        : node("span", { text: SOCifyLocale.text("الدليل غير متاح") }));
    }
    if (key === "task_id") content = node("td", {}, [node("a", { href: `/cases/${autopsy.current.id}?tab=summary#case-task-${value}`, text: SOCifyLocale.text("فتح المهمة") })]);
    if (key === "root_cause_id" || key === "why_id") {
      const caseId = autopsy.current.id;
      content = node("td", {}, [autopsyAction(SOCifyLocale.text(key === "why_id" ? "عرض فرع السبب" : "عرض السبب الجذري"), async () => {
        const linked = (await api(`/api/cases/${caseId}/records?kind=root_cause&focus=${record.payload.root_cause_id}`)).items[0];
        const branches = linked.payload.whys || [];
        const selected = key === "why_id" ? branches.filter(item => item.id === value) : branches;
        if (key === "why_id" && !selected.length) throw new Error(SOCifyLocale.text("فرع السبب المرتبط غير متاح"));
        const details = node("div", {}, [node("p", { dir: "auto", text: linked.payload.conclusion }), ...selected.map(item => node("section", {}, [
          node("h3", { dir: "auto", text: item.question }), node("p", { dir: "auto", text: item.answer }), node("p", { text: autopsyLabel(item.assessment || "unverified") }),
        ]))]);
        autopsyModal(SOCifyLocale.text(key === "why_id" ? "فرع السبب المرتبط" : "السبب الجذري المرتبط"), details);
      })]);
    }
    rows.append(node("tr", {}, [node("th", { scope: "row", text: autopsyLabel(key) }), content]));
  });
  const card = node("article", { class: "card record-card" }, [node("h3", { "data-user-content": true, dir: "auto", text: heading }), values, node("p", {}, timeNode(record.updated_at))]);
  const actions = node("div", { class: "action-row" });
  if (autopsy.current.can_update && (autopsy.current.status !== "closed" || record.kind === "corrective") && autopsy.catalog.record_schemas[record.kind]) actions.append(button(SOCifyLocale.text("تعديل"), () => autopsyEditRecord(record.kind, record)));
  // Assets and indicators can be contained from where they are read: the response tab opens with the form filled in.
  const contain = autopsy.current.can_update && autopsy.current.status !== "closed" && permission("cases.update") ? window.SOCifyContainment?.requestButton(autopsy.current.id, record) : null;
  if (contain) actions.append(contain);
  if (actions.children.length) card.append(actions);
  return card;
}

async function autopsyEditRecord(kind, record = null) {
  const schema = { ...autopsy.catalog.record_schemas[kind], evidence_id: { evidence: true } };
  let cause = null;
  try {
    if (record?.payload.task_id) {
      const data = await api(`/api/cases/${autopsy.current.id}/tasks?focus=${record.payload.task_id}`);
      schema.task_id = { ...schema.task_id, reference: { initial: data.items.find(item => item.id === record.payload.task_id) } };
    }
    if (kind === "corrective" && record?.payload.root_cause_id) {
      cause = (await api(`/api/cases/${autopsy.current.id}/records?kind=root_cause&focus=${record.payload.root_cause_id}`)).items[0];
    }
  } catch (error) {
    let recovery;
    const retry = button(SOCifyLocale.text("إعادة المحاولة"), () => { recovery.close(); autopsyEditRecord(kind, record).catch(handleError); });
    recovery = autopsyModal(SOCifyLocale.text("تعذر تحميل المرجع المرتبط"), node("div", {}, [node("p", { role: "alert", class: "notice", text: error.message }), retry]));
    return;
  }
  let form;
  if (kind === "corrective") {
    const branches = item => {
      const choices = (item?.payload.whys || []).map((why, index) => ({ value: why.id, label: `${index + 1}. ${why.question}` }));
      const previous = record?.payload;
      if (item && item.id === previous?.root_cause_id && previous.why_id && !choices.some(choice => choice.value === previous.why_id)) {
        choices.push({ value: previous.why_id, label: SOCifyLocale.text("فرع السبب المرتبط غير متاح") });
      }
      return choices;
    };
    let selectedCause = cause?.id;
    const selectedBranches = new Map(cause ? [[cause.id, record.payload.why_id || ""]] : []);
    schema.root_cause_id = { reference: { kind: "root_cause", initial: cause, onSelect: item => {
      if (selectedCause) selectedBranches.set(selectedCause, form.choiceValue("why_id") || "");
      selectedCause = item?.id;
      form.replaceChoice("why_id", branches(item), selectedBranches.get(selectedCause) || "");
    } } };
    schema.why_id = { choices: branches(cause) };
    schema.status = { ...schema.status, choices: schema.status.choices.map(value => ({ value, label: value === "open" ? SOCifyLocale.text("مفتوح") : autopsyLabel(value) })) };
  }
  let dialog;
  form = autopsyForm(schema, async (payload) => {
    await api(`/api/cases/${autopsy.current.id}/records/${record ? record.id : kind}`, { method: record ? "PATCH" : "POST", body: record ? { version: record.version, payload } : payload });
    dialog.close();
    await autopsyCase(autopsy.current.id);
  }, record?.payload || {});
  dialog = autopsyModal(autopsyRecordAction(kind, Boolean(record)), form);
}

// The add button of a record panel and the title of its add and edit dialogs name one record of the kind, one catalogue
// sentence each: Arabic takes the indefinite noun after «إضافة» and the definite one after «تعديل», so no sentence is
// joined from a verb and the panel's title (a plural or a place: "Root causes", "Investigation room"). «إضافة ملاحظة» is
// also a history event ("Note added"), so the sentences that already had an entry are read in the context "record". A
// case has one earliest compromise: it is recorded, not added. A kind with no panel of its own (a bookmark, a saved view)
// keeps the bare verbs.
const autopsyRecordWords = {
  asset: () => [SOCifyLocale.text("إضافة أصل", "record"), SOCifyLocale.text("تعديل الأصل")],
  indicator: () => [SOCifyLocale.text("إضافة مؤشر"), SOCifyLocale.text("تعديل المؤشر")],
  timeline: () => [SOCifyLocale.text("إضافة حدث إلى الخط الزمني"), SOCifyLocale.text("تعديل حدث الخط الزمني")],
  war_room: () => [SOCifyLocale.text("إضافة ملاحظة", "record"), SOCifyLocale.text("تعديل الملاحظة")],
  hypothesis: () => [SOCifyLocale.text("إضافة فرضية"), SOCifyLocale.text("تعديل الفرضية")],
  root_cause: () => [SOCifyLocale.text("إضافة سبب جذري"), SOCifyLocale.text("تعديل السبب الجذري")],
  response: () => [SOCifyLocale.text("إضافة إجراء استجابة"), SOCifyLocale.text("تعديل إجراء الاستجابة")],
  corrective: () => [SOCifyLocale.text("إضافة إجراء تصحيحي"), SOCifyLocale.text("تعديل الإجراء التصحيحي")],
  foothold: () => [SOCifyLocale.text("تسجيل أقدم اختراق مثبت"), SOCifyLocale.text("تعديل أقدم اختراق مثبت")],
  escalation: () => [SOCifyLocale.text("إضافة تصعيد"), SOCifyLocale.text("تعديل التصعيد")],
};
function autopsyRecordAction(kind, editing = false) {
  const words = Object.hasOwn(autopsyRecordWords, kind) ? autopsyRecordWords[kind]() : [SOCifyLocale.text("إضافة"), SOCifyLocale.text("تعديل")];
  return words[editing ? 1 : 0];
}

async function autopsyRecordPanel(kind) {
  const base = `/api/cases/${autopsy.current.id}/records?kind=${kind}&limit=25`;
  const data = await api(base);
  const content = data.items.length ? node("div", { class: "record-grid" }, data.items.map(autopsyRecordCard)) : node("p", { class: "record-empty", text: SOCifyLocale.text("لا عناصر بعد") });
  let cursor = data.next_before;
  // Disabling the pressed button drops the keyboard to the page: it comes back to the button, or, once the last page has
  // arrived and the button is gone, to the first card it brought (as pagedList does).
  const more = button(SOCifyLocale.text("عرض المزيد"), async () => {
    const focused = document.activeElement === more;
    more.disabled = true;
    try {
      const next = await api(`${base}&before=${cursor}`);
      const cards = next.items.map(autopsyRecordCard);
      content.append(...cards);
      cursor = next.next_before;
      more.hidden = !cursor;
      if (focused && more.hidden && cards[0]) { cards[0].tabIndex = -1; cards[0].focus(); }
    } catch (error) { handleError(error); }
    finally { more.disabled = false; if (focused && !more.hidden && document.activeElement !== more) more.focus(); }
  });
  more.hidden = !cursor;
  return panel(autopsyLabel(kind), node("div", { class: "panel-body" }, [autopsy.current.can_update && (autopsy.current.status !== "closed" || kind === "corrective") ? button(autopsyRecordAction(kind), () => autopsyEditRecord(kind).catch(handleError), "primary") : null, content, more]), true);
}

async function autopsyCaseTasks(current) {
  const params = new URLSearchParams(location.search);
  let focus = location.hash.startsWith("#case-task-") ? location.hash.slice("#case-task-".length) : null;
  let page = params.get("case_task_page") || "1", requestId = 0;
  let requestedPage = page, requestedFocus = focus;
  const body = node("div", { class: "panel-body case-task-queue" });
  const query = node("input", { name: "case_task_q", type: "search", maxlength: 200, value: focus ? "" : params.get("case_task_q") || "" });
  const status = autopsySelect("case_task_status", ["", "pending", "in_progress", "completed", "reviewed"], focus ? "" : params.get("case_task_status") || "");
  status.options[0].textContent = SOCifyLocale.text("كل الحالات");
  const notice = node("p", { role: "alert", class: "notice", hidden: true });
  const results = node("div", { class: "case-task-results", "aria-live": "polite" });
  const retry = button(SOCifyLocale.text("إعادة المحاولة"), () => load(requestedPage, requestedFocus));
  const reset = button(SOCifyLocale.text("عرض مهام القضية"), () => { query.value = ""; status.value = ""; return load(1, null); });
  const recovery = node("div", { class: "action-row", hidden: true }, [retry, reset]);
  async function load(nextPage = page, target = focus, remembered = null) {
    const request = ++requestId;
    requestedPage = nextPage; requestedFocus = target;
    notice.hidden = recovery.hidden = true;
    results.setAttribute("aria-busy", "true");
    const filters = { q: query.value.trim(), status: status.value };
    const options = new URLSearchParams({ ...filters, page: String(nextPage), ...(target ? { focus: target } : {}) });
    // A pager button or a row's Complete button is replaced with the list: focus comes back inside the list.
    const memory = remembered || rememberFocus(results);
    try {
      const data = await api(`/api/cases/${current.id}/tasks?${options}`);
      if (request !== requestId || location.pathname !== `/cases/${current.id}`) return;
      page = data.page; focus = data.focus ? String(data.focus) : null;
      const url = new URL(location.href);
      for (const [key, value] of Object.entries({ case_task_q: filters.q, case_task_status: filters.status, case_task_page: page > 1 ? String(page) : "" })) value ? url.searchParams.set(key, value) : url.searchParams.delete(key);
      url.hash = focus ? `case-task-${focus}` : "";
      history.replaceState(null, "", url);
      const update = async (row, control) => {
        // Noted before the button is disabled, which can take focus from it.
        const memory = rememberFocus(results);
        control.disabled = true;
        notice.hidden = true;
        const contextForm = body.closest(".case-view")?.querySelector('form[data-case-form="context"]');
        try {
          const updated = await api(`/api/incidents/${current.id}/tasks/${row.id}`, { method: "PATCH", body: { status: "completed", expected_status: row.status } });
          // Advance only the draft based on the exact version this task changed.
          // An intervening case edit must still require the analyst's review.
          if (body.isConnected && contextForm?.isConnected &&
              contextForm.caseVersion === updated.case_version_before &&
              contextForm.caseContext === JSON.stringify(current.context) &&
              !contextForm.dataset.caseNeedsReview && !contextForm.dataset.caseUnavailable &&
              !contextForm.dataset.caseConflict && !contextForm.dataset.caseCommitted &&
              contextForm.dataset.saving !== "true") contextForm.caseVersion = updated.case_version;
          if (current.version === updated.case_version_before) current.version = updated.case_version;
          await load(page, focus, memory);
        } catch (error) { notice.textContent = error.message; notice.hidden = false; }
        finally { control.disabled = false; }
      };
      let content = emptyState(SOCifyLocale.text("لا مهام مطابقة"), null);
      if (data.items.length) {
        content = stackedTable([
          { label: SOCifyLocale.text("المهمة"), value: "display_title" }, { label: SOCifyLocale.text("المسؤول"), value: (row) => personChip(row.assignee_name) },
          { label: SOCifyLocale.text("الحالة"), value: row => autopsyLabel(row.status) },
          { label: SOCifyLocale.text("إكمال"), value: row => {
            if (!row.can_update || ["completed", "reviewed"].includes(row.status)) return "—";
            const control = autopsyRowAction(button(SOCifyLocale.text("إكمال المهمة"), () => update(row, control)), row.display_title);
            return control;
          } },
        ], data.items);
        content.querySelectorAll("tbody tr").forEach((row, index) => { row.id = `case-task-${data.items[index].id}`; row.tabIndex = -1; });
      }
      const previous = button(SOCifyLocale.text("السابق"), () => load(page - 1, null)); previous.disabled = page <= 1;
      const next = button(SOCifyLocale.text("التالي"), () => load(page + 1, null)); next.disabled = page * data.page_size >= data.total;
      results.replaceChildren(content);
      if (data.total > data.page_size) results.append(node("nav", { class: "pagination", "aria-label": SOCifyLocale.text("مهام القضية") }, [previous, node("span", { text: SOCifyLocale.template`الصفحة ${page} من ${Math.max(1, Math.ceil(data.total / data.page_size))}` }), next]));
      if (body.isConnected && focus) {
        const targetRow = document.getElementById(`case-task-${focus}`);
        if (targetRow) { targetRow.focus({ preventScroll: true }); targetRow.scrollIntoView({ block: "center", behavior: "instant" }); }
      } else if (memory && body.isConnected && (document.activeElement === document.body || !document.activeElement?.isConnected)) restoreFocus(memory, results);
    } catch (error) {
      if (request !== requestId) return;
      results.replaceChildren();
      notice.textContent = error.message; notice.hidden = recovery.hidden = false;
    } finally { if (request === requestId) results.setAttribute("aria-busy", "false"); }
  }
  const form = node("form", { class: "filter-row" }, [field(SOCifyLocale.text("بحث مهام القضية"), query), field(SOCifyLocale.text("الحالة"), status), node("button", { type: "submit", class: "button ghost", text: SOCifyLocale.text("بحث") }), button(SOCifyLocale.text("تحديث القائمة"), () => load(page, focus))]);
  form.addEventListener("submit", event => { event.preventDefault(); load(1, null); });
  body.append(form, notice, recovery, results);
  autopsy.taskNavigation = () => {
    if (!body.isConnected || location.pathname !== `/cases/${current.id}`) return;
    const target = location.hash.startsWith("#case-task-") ? location.hash.slice("#case-task-".length) : null;
    if (target) { query.value = ""; status.value = ""; }
    load(target ? 1 : page, target);
  };
  await load();
  return panel(SOCifyLocale.text("مهام القضية"), body);
}

let autopsySummaryRefresh = Promise.resolve();
function autopsyRefreshSummary(caseId, savedForm) {
  const next = autopsySummaryRefresh.catch(() => {}).then(() => autopsyCase(caseId, { refresh: true, savedForm }));
  autopsySummaryRefresh = next;
  return next;
}

function autopsySummaryForm(kind, schema, current, operation, initial = {}, afterRefresh = null, options = {}) {
  const form = autopsyForm(schema, async body => {
    if (form.dataset.caseNeedsReview || form.dataset.caseUnavailable) throw new Error(SOCifyLocale.text("راجع تحديثات القضية قبل متابعة الحفظ"));
    if (!form.dataset.caseCommitted) {
      try { await operation(body, form.caseVersion); }
      catch (error) {
        if (["CASE_VERSION_CONFLICT", "VERSION_CONFLICT"].includes(error.code)) {
          form.dataset.caseConflict = "true";
          try {
            const latest = await autopsyRefreshSummary(current.id, null);
            if (latest && options.reviewReplacement && form.isConnected) autopsyRetainSummaryDraft(form, options.reviewReplacement(latest), latest);
          } catch (_) { /* Keep the draft and original conflict if refresh is unavailable. */ }
          delete form.dataset.caseConflict;
          if (form.dataset.caseNeedsReview) error.message = SOCifyLocale.text("راجع تحديثات القضية قبل متابعة الحفظ");
        }
        throw error;
      }
      form.dataset.caseCommitted = "true";
      SOCifyDrafts.saved(form);
    }
    try { await autopsyRefreshSummary(current.id, form); }
    catch (_) { throw new Error(SOCifyLocale.text("حُفظ الإجراء. تعذر تحديث القضية؛ أعد المحاولة.")); }
    if (afterRefresh) afterRefresh();
  }, initial, options);
  form.dataset.caseForm = kind;
  form.caseVersion = current.version;
  form.caseContext = JSON.stringify(current.context);
  return form;
}

// The draft of one form copied into a rebuilt one, field by field. A list choice is carried by the value it resolved
// to, never by its words: in the rebuilt list the same words ("Name (option 1)") may name another person. A choice
// whose value the rebuilt list no longer offers is left empty, to be chosen again; typed text that matched nothing
// is kept as typed.
function autopsyCarryDraft(form, replacement) {
  const targets = [...replacement.querySelectorAll("input[name],textarea[name],select[name]")];
  for (const input of form.querySelectorAll("input[name],textarea[name],select[name]")) {
    const target = targets.find(item => item.name === input.name);
    if (!target || input.type === "file") continue;
    const chosen = input.autopsyChosen?.();
    if (chosen && target.autopsyChoose) target.autopsyChoose(chosen.value);
    else if (["checkbox", "radio"].includes(input.type)) target.checked = input.checked;
    else target.value = input.value;
  }
}

function autopsyRetainSummaryDraft(form, replacement, current) {
  const oldReview = form.querySelector(".case-form-review");
  oldReview?.remove();
  if (!replacement) {
    form.dataset.caseUnavailable = "true";
    form.querySelector('button[type="submit"]').disabled = true;
    form.append(node("p", { class: "notice case-form-review span-2", role: "status", text: SOCifyLocale.text("مسودتك باقية؛ هذا الإجراء غير متاح في الحالة الحالية للقضية.") }));
    return;
  }
  delete form.dataset.caseUnavailable;
  if (form.dataset.caseForm === "context" && form.caseContext === JSON.stringify(current.context)) form.caseVersion = current.version;
  if (form.caseVersion === current.version) {
    delete form.dataset.caseNeedsReview;
    if (form.dataset.saving !== "true") form.querySelector('button[type="submit"]').disabled = false;
    return;
  }
  if (form.dataset.caseCommitted || (form.dataset.saving === "true" && !form.dataset.caseConflict)) return;
  form.dataset.caseNeedsReview = "true";
  form.querySelector('button[type="submit"]').disabled = true;
  const facts = form.dataset.caseForm === "context"
    ? Object.entries(current.context || {}).filter(([key]) => ["reason", "objective", "classification", "attack_outcome", "alert_verdict"].includes(key)).map(([key, value]) => ({ label: autopsyLabel(key), value: autopsyLabel(value) }))
    : [{ label: SOCifyLocale.text("الحالة"), value: autopsyLabel(current.status) }, ...(current.members || []).map(member => ({ label: member.name, value: caseResponsibilityLabel(member.responsibility) }))];
  const accept = button(SOCifyLocale.text("متابعة بعد المراجعة"), () => {
    // Copy the visible draft into fresh controls, retaining current choices and
    // an optimistic version from the reviewed response. Nothing is saved here.
    autopsyCarryDraft(form, replacement);
    form.replaceWith(replacement);
    replacement.querySelector("input,textarea,select")?.focus({ preventScroll: true });
  });
  form.append(node("details", { class: "case-form-review span-2" }, [node("summary", { text: SOCifyLocale.text("مراجعة تحديثات القضية") }), stackedTable([{ label: SOCifyLocale.text("الحقل"), value: "label" }, { label: SOCifyLocale.text("القيمة الحالية"), value: "value" }], facts), accept]));
}

function autopsyRevealCaseTab(nav) {
  const active = nav?.querySelector('[aria-current="page"]');
  if (!active) return;
  const reveal = () => {
    if (!nav.isConnected) { observer.disconnect(); return; }
    if (nav.scrollWidth <= nav.clientWidth) return;
    const bounds = nav.getBoundingClientRect(), selected = active.getBoundingClientRect();
    const left = bounds.left + nav.clientLeft, right = left + nav.clientWidth;
    const delta = selected.width > nav.clientWidth
      ? (getComputedStyle(nav).direction === "rtl" ? selected.right - right : selected.left - left)
      : selected.left < left ? selected.left - left : selected.right > right ? selected.right - right : 0;
    if (Math.abs(delta) > 1) nav.scrollBy({ left: delta, behavior: "instant" });
  };
  const observer = new ResizeObserver(reveal);
  observer.observe(nav);
  observer.observe(active);
  reveal();
}

async function autopsyCase(caseId, { refresh = false, savedForm = null } = {}) {
  if (!refresh && !SOCifyDrafts.confirmDiscard(workspace, true)) return;
  if (window.SOCifyWorkbench?.sections.includes(state.section)) { await window.SOCifyWorkbench.start(state.section); return; }
  if (!refresh) begin("case");
  let selected = new URLSearchParams(window.location.search).get("tab") || "summary";
  autopsy.current = await api(`/api/cases/${caseId}`);
  const current = autopsy.current;
  if (window.SOCifyWorkspace?.intake(current)) { autopsyAcknowledgeCaseIntake([current.id]); return; }
  document.getElementById("section-title").textContent = current.reference;
  document.title = `${current.reference} | SOCify`;
  // The sidebar's Cases link returns to the list as it was left (search and page).
  document.querySelector('#primary-nav [data-section="cases"]')?.setAttribute("href", autopsyCaseListURL());
  const restricted = current.full_case_access === false;
  if (restricted && !["summary", "logs"].includes(selected)) selected = "logs";
  const assetData = restricted ? { items: [] } : await api(`/api/cases/${caseId}/records?kind=asset&limit=100`);
  autopsy.assets = assetData.items;
  const root = node("div", { class: "case-view" }, [pageHead(current.title, null, [...(selected === "summary" ? [button(SOCifyLocale.text("تحديث"), () => autopsyRefreshSummary(caseId, null).catch(handleError))] : []), ...(!restricted && window.SOCifyWorkbench ? [window.SOCifyWorkbench.reportButton(current)] : [])], { userContent: true })]);
  root.append(node("div", { class: "case-context-bar" }, [node("bdi", { class: "case-reference", text: current.reference }), autopsyBadge(current.status, "case"), autopsyBadge(current.severity), ...(!restricted && window.SOCifyCompliance ? [window.SOCifyCompliance.headerBadges(caseId)] : [])]));
  if (selected === "summary" && !restricted) {
    const fact = (label, value) => node("div", {}, [node("dt", { text: label }), node("dd", { text: value || "—" })]);
    root.append(node("section", { class: "case-overview", "aria-label": SOCifyLocale.text("نظرة على القضية") }, [
      // The objective and the closed case's reason are the team's own text, each in its own direction; the overview's
      // heading is the level under the page's title, as every panel beside it.
      node("h2", { text: SOCifyLocale.text("هدف التحقيق") }), current.context?.objective ? userText(current.context.objective, "p") : node("p", { text: "—" }),
      node("dl", { class: "case-facts" }, [fact(SOCifyLocale.text("سبب فتح القضية"), autopsyLabel(current.context?.reason)), fact(SOCifyLocale.text("التصنيف الأمني"), autopsyLabel(current.context?.classification)), fact(SOCifyLocale.text("قرار صحة التنبيه"), autopsyLabel(current.context?.alert_verdict))])
    ]));
  }
  let tabs = [["summary", SOCifyLocale.text("الملخص")], ["investigation", SOCifyLocale.text("التحقيق")], ["response", SOCifyLocale.text("الاستجابة")], ...(window.SOCifyCompliance ? [["compliance", SOCifyLocale.text("الامتثال")]] : []), ["activity", SOCifyLocale.text("النشاط")]];
  if (!window.SOCifyWorkspace?.selection.required) tabs.splice(1, 0, ["logs", SOCifyLocale.text("السجلات")], ["analysis", SOCifyLocale.text("التحليل")]);
  if (restricted) {
    tabs = [["summary", SOCifyLocale.text("الملخص")], ...(!window.SOCifyWorkspace?.selection.required ? [["logs", SOCifyLocale.text("السجلات")]] : [])];
    root.append(node("p", { class: "notice", text: SOCifyLocale.text("نطاق دفعات محدد: تظهر السجلات المصرح بها فقط. يتطلب سياق التحقيق والتقارير الوصول إلى جميع دفعات القضية.") }));
  }
  root.append(node("nav", { class: "case-tabs", "aria-label": SOCifyLocale.text("أقسام القضية") }, tabs.map(([id, label]) => node("a", { class: "button ghost", href: autopsyCaseURL(caseId, { tab: id }), "aria-current": selected === id ? "page" : null, text: label }))));
  const content = node("div", { class: "case-content" });
  if (selected === "summary") {
    const assistant = !restricted && window.SOCifyAI ? await window.SOCifyAI.panel("case", caseId, { canRun: current.can_update && current.status !== "closed", heading: false, subject: current.title }) : null;
    if (assistant) content.append(panel(SOCifyLocale.text("الفرز الذكي"), node("div", { class: "panel-body" }, assistant), true));
    const relationship = window.SOCifyWorkspace?.relationship(current);
    if (relationship) relationship.querySelector("form").dataset.caseForm = "relationship";
    if (relationship) content.append(relationship);
    const transitions = autopsy.catalog.case_transitions[current.status] || [];
    if (current.can_update && transitions.length) content.append(autopsyEditPanel(SOCifyLocale.text("حالة القضية"), node("div", { class: "panel-body" }, autopsySummaryForm("status", { status: { required: true, choices: transitions.filter((value) => value !== "closed" || permission("cases.close")) }, reason: { required: true, max: 2000 } }, current, (body, version) => api(`/api/cases/${caseId}/transitions`, { method: "POST", body: { ...body, version } }))), true));
    const schema = { reason: { required: true, max: 500 }, objective: { required: true, max: 2000 }, classification: { choices: autopsy.catalog.classifications, required: true }, attack_outcome: { choices: autopsy.catalog.outcomes, required: true }, alert_verdict: { choices: autopsy.catalog.verdicts, required: true } };
    if (current.can_update && current.status !== "closed") content.append(autopsyEditPanel(SOCifyLocale.text("سبب القضية وهدفها ونتيجتها"), node("div", { class: "panel-body" }, autopsySummaryForm("context", schema, current, (body, version) => api(`/api/cases/${caseId}/context`, { method: "PATCH", body: { ...body, version } }), current.context || { classification: "confidential", attack_outcome: "unknown", alert_verdict: "undetermined" })), true));
    else content.append(panel(SOCifyLocale.text("ملخص القضية"), node("div", { class: "panel-body" }, [current.context?.reason ? userText(current.context.reason, "p") : node("p", { text: SOCifyLocale.text("قضية موروثة؛ يتطلب ملخصها مراجعة") }), current.context?.objective ? userText(current.context.objective, "p") : node("p", { text: "—" })]), true));
    const memberColumns = [{ label: SOCifyLocale.text("الاسم"), value: "name" }, { label: SOCifyLocale.text("الدور"), value: (row) => autopsyLabel(row.role) }, { label: SOCifyLocale.text("المسؤولية"), value: (row) => caseResponsibilityLabel(row.responsibility) }, { label: SOCifyLocale.text("أُسندت"), value: (row) => timeNode(row.assigned_at) }];
    if (current.can_manage && permission("cases.assign")) memberColumns.push({ label: SOCifyLocale.text("الإجراء"), value: row => ["admin", "soc_manager"].includes(row.role) ? "—" : autopsyRowAction(button(SOCifyLocale.text("سحب الوصول"), () => {
      const buildForm = latest => latest.can_manage && permission("cases.assign") && latest.members.some(member => member.user_id === row.user_id)
        ? autopsySummaryForm(`remove-${row.user_id}`, { reason: { required: true, max: 1000 } }, latest, (body, version) => api(`/api/cases/${caseId}/members/${row.user_id}`, { method: "DELETE", body: { ...body, version } }), {}, () => dialog.close(), { submitLabel: SOCifyLocale.text("سحب الوصول"), reviewReplacement: buildForm })
        : null;
      const form = buildForm(current);
      const dialog = autopsyModal(SOCifyLocale.text("سحب الوصول إلى القضية"), node("div", {}, [node("p", {}, metaLine([node("bdi", { "data-user-content": "true", text: row.name }), node("bdi", { dir: "ltr", text: current.reference })], "")), form]));
    }), row.name) });
    content.append(panel(SOCifyLocale.text("فريق القضية"), stackedTable(memberColumns, current.members)));
    if (current.can_manage && permission("cases.assign")) {
      content.append(autopsyEditPanel(SOCifyLocale.text("تحديد مسؤولية عضو"), node("div", { class: "panel-body" }, autopsySummaryForm("members", { user_id: { required: true, user: true }, responsibility: { required: true, choices: ["monitoring", "l1", "l2", "investigator", "reviewer", "owner"].map(value => ({ value, label: caseResponsibilityLabel(value) })) } }, current, (body, version) => api(`/api/cases/${caseId}/members`, { method: "POST", body: { ...body, version } })))));
      if (current.status !== "closed" && permission("cases.update")) content.append(autopsyEditPanel(SOCifyLocale.text("تسليم المناوبة"), node("div", { class: "panel-body" }, [node("p", { text: SOCifyLocale.text("التسليم ينقل العمل المفتوح ويبقي وصول العضو. لسحب وصوله، استخدم فريق القضية بعد التسليم.") }), autopsySummaryForm("handoff", { from_user: { label: SOCifyLocale.text("مسلّم المناوبة"), required: true, user: true, case_member: true }, to_user: { label: SOCifyLocale.text("مستلم المناوبة"), required: true, user: true }, reason: { required: true, max: 1000 } }, current, (body, version) => api(`/api/cases/${caseId}/handoff`, { method: "POST", body: { ...body, version } }))])));
    }
    if (!restricted) content.append(await autopsyCaseTasks(current));
    // Read first, change second: the team and tasks lead, each edit is one row with its own action below them.
    for (const editor of [...content.children].filter(item => item.querySelector(":scope > details.context-editor"))) content.append(editor);
  } else if (selected === "logs") {
    if (window.SOCifyAutopsy.logs) content.append(await window.SOCifyAutopsy.logs(caseId));
    content.append(panel(SOCifyLocale.text("أدلة القضية"), current.evidence.length ? table([{ label: SOCifyLocale.text("الدليل"), value: "title" }, { label: SOCifyLocale.text("النوع"), value: "evidence_type" }, { label: "SHA-256", value: (row) => node("bdi", { text: row.sha256 }) }, { label: SOCifyLocale.text("أضيف"), value: (row) => timeNode(row.added_at) }], current.evidence) : emptyState(SOCifyLocale.text("لا أدلة مرتبطة"),null), true));
  } else if (selected === "analysis") {
    if (window.SOCifyAutopsy.analysisWorkspace) content.append(await window.SOCifyAutopsy.analysisWorkspace(caseId));
  } else if (selected === "investigation") {
    if (window.SOCifyAutopsy.investigation) content.append(await window.SOCifyAutopsy.investigation(caseId));
    for (const kind of ["timeline", "root_cause", "war_room", "hypothesis", "foothold"]) content.append(await autopsyRecordPanel(kind));
  } else if (selected === "response") {
    if (window.SOCifyContainment) content.append(await window.SOCifyContainment.panel(caseId, current));
    for (const kind of ["escalation", "response", "corrective"]) content.append(await autopsyRecordPanel(kind));
    if (window.SOCifyAutopsy.procedures) content.append(await window.SOCifyAutopsy.procedures(caseId));
    if (window.SOCifyAutopsy.workflow) content.append(await window.SOCifyAutopsy.workflow(caseId));
  } else if (selected === "compliance" && window.SOCifyCompliance) {
    content.append(await window.SOCifyCompliance.casePanel(caseId));
  } else if (selected === "reports" && window.SOCifyAutopsy.reports) content.append(await window.SOCifyAutopsy.reports(caseId));
  else {
    const data = await api(`/api/cases/${caseId}/custody`);
    content.append(panel(SOCifyLocale.text("سلسلة حيازة الأدلة"), node("div", { class: "panel-body" }, [node("p", {}, metaLine([data.integrity_valid ? SOCifyLocale.text("سلسلة البصمات متسقة") : SOCifyLocale.text("تحذير: عدم اتساق في السلسلة"), SOCifyLocale.template`${data.total} حركة`], "")), table([{ label: SOCifyLocale.text("الإجراء"), value: (row) => auditLabel(row.action) }, { label: SOCifyLocale.text("الوقت"), value: (row) => timeNode(row.created_at) }, { label: SOCifyLocale.text("بصمة الحركة"), value: (row) => node("bdi", { class: "mono", dir: "ltr", text: row.entry_hash }) }], data.items)]), true));
    content.append(panel(SOCifyLocale.text("نشاط القضية"), table([{ label: SOCifyLocale.text("الحدث"), value: (row) => auditLabel(row.action) }, { label: SOCifyLocale.text("الفاعل"), value: "actor_name" }, { label: SOCifyLocale.text("الوقت"), value: (row) => timeNode(row.created_at) }], current.history), true));
  }
  if (!restricted && selected === "reports" && window.SOCifyAutopsy.capsules) content.append(await window.SOCifyAutopsy.capsules(caseId));
  if (!window.SOCifyWorkspace?.selection.required && !restricted && window.SOCifyAutopsy.reports && !tabs.some(([id]) => id === "reports")) {
    const reportsLink = linkedButton(SOCifyLocale.text("التقارير والمراجعة"), autopsyCaseURL(caseId, { tab: "reports" }));
    if (selected === "reports") reportsLink.setAttribute("aria-current", "page");
    root.querySelector(".case-tabs").append(reportsLink);
  }
  root.append(content);
  window.SOCifyWorkbench?.bindCase(current);
  const active = document.activeElement;
  let retainedFocus = false;
  if (refresh && selected === "summary") {
    for (const form of workspace.querySelectorAll("form[data-case-form]")) {
      if (form === savedForm || (!SOCifyDrafts.hasChanges(form) && form.dataset.saving !== "true")) continue;
      const replacement = root.querySelector(`form[data-case-form="${form.dataset.caseForm}"]`);
      retainedFocus ||= form.contains(active);
      const details = form.closest("details");
      const expanded = details ? details.open : form.dataset.caseExpanded === "true";
      form.dataset.caseExpanded = String(expanded);
      if (form.dataset.caseForm !== "relationship") autopsyRetainSummaryDraft(form, replacement, current);
      if (replacement) { if (expanded) replacement.closest("details")?.setAttribute("open", ""); replacement.replaceWith(form); }
      else content.append(panel(SOCifyLocale.text("مسودة غير محفوظة"), form));
    }
  }
  finish(root);
  autopsyRevealCaseTab(root.querySelector(".case-tabs"));
  if (retainedFocus && active?.isConnected) active.focus({ preventScroll: true });
  autopsyAcknowledgeCaseIntake([current.id]);
  if (selected === "summary" && /^#case-task-\d+$/.test(location.hash)) {
    const task = document.getElementById(location.hash.slice(1));
    if (task) { task.focus({ preventScroll: true }); task.scrollIntoView({ block: "center", behavior: "instant" }); }
  }
  return current;
}

async function autopsyStart() {
  const role = document.querySelector("[data-user-role]");
  if (role) role.textContent = autopsyLabel(state.user.role);
  window.SOCifyWorkbench?.navigation();
  // A session the account policy holds is on the profile page only (initialize in app.js), with nothing else loaded.
  if (state.restriction) return window.SOCifyAutopsy.profile();
  if (["audit", "admin"].includes(state.section)) {
    const allowed = permission(state.section === "audit" ? "audit.read" : "users.read");
    if (!allowed) {
      begin(state.section);
      finish(emptyState(SOCifyLocale.text("هذا القسم غير متاح لدورك"),null, [linkedButton(SOCifyLocale.text("الملف والأمان"), "/profile")]));
      return;
    }
    return state.section === "audit" ? renderAudit() : renderAdmin();
  }
  if (state.section === "profile" && window.SOCifyAutopsy.profile) {
    if(permission("cases.read")) await window.SOCifyWorkspace?.initialize();
    return window.SOCifyAutopsy.profile();
  }
  if (!permission("cases.read") && !["profile", "team"].includes(state.section)) {
    finish(emptyState(SOCifyLocale.text("هذا القسم غير متاح لدورك"),null, [linkedButton(SOCifyLocale.text("الملف والأمان"), "/profile")])); return;
  }
  // The catalogue, the team and the investigation selection are independent: asked for together, right after /me.
  [autopsy.catalog, autopsy.team] = await Promise.all([
    permission("cases.read") ? api("/api/autopsy/catalog") : Promise.resolve({}),
    api("/api/team"),
    permission("cases.read") ? window.SOCifyWorkspace?.initialize() : null,
  ]);
  window.SOCifyWorkbench?.navigation();
  const caseId = document.querySelector('meta[name="case-id"]')?.content;
  if (state.section === "performance") return window.SOCifyInsights.performance();
  if (caseId) return autopsyCase(Number(caseId));
  if (window.SOCifyWorkbench?.sections.includes(state.section)) return window.SOCifyWorkbench.start(state.section);
  if (state.section === "profile" && window.SOCifyAutopsy.profile) return window.SOCifyAutopsy.profile();
  if (state.section === "analysis-library" && window.SOCifyAutopsy.library) return window.SOCifyAutopsy.library();
  if (state.section === "playbooks" && window.SOCifyAutopsy.procedureLibrary) return window.SOCifyAutopsy.procedureLibrary();
  if (state.section === "team") return window.SOCifyAutopsy.team();
  if (state.section === "integrations" && window.SOCifyIntake) return window.SOCifyIntake.page();
  if (state.section === "mssp" && window.SOCifyMssp) return window.SOCifyMssp.page();
  if (state.section === "my-tasks") {
    begin("my-tasks");
    if(window.SOCifyWorkspace?.selection.required && !window.SOCifyWorkspace.selection.case_ids.length) {
      finish(emptyState(SOCifyLocale.text("اختر قضية لبدء العمل"),null,[linkedButton(SOCifyLocale.text("اختيار نطاق التحقيق"),"/cases")])); return;
    }
    finish(node("div", {}, [pageHead(SOCifyLocale.text("مهامي"), null), await autopsyAssignmentQueue(true)]));
    return;
  }
  if (state.section === "profile") {
    const data = await api("/api/auth/sessions");
    finish(panel(SOCifyLocale.text("أمان الحساب والجلسات"), node("div", { class: "panel-body" }, [node("p", {}, metaLine([node("bdi", { "data-user-content": "true", text: state.user.name }), autopsyLabel(state.user.role)], "")), table([{ label: SOCifyLocale.text("الجلسة"), value: "id" }, { label: SOCifyLocale.text("بدأت"), value: (row) => timeNode(row.created_at) }, { label: SOCifyLocale.text("تنتهي"), value: (row) => timeNode(row.expires_at) }], data.items)]), true));
    return;
  }
  await autopsyCases();
}

window.SOCifyAutopsy = { start: autopsyStart };
