"use strict";

const state = {
  section: document.querySelector('meta[name="section"]').content,
  csrf: document.querySelector('meta[name="csrf-token"]').content,
  permissions: new Set(),
  user: null,
  // What holds this session to the profile page (socify.account_policy): "password_change", "mfa_enrolment" or null.
  restriction: null
};

const workspace = document.getElementById("workspace");
const messageBox = document.getElementById("global-message");
// The page's tab title (and the narrow screen's top bar) is the name its navigation link and heading carry; every link of
// the navigation has its entry (tests/unit/test_interface_static_rules.py), and a case page shows "Cases" until the
// case's own reference replaces it.
const titles = {
  dashboard: [SOCifyLocale.text("مركز العمليات"), "SECURITY OPERATIONS"],
  cases: [SOCifyLocale.text("القضايا"), "CASES"],
  case: [SOCifyLocale.text("القضايا"), "CASES"],
  monitoring: [SOCifyLocale.text("التنبيهات"), "ALERTS"],
  "log-management": [SOCifyLocale.text("السجلات"), "LOGS"],
  "endpoint-security": [SOCifyLocale.text("الأجهزة"), "DEVICES"],
  "threat-intel": [SOCifyLocale.text("المؤشرات"), "INDICATORS"],
  "email-security": [SOCifyLocale.text("البريد"), "EMAIL"],
  sandbox: [SOCifyLocale.text("الملفات"), "FILES"],
  reports: [SOCifyLocale.text("التقارير"), "REPORTS"],
  performance: [SOCifyLocale.text("الأداء"), "PERFORMANCE"],
  playbooks: [SOCifyLocale.text("الكتيبات"), "PLAYBOOKS"],
  audit: [SOCifyLocale.text("التدقيق"), "AUDIT"],
  admin: [SOCifyLocale.text("الصلاحيات"), "PERMISSIONS"],
  "my-tasks": [SOCifyLocale.text("مهامي"), "MY TASKS"],
  profile: [SOCifyLocale.text("الملف الشخصي"), "PROFILE"],
  "analysis-library": [SOCifyLocale.text("مكتبة القواعد"), "RULE LIBRARY"],
  team: [SOCifyLocale.text("الفريق"), "TEAM"],
  integrations: [SOCifyLocale.text("التكاملات"), "INTEGRATIONS"],
  mssp: [SOCifyLocale.text("العملاء"), "CLIENTS"]
};

// Element ids that tie a label or a hint to its field. crypto.randomUUID exists only on HTTPS and localhost, so a team
// reaching the server over plain HTTP on its own network would lose every form; a counter is unique within the page,
// which is all an element id needs.
let elementCounter = 0;
function uniqueId(prefix) {
  elementCounter += 1;
  return `${prefix}-${elementCounter}`;
}

// A random identifier that leaves the page (a request the server must not apply twice, a root-cause step it stores):
// crypto.randomUUID where the page has it, otherwise the same version 4 form from crypto.getRandomValues, which every
// page has, secure or not.
function randomKey() {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

// A short local fingerprint of a text (a draft's content) in every context: SHA-256 through crypto.subtle (also missing
// on a plain-HTTP page) where the page has it, FNV-1a over the UTF-8 bytes otherwise. It names a stored draft intent in
// this browser, nothing more; it protects nothing.
async function contentDigest(text) {
  const bytes = new TextEncoder().encode(text);
  if (crypto.subtle?.digest) return [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  let hash = 0x811c9dc5;
  for (const byte of bytes) hash = Math.imul(hash ^ byte, 0x01000193) >>> 0;
  return `fnv1a-${hash.toString(16).padStart(8, "0")}-${bytes.length}`;
}

function displayText(value) {
  const text = value == null ? "—" : String(value);
  return text.replace(/[\u202a-\u202e\u2066-\u2069]/gu, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

// Chrome draws a number field's digits in the page's language, so an Arabic page shows Arabic-Indic digits whatever the
// field's own lang. The interface uses Western digits everywhere: numeric fields are text fields with a numeric keypad,
// and digits typed on an Arabic keyboard are converted. The server validates every number.
const arabicDigits = /[٠-٩۰-۹]/g;
function westernDigits(value) {
  return String(value).replace(arabicDigits, (digit) => String(digit.charCodeAt(0) & 0xf)).replace(/٫/g, ".").replace(/٬/g, "");
}

// A number typed in a text field, read strictly: Western or Arabic-Indic digits and (unless integer) one decimal point,
// nothing else. A blank field is { value: null }; "abc", "1,500", "12px" or a value outside [min, max] is
// { invalid: true }. Parsing loosely would send NaN (JSON null, which clears a saved value) or 1 for "1,500".
function parseNumberField(raw, { integer = false, min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const text = westernDigits(raw).trim();
  if (text === "") return { value: null };
  if (!(integer ? /^\d+$/ : /^\d+(?:\.\d+)?$/).test(text)) return { invalid: true };
  const value = Number(text);
  return Number.isFinite(value) && value >= min && value <= max ? { value } : { invalid: true };
}

// Mark the fields whose value did not parse; returns the first one so the form can focus it, or null when all parsed.
function markInvalidNumbers(entries) {
  let first = null;
  for (const [input, result] of entries) {
    if (result.invalid) {
      input.setAttribute("aria-invalid", "true");
      first ||= input;
    } else input.removeAttribute("aria-invalid");
  }
  return first;
}

// A code, standard or identifier (SHA-256, CASE-2026-000076, PRC-WS-06, D3-NTA, CVE-2024-3094): letters and digits
// joined by hyphens, with a digit among them. A browser may end a line after any hyphen, which left "SHA-" on one line
// and "256" on the next in a narrow column, and split a host name ending a wrapped title into "PRC-WS-" and "06". Such
// a word is kept whole in a span; the text is unchanged. An ordinary hyphenated word (well-known) still wraps, and so
// do a file or domain name (gateway-export-1.json), anything in an e-mail address, URL or path, and a run as long as
// the tokens a table cell may break anywhere (LONG_TOKEN).
const IDENTIFIER = /(?<![\p{L}\p{N}\p{M}_.@\/\-])(?=[A-Za-z0-9\-]*[0-9])[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+(?![\p{L}\p{N}\p{M}_@\/\-]|\.[\p{L}\p{N}])/gu;
// Elements that hold only text: their content stays one text node.
const TEXT_ONLY_TAGS = new Set(["option", "optgroup", "textarea", "title", "script", "style"]);

function textParts(tag, text) {
  if (TEXT_ONLY_TAGS.has(tag) || !text.includes("-") || !/[0-9]/.test(text)) return [text];
  const parts = [];
  let end = 0;
  for (const match of text.matchAll(IDENTIFIER)) {
    if (match[0].length >= 24) continue;
    if (match.index > end) parts.push(text.slice(end, match.index));
    const word = document.createElement("span");
    word.className = "identifier";
    word.textContent = match[0];
    parts.push(word);
    end = match.index + match[0].length;
  }
  if (end < text.length) parts.push(text.slice(end));
  return parts;
}

function node(tag, attributes = {}, children = []) {
  if (tag === "input" && attributes.type === "number") {
    const decimal = String(attributes.step ?? "").includes(".");
    attributes = { ...attributes, type: "text", inputmode: decimal ? "decimal" : "numeric", pattern: decimal ? "[0-9]+([.][0-9]+)?" : "[0-9]+", dir: attributes.dir ?? "ltr", autocomplete: attributes.autocomplete ?? "off", "data-numeric": "" };
  }
  const element = document.createElement(tag);
  if (attributes["data-numeric"] !== undefined) element.addEventListener("input", () => { const value = westernDigits(element.value); if (value !== element.value) element.value = value; });
  Object.entries(attributes).forEach(([key, value]) => {
    if (key === "class") element.className = value;
    else if (key === "text") element.replaceChildren(...textParts(tag, displayText(value)));
    else if (key.startsWith("on") && typeof value === "function") element.addEventListener(key.slice(2), value);
    else if (value !== false && value != null) element.setAttribute(key, String(value));
  });
  const values = Array.isArray(children) ? children : [children];
  values.filter((value) => value != null).forEach((value) => element.append(...(value instanceof Node ? [value] : textParts(tag, displayText(value)))));
  // Text a person writes may be Arabic or English whatever the interface language: let its own first strong character set
  // the direction, so English in the Arabic interface (and the reverse) keeps its punctuation and shows its beginning.
  // Browsers give an empty dir=auto field a left-to-right direction that CSS cannot override, which would push an Arabic
  // placeholder to the left; so a field follows its own text only while it holds some.
  const freeText = tag === "textarea" || (tag === "input" && ["", "text", "search"].includes(String(attributes.type || "")));
  if (!element.hasAttribute("dir") && freeText) {
    const follow = () => (element.value ? element.setAttribute("dir", "auto") : element.removeAttribute("dir"));
    follow();
    element.addEventListener("input", follow);
    element.addEventListener("change", follow);
    queueMicrotask(() => element.form?.addEventListener("reset", () => setTimeout(follow)));
  } else if (!element.hasAttribute("dir") && element.hasAttribute("data-user-content")) element.setAttribute("dir", "auto");
  return element;
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  // One calendar and one digit system in both languages: Gregorian dates with Western digits, always in UTC.
  return Number.isNaN(date.getTime()) ? String(value) : new Intl.DateTimeFormat(window.SOCifyLocale?.language === "en" ? "en-GB" : "ar-u-ca-gregory-nu-latn", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(date) + " UTC";
}

// Every time the interface shows is in UTC (formatTime), so every time a person types is UTC as well: a date and time
// field reads and writes UTC and says so beside itself, instead of silently using the browser's time zone.
function utcFieldValue(value, { seconds = false } = {}) {
  if (!value) return "";
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString().slice(0, seconds ? 19 : 16) : "";
}
function utcFromField(value) {
  if (!value) return null;
  const date = new Date(`${value}Z`);
  return Number.isFinite(date.getTime()) ? date.toISOString() : null;
}
// A datetime-local field (in UTC) with its zone written beside it and read with it. Returns the field and the control to
// place in the form (field() finds the input inside it).
function utcDateTime(attributes = {}) {
  const zone = node("span", { class: "utc-field-zone", id: uniqueId("utc-zone"), dir: "ltr", text: "UTC" });
  const input = node("input", { ...attributes, type: "datetime-local", "aria-describedby": zone.id });
  return { input, control: node("span", { class: "utc-field" }, [input, zone]) };
}

// A timestamp as its own element. Joined into a sentence with names or references, the trailing "UTC" of an Arabic date
// would be reordered by the bidi algorithm; a <time> is isolated, so it always reads as one unit. Its direction comes
// from its own text (dir="auto"): the Arabic format starts with right-to-left marks ("28‏/11‏/2026، 3:40 م UTC") and
// forcing it left to right would move the day to the far end; the English format resolves left to right.
function timeNode(value, attributes = {}) {
  return node("time", { ...attributes, datetime: value || null, dir: "auto", text: formatTime(value) });
}

// A line of facts (a reference, a person, a time, a state) as separate isolated items with a separator between them.
// One string joined with " | " lets an English reference or name pull its Arabic neighbours to the wrong side.
function metaLine(parts, className = "cell-meta") {
  const items = parts.filter((part) => part !== null && part !== undefined && part !== "" && part !== false);
  const children = [];
  items.forEach((part, index) => {
    // Spaced so the line reads "a | b" when copied, and is named "a | b" by assistive technology: a heading, cell,
    // button or link holding a meta line keeps the same accessible name as the single string it replaced. The flex
    // gap spaces it on screen.
    if (index) children.push(node("span", { class: "meta-separator", text: " | " }));
    children.push(part instanceof Node ? part : node("bdi", { text: part }));
  });
  return node("span", { class: `meta-line ${className}`.trim() }, children);
}

// A label and its value inside a meta line ("Due" + a time), kept together on one line.
function metaPair(label, value) {
  return node("span", { class: "meta-pair" }, [node("span", { text: label }), value instanceof Node ? value : node("bdi", { text: value })]);
}

// Text a person wrote (a title, a name, a file name, a description) set among the interface's own words: its own first
// strong character sets its direction, so an English title ending in "?" keeps its punctuation in the Arabic interface
// and an Arabic one reads right to left in the English interface.
function userText(value, tag = "span", attributes = {}) {
  return node(tag, { ...attributes, "data-user-content": "true", text: value });
}

// A machine value (a path, an address, a hash, a version) that always reads left to right, kept whole inside a cell or a
// sentence of either language: "/api/sources/3/ingest" never shows as "api/sources/3/ingest/".
function ltrText(value, attributes = {}) {
  return node("bdi", { ...attributes, dir: "ltr", text: value });
}

// The same isolation inside plain text (a confirm question, a status line): a name or an address set between the
// first-strong isolate and its closing mark keeps its own order inside a sentence of the other direction.
function isolated(value) {
  return `\u2068${value ?? ""}\u2069`;
}

// A count with its noun in the right form. Arabic has a form for one, for two, for three to ten and for more; English for
// one and for more. The Arabic forms are the catalogue keys and each maps to the English form for the same counts (the
// Arabic "one" is the English "one", every other Arabic form the English "other"), so one table serves both languages.
// forms: { one, two, few, many, other } with {0} for the number; a missing form falls back to other. Further numbers in
// the same sentence ("2 of 3 clients", where the noun follows the 3) are {1}, {2}... from the remaining arguments.
const arabicPlural = new Intl.PluralRules("ar");
function countText(count, forms, ...others) {
  const value = Number(count) || 0;
  const form = forms[arabicPlural.select(value)] ?? forms.other;
  return [value, ...others].reduce((text, number, index) => text.replace(`{${index}}`, (Number(number) || 0).toLocaleString(SOCifyLocale.locale)), SOCifyLocale.text(form));
}
const CASE_FORMS = { one: "قضية واحدة", two: "قضيتان", few: "{0} قضايا", other: "{0} قضية" };
const ALERT_FORMS = { one: "تنبيه واحد", two: "تنبيهان", few: "{0} تنبيهات", other: "{0} تنبيه" };
const LOG_FORMS = { one: "سجل واحد", two: "سجلان", few: "{0} سجلات", many: "{0} سجلًا", other: "{0} سجل" };

// A list the server sends a page at a time (the watchlist, a case's samples). Under it, while more exist, a button
// fetches the next page and appends it; describe(items) may add a line saying how many are shown. After a page arrives,
// focus stays on the button, or moves to the first new row once nothing is left to load.
// first: { items, more }; next(): the next page as { items, more }; render(items): the list element.
function pagedList(render, first, next, label, describe = null) {
  const items = [...first.items];
  let more = Boolean(first.more);
  const holder = node("div", { class: "paged-list" });
  const draw = (added = null) => {
    const settle = holdFocus(holder);
    const summary = describe ? describe(items) : null;
    const loadMore = more ? button(label, async () => {
      const count = items.length;
      const page = await next();
      items.push(...page.items);
      more = Boolean(page.more);
      draw(count);
    }) : null;
    holder.replaceChildren(...[render(items), summary || loadMore ? node("div", { class: "action-row paged-more" }, [summary ? node("p", { class: "cell-meta", role: "status", text: summary }) : null, loadMore]) : null].filter(Boolean));
    settle();
    if (added !== null && !loadMore) {
      const row = holder.querySelectorAll("tbody tr, li")[added];
      if (row) { row.tabIndex = -1; row.focus(); }
    }
  };
  draw();
  return holder;
}

// An analyst's name as a tag with the same height and frame as the status tag; the full name stays in the tooltip.
function personChip(name) {
  const text = name || SOCifyLocale.text("غير مسند");
  return node("span", { class: `badge badge-person${name ? "" : " unassigned"}`, title: text, "data-user-content": name ? "true" : null, text });
}

// "Linked account" with the provider's name isolated, so an English provider name keeps its order in Arabic.
function delegateBadge(provider) {
  return node("span", { class: "delegate-affiliation" }, [node("span", { class: "badge badge-delegate", text: SOCifyLocale.text("حساب مرتبط") }), provider ? node("bdi", { "data-user-content": "true", text: provider }) : null]);
}

// The audit log's vocabulary: every action, resource, result and detail key the server records, and the custody and case
// history events shown on a case. Values are the Arabic labels; English comes from localization.js like every other
// label. tests/unit/test_audit_label_catalog.py scans the server code and fails when an event has no entry here.
const auditLabels = {
  "archive": "الأرشيف",
  "auto_case_actor_invalid": "إنشاء تلقائي متوقف لمنشئ غير مخول",
  "bootstrap": "تهيئة الفريق من الخادم",
  "creator": "المنشئ",
  "email": "البريد الإلكتروني",
  "ingest_keys_withdrawn": "مفاتيح استقبال مسحوبة",
  "intake_follow_up_failed": "تعذرت خطوة بعد استلام التنبيهات",
  "integrations_disabled": "تكاملات تنبيهات موقوفة",
  "invitations_withdrawn": "دعوات مسحوبة",
  "linked": "حساب مرتبط",
  "mfa_unlocked": "إعادة فتح التحقق بالرمز",
  "mfa_key_mismatch": "تعذرت قراءة إعداد المصادقة",
  "invalid_mfa_code": "رمز المصادقة غير صحيح",
  "mfa_reset": "إعادة ضبط المصادقة متعددة العوامل من الخادم",
  "mfa_enabled": "كانت المصادقة متعددة العوامل مفعلة",
  "method": "طريقة التحقق",
  "totp": "رمز التطبيق",
  "recovery_code": "رمز استرداد",
  "paused": "متوقف",
  "retired": "أُنهي",
  "connected": "جاهز للاستيراد",
  "ready": "العنوان مصرح به",
  "not_configured": "غير مهيأ",
  "unsupported": "غير مدعوم",
  "characters_replaced": "محارف استُبدلت",
  "cases_affected": "قضايا متأثرة",
  "controls_removed": "ضوابط أزيلت من الكتالوج",
  "self_approved": "اعتمده صاحب الطلب نفسه",
  "organization": "الفريق",
  "password_reset": "إعادة ضبط كلمة المرور من الخادم",
  "session_user_id": "حساب الجلسة",
  "sessions_ended": "جلسات منتهية",
  "step": "الخطوة",
  "team_invitation": "دعوة فريق",
  "withdraw": "سحب",
  "acknowledge_quick_report": "إقرار استلام التقرير السريع",
  "activate": "تفعيل",
  "admin_reset": "إعادة ضبط من مسؤول الفريق",
  "ai_triage_requested": "طلب فرز ذكي",
  "ai_triage_accepted": "اعتماد نتيجة الفرز الذكي",
  "ai_triage_dismissed": "استبعاد نتيجة الفرز الذكي",
  "ai_triage_applied": "تطبيق الفرز الذكي على القضية",
  "ai_triage_auto_queued": "فرز ذكي تلقائي لدفعة تنبيهات",
  "assign": "إسناد",
  "attach": "إرفاق",
  "auto_case_failed": "تعذر إنشاء قضية تلقائيًا",
  "cancel": "إلغاء",
  "case_from_intake": "قضية من تنبيه وارد",
  "case_linked": "ربط القضايا",
  "claim": "استلام",
  "complete": "إكمال",
  "configure": "ضبط الإعدادات",
  "create": "إنشاء",
  "create_case_connector": "قضية أنشأها موصل",
  "deactivate": "إيقاف الحساب",
  "delete": "حذف",
  "demo_account_switch": "تبديل حساب التجربة",
  "disable": "تعطيل",
  "disabled": "عُطّل",
  "dismiss": "استبعاد",
  "download": "تنزيل",
  "enabled": "فُعّل",
  "enroll_started": "بدء تسجيل المصادقة متعددة العوامل",
  "escalate_quick_report": "تصعيد التقرير السريع",
  "grant": "منح صلاحية",
  "import": "استيراد",
  "ingest": "استقبال السجلات",
  "ingest_retry": "إعادة إرسال السجلات",
  "install": "تثبيت",
  "invite": "دعوة",
  "kev_sync_requested": "طلب مزامنة كتالوج الثغرات",
  "kev_updated": "تحديث كتالوج الثغرات",
  "link": "ربط",
  "link_intake_alert": "ربط تنبيه وارد",
  "login": "تسجيل الدخول",
  "login_throttled": "إبطاء الدخول لكثرة الأخطاء",
  "mfa_locked": "إيقاف التحقق بالرمز بعد رموز خاطئة",
  "logout": "خروج",
  "onboarding_dismissed": "إخفاء قائمة البدء",
  "onboarding_step": "خطوة من قائمة البدء",
  "password_change": "تغيير كلمة المرور",
  "permissions_change": "تغيير الصلاحيات",
  "publish": "نشر",
  "read": "عرض",
  "reauthentication_limited": "تجاوز حد إعادة التحقق",
  "register": "تسجيل حساب",
  "release": "إفراج",
  "resume": "استئناف",
  "retry": "إعادة المحاولة",
  "return": "العودة إلى الفريق الأصلي",
  "leave": "مغادرة فريق العميل",
  "review": "مراجعة",
  "revoke": "سحب",
  "revoke_all": "سحب جميع رموز الحساب",
  "role_change": "تغيير الدور",
  "rotate_key": "تجديد مفتاح المصدر",
  "selection_changed": "تحديد نطاق التحقيق",
  "shift_handoff": "تسليم المناوبة",
  "switch": "العمل لدى عميل",
  "test": "اختبار",
  "update": "تعديل",
  "upload": "رفع",
  "verify": "تحقق",
  "alert_reviewed": "مراجعة تنبيه",
  "capsule_exported": "تصدير حزمة القضية",
  "capsule_imported": "استيراد حزمة قضية",
  "capsule_member_downloaded": "تنزيل عنصر من حزمة القضية",
  "case_claimed": "استلام القضية",
  "case_transition": "تغيير حالة القضية",
  "context_updated": "تعديل سياق القضية",
  "derived_import_activated": "تفعيل استيراد مشتق",
  "derived_import_activation_reason": "سبب تفعيل الاستيراد المشتق",
  "detection": "فحص السجلات",
  "import_batch_access_changed": "تغيير الوصول إلى دفعة السجلات",
  "import_completed": "اكتمال الاستيراد",
  "import_execution_reauthorized": "إعادة تفويض معالجة الاستيراد",
  "indicators_enrichment_requested": "طلب إثراء المؤشرات",
  "intake_alert_attached": "إرفاق تنبيه وارد",
  "intake_entities_skipped": "تخطي كيانات من التنبيه الوارد",
  "log_selected_as_exhibit": "اختيار سجل دليلًا",
  "logs_exported": "تصدير السجلات",
  "member_access_revoked": "سحب وصول عضو",
  "member_assigned": "إسناد عضو",
  "member_responsibilities_handed_off": "تسليم مسؤوليات عضو",
  "observable_enriched_locally": "إثراء محلي لقيمة مرصودة",
  "original_downloaded": "تنزيل الأصل",
  "original_import_received": "استلام الأصل المستورد",
  "procedure_step_updated": "تحديث خطوة الكتيب",
  "quick_dropdown_report_saved": "حفظ التقرير السريع",
  "quick_email_triage_completed": "اكتمال فرز البريد السريع",
  "quick_report_escalated_to_manager": "تصعيد التقرير السريع إلى المدير",
  "quick_report_manager_acknowledged": "إقرار المدير بالتقرير السريع",
  "quick_static_triage_completed": "اكتمال الفحص الساكن السريع",
  "record_added": "إضافة سجل تحقيق",
  "record_responsibility_handed_off": "تسليم مسؤولية سجل",
  "record_updated": "تعديل سجل تحقيق",
  "report_approved": "اعتماد التقرير",
  "report_downloaded": "تنزيل التقرير",
  "report_rendered": "إعداد ملفات التقرير",
  "report_snapshot_created": "إنشاء نسخة التقرير",
  "sample_analysis_queued": "إدراج عينة للتحليل",
  "sample_downloaded": "تنزيل العينة",
  "sample_quarantined": "حجر العينة",
  "shift_handed_off": "تسليم المناوبة",
  "siem_stream_ingested": "استقبال دفق من SIEM",
  "watchlist_retroactive_scan": "فحص رجعي بقائمة المراقبة",
  "workflow_record_updated": "تحديث دورة التحقيق",
  "job_cancel": "إلغاء مهمة معالجة",
  "job_retry": "إعادة مهمة معالجة",
  "case_approved": "اعتماد القضية",
  "case_rejected": "رفض طلب القضية",
  "case_approval_requested": "طلب اعتماد القضية من جديد",
  "self_reviewed": "راجعها منفّذها",
  "pending": "لم تبدأ",
  "in_progress": "جارٍ",
  "completed": "مكتمل",
  "reviewed": "تمت المراجعة",
  "compliance_updated": "تعديل الامتثال التنظيمي",
  "regulatory_gate_recorded": "تسجيل خطوة تنظيمية",
  "containment_requested": "طُلب احتواء",
  "containment_cancelled": "إلغاء طلب الاحتواء",
  "containment_approved": "اعتماد الاحتواء",
  "containment_rejected": "رفض الاحتواء",
  "containment_rollback_requested": "طلب التراجع عن الاحتواء",
  "containment_succeeded": "نجاح الاحتواء",
  "containment_failed": "فشل الاحتواء",
  "containment_rolled_back": "التراجع عن الاحتواء",
  "containment_rolled_back_manually": "تسجيل تراجع يدوي عن الاحتواء",
  "containment_rollback_failed": "فشل التراجع عن الاحتواء",
  "containment_outcome_unknown": "نتيجة الاحتواء غير معروفة",
  "containment_execute_queued": "إرسال الاحتواء للتنفيذ",
  "containment_rollback_queued": "إرسال التراجع للتنفيذ",
  "case_created": "إنشاء القضية",
  "case_updated": "تعديل القضية",
  "note_added": "إضافة ملاحظة",
  "evidence_added": "إضافة دليل",
  "alert_attached": "إرفاق تنبيه",
  "evidence_accessed": "عرض دليل",
  "evidence_downloaded": "تنزيل دليل",
  "import_attached": "إرفاق سجلات مستوردة",
  "technique_annotated": "توثيق تقنية ATT&CK",
  "task_added": "إضافة مهمة",
  "task_updated": "تحديث مهمة",
  "logs_assigned": "إسناد دفعة سجلات",
  "assigned_logs_updated": "تحديث دفعة سجلات مسندة",
  "status_changed": "تغيير الحالة",
  "ai_settings": "إعدادات الفرز الذكي",
  "api_token": "رمز واجهة برمجية",
  "auth": "المصادقة",
  "auth_session": "جلسة دخول",
  "autopsy_case": "قضية",
  "autopsy_procedure": "كتيب استجابة",
  "case": "قضية",
  "case_alert": "تنبيه قضية",
  "case_compliance": "امتثال القضية",
  "case_event": "سجل قضية",
  "case_evidence": "دليل",
  "case_import": "استيراد للقضية",
  "case_note": "ملاحظة قضية",
  "case_task": "مهمة قضية",
  "case_report": "تقرير",
  "case_technique_annotation": "توثيق تقنية",
  "compliance_catalog": "كتالوج امتثال",
  "compliance_settings": "إعدادات الامتثال",
  "containment_action": "إجراء احتواء",
  "containment_connector": "موصل احتواء",
  "display_name": "الاسم الظاهر",
  "enrichment_settings": "إعدادات الإثراء",
  "intake_alert": "تنبيه وارد",
  "intake_integration": "تكامل التنبيهات",
  "investigation": "نطاق التحقيق",
  "kev_catalog": "كتالوج الثغرات المستغلة",
  "local_intelligence": "الاستخبارات المحلية",
  "mfa": "المصادقة متعددة العوامل",
  "mssp_tenant": "عميل الخدمة المدارة",
  "outbox_message": "رسالة صادرة",
  "playbook_pack": "حزمة الكتيبات",
  "report_branding": "هوية التقارير",
  "report_branding_logo": "شعار التقارير",
  "rule": "قاعدة كشف",
  "sigma_rule": "قاعدة Sigma",
  "source": "مصدر السجلات",
  "team": "الفريق",
  "team_logs": "سجلات الفريق",
  "team_role": "دور في الفريق",
  "team_sla_policy": "سياسة مهلة الاستجابة",
  "threat_feed": "موجز استخبارات تهديد",
  "user": "عضو",
  "watchlist": "قائمة المراقبة",
  "watchlist_scan": "فحص القضية مقابل قائمة المراقبة",
  "workspace": "مساحة العمل",
  "yara_pack": "حزمة YARA",
  "success": "نجاح",
  "denied": "ممنوع",
  "failure": "فشل",
  "error": "خطأ",
  "accent": "لون الهوية",
  "accepted": "المقبول",
  "action": "الإجراء",
  "added": "المضاف",
  "alert_id": "التنبيه",
  "alerts": "التنبيهات",
  "alerts_created": "التنبيهات المنشأة",
  "alerts_attached": "التنبيهات الموجودة المرفقة",
  "alerts_triggered": "التنبيهات المطلقة",
  "analysis_id": "التحليل",
  "api_token_id": "رمز الواجهة البرمجية",
  "archive_id": "الأرشيف",
  "assessment": "التقييم",
  "assignee": "المسند إليه",
  "attachments": "المرفقات",
  "attack_ids": "تقنيات ATT&CK",
  "attempt": "المحاولة",
  "auth_mode": "طريقة المصادقة",
  "bytes": "الحجم بالبايت",
  "capsule_id": "حزمة القضية",
  "case_id": "القضية",
  "case_ids": "القضايا",
  "cases": "القضايا المنقولة",
  "catalog": "الكتالوج",
  "checkpoint": "نقطة التحقق",
  "clock_started_at": "بدء العد",
  "cloud_role": "الدور في الحوسبة السحابية",
  "compiler": "المجمّع",
  "connector": "الموصل",
  "containment_action_id": "إجراء الاحتواء",
  "controls": "الضوابط",
  "count": "العدد",
  "created": "المنشأ",
  "credential_configured": "بيانات الاعتماد مهيأة",
  "criticality": "أهمية الأصل",
  "deadlines": "المهل",
  "decision": "القرار",
  "done": "المنجز",
  "dry_run": "محاكاة",
  "edited": "عُدّل",
  "escalated_at": "وقت التصعيد",
  "escalated_by": "صعّده",
  "event_id": "السجل",
  "events": "السجلات",
  "events_scanned": "السجلات المفحوصة",
  "evidence_id": "الدليل",
  "executor": "منفذ الإجراء",
  "expires_in_days": "الصلاحية بالأيام",
  "failures": "الإخفاقات",
  "fields": "الحقول",
  "foreign_workflow": "دورة من فريق آخر",
  "format": "الصيغة",
  "formats": "الصيغ",
  "from": "من",
  "gate": "الخطوة التنظيمية",
  "grant_id": "صلاحية العميل",
  "grants_revoked": "الصلاحيات المسحوبة",
  "grouped": "المجمّع",
  "handoff_to": "سُلّمت إلى",
  "home_user_id": "الحساب الأصلي",
  "intake_alert_id": "التنبيه الوارد",
  "integration_id": "التكامل",
  "internal_domains": "النطاقات الداخلية",
  "is_active": "نشط",
  "item": "العنصر",
  "job_id": "مهمة المعالجة",
  "kind": "النوع",
  "manager_id": "المدير",
  "member": "العضو",
  "members": "الأعضاء",
  "minutes": "الدقائق",
  "mode": "الوضع",
  "model": "النموذج",
  "name": "الاسم",
  "observable_id": "القيمة المرصودة",
  "occurred_at": "وقت الحدوث",
  "origin": "الجهة المنفذة",
  "open_work": "الأعمال المفتوحة",
  "open_cases": "القضايا المفتوحة",
  "open_tasks": "المهام المفتوحة",
  "open_assignments": "إسنادات السجلات المفتوحة",
  "open_corrective": "الإجراءات التصحيحية المفتوحة",
  "open_escalations": "التصعيدات المفتوحة",
  "original_sha256": "بصمة الأصل",
  "original_uploader": "رافع الأصل",
  "outbox_id": "الرسالة الصادرة",
  "override_reason": "سبب الاستثناء",
  "owner": "المالك",
  "pack_version": "إصدار الحزمة",
  "path": "المسار",
  "permissions": "الصلاحيات",
  "policy": "السياسة",
  "policy_sha256": "بصمة السياسة",
  "previous": "السابق",
  "previous_access": "الوصول السابق",
  "previous_severity": "الخطورة السابقة",
  "profile": "سياسة المشاركة",
  "provider_workspace_id": "فريق المزود",
  "providers": "المزودون",
  "values": "القيم",
  "lookups": "الاستعلامات",
  "reactivated": "إعادة التفعيل",
  "reason": "السبب",
  "record_id": "السجل",
  "redacted": "منقح",
  "regulators": "الجهات التنظيمية",
  "rejected": "المرفوض",
  "related_case_id": "القضية المرتبطة",
  "report_id": "التقرير",
  "error_code": "رمز الخطأ",
  "request_sha256": "بصمة الطلب",
  "response_sha256": "بصمة الرد",
  "responsibility": "المسؤولية",
  "restricted": "مقيد",
  "retained_job_id": "المهمة المحتفظ بها",
  "retry_after": "إعادة المحاولة بعد",
  "revision": "الإصدار",
  "risk_score": "درجة الخطر",
  "role": "الدور",
  "rows": "الصفوف",
  "rule_count": "عدد القواعد",
  "run_id": "تشغيل الفرز",
  "sample_id": "العينة",
  "scope": "النطاق",
  "scopes": "نطاقات الرمز",
  "selected_by": "اختاره",
  "session_ended": "انتهت الجلسة",
  "severity": "الخطورة",
  "sha256": "بصمة SHA-256",
  "size": "الحجم",
  "skipped": "المتخطى",
  "source_id": "المصدر",
  "source_reference": "مرجع المصدر",
  "source_version": "إصدار المصدر",
  "status": "الحالة",
  "step_id": "الخطوة",
  "target": "هدف الإجراء",
  "technique_id": "التقنية",
  "template": "القالب",
  "to": "إلى",
  "tokens": "الرموز",
  "triage_left_out": "لم يُدرج لامتلاء القائمة",
  "triage_queued": "أُدرج للفرز الذكي",
  "type": "النوع",
  "urgency": "الإلحاح",
  "user_id": "العضو",
  "value": "القيمة",
  "verdict": "الحكم",
  "version": "الإصدار",
  "client": "فريق العميل",
  "provider": "مزود الخدمة المدارة",
  "local_server_administrator": "مسؤول الخادم",
  "upgrade": "ترقية الخادم",
  "member_deactivated": "تعطيل العضو في فريقه",
  "dismissed": "مستبعد",
  "approved": "معتمد",
  "reauthentication_failed": "إعادة تحقق خاطئة",
  "credential_rejected": "رفض بيانات اعتماد",
  "retire": "إنهاء نهائي",
  "unlink": "فك الربط",
  "overview": "قراءة النظرة العامة",
  "rotate_secret": "تجديد سر التوقيع",
  "state": "الحالة",
  "revoked": "ملغى",
  "expired": "منتهٍ",
  "note": "الملاحظة",
  "previous_note": "الملاحظة السابقة",
  "visibility": "الظهور",
  "previous_visibility": "الظهور السابق",
  "private": "خاص",
  "previous_endpoint_host": "المضيف السابق للمصدر",
  "endpoint_host": "مضيف المصدر",
  "ingest_key_withdrawn": "سُحب مفتاح الاستقبال",
  "pull_access_erased": "حُذف الاعتماد المحفوظ",
  "signing_key_erased": "حُذف سر التوقيع",
  "temporary_replaced": "استُبدلت كلمة المرور المؤقتة",
  "client_withdrawals_cleared": "رُفع منع السحب من العميل"
};

// A recorded key in words. An unknown key (a field added by a newer server) is still never shown as raw snake_case.
function auditLabel(value) {
  const key = String(value ?? "");
  if (Object.prototype.hasOwnProperty.call(auditLabels, key)) return SOCifyLocale.text(auditLabels[key]);
  if (typeof autopsyLabels !== "undefined" && Object.prototype.hasOwnProperty.call(autopsyLabels, key)) return autopsyLabels[key];
  return key.replace(/_/g, " ");
}

function badge(value) {
  return node("span", { class: `badge ${String(value || "").toLowerCase()}`, text: value || "—" });
}

// The page-wide message (app.html). Its two live regions are always in the page, empty until a message arrives, so a
// screen reader has them registered before anything is said: a confirmation goes to the polite status region and leaves
// after a few seconds; an error goes to the assertive region, which is an alert (role="alert") while it holds one, and
// stays until the person closes it or another message replaces it. While a message shows, the workspace keeps room for
// it at its end and the page keeps the same room clear when it scrolls a focused control into view
// (scroll-padding-block-end in socify.css), so it never covers the last content or the control a keyboard user reached.
// The room follows the message's height, which changes as its text wraps on a narrower window.
// Every call names its kind: "success" for a confirmation, "error" for a failure. A confirmation shown as an error would
// stay on screen as a red alert (tests/unit/test_interface_static_rules.py checks every call).
const messageStatus = document.getElementById("global-status");
const messageAlert = document.getElementById("global-alert");
const messageClose = messageBox.querySelector(".global-message-close");
let messageTimer = null;
let messageRefill = null;
let messageReturn = null;
function reserveMessageSpace() {
  if (!document.documentElement.classList.contains("has-global-message")) return;
  document.documentElement.style.setProperty("--global-message-space", `${Math.ceil(messageBox.getBoundingClientRect().height) + 32}px`);
}
if (typeof ResizeObserver === "function") new ResizeObserver(reserveMessageSpace).observe(messageBox);
window.addEventListener("resize", reserveMessageSpace);
function clearMessage() {
  window.clearTimeout(messageTimer);
  window.clearTimeout(messageRefill);
  messageStatus.replaceChildren();
  messageAlert.replaceChildren();
  messageAlert.removeAttribute("role");
  messageBox.className = "global-message";
  messageClose.hidden = true;
  document.documentElement.classList.remove("has-global-message");
}
// A message leaving while its close button has focus first gives focus back to where the person was, so focus never
// drops to the start of the page with the button that held it.
function returnFromMessage() {
  if (messageBox.contains(document.activeElement)) (messageReturn?.isConnected ? messageReturn : workspace).focus();
  messageReturn = null;
}
function showMessage(text, type, { persist = false } = {}) {
  if (type !== "success" && type !== "error") console.error("MESSAGE_TYPE_REQUIRED", String(type));
  const kind = type === "success" ? "success" : "error";
  window.clearTimeout(messageTimer);
  window.clearTimeout(messageRefill);
  const region = kind === "error" ? messageAlert : messageStatus;
  (region === messageAlert ? messageStatus : messageAlert).replaceChildren();
  if (region === messageAlert) messageAlert.setAttribute("role", "alert"); else messageAlert.removeAttribute("role");
  const content = text instanceof Node ? text : displayText(text);
  const active = document.activeElement;
  if (active && active !== document.body && !messageBox.contains(active)) messageReturn = active;
  const fill = () => {
    region.replaceChildren(content);
    messageBox.className = `global-message ${kind}`;
    messageClose.hidden = false;
    document.documentElement.classList.add("has-global-message");
    reserveMessageSpace();
  };
  // The same words again are emptied first and put back a moment later, so they are announced again. A message that
  // replaces or clears this one meanwhile cancels the refill.
  if (region.textContent && region.textContent === (content instanceof Node ? content.textContent : content)) {
    region.replaceChildren();
    messageRefill = window.setTimeout(fill, 120);
  } else fill();
  // Errors and persistent notices (a security notice) stay until closed or replaced; confirmations leave on their own.
  if (!persist && kind !== "error") messageTimer = window.setTimeout(() => { returnFromMessage(); clearMessage(); }, 5500);
}
messageClose.addEventListener("click", () => {
  const back = messageReturn?.isConnected ? messageReturn : workspace;
  messageReturn = null;
  clearMessage();
  back.focus();
});

// One live region for the result counts of lists (app.html): "N results, page X" is announced from the same element
// whatever list was redrawn, instead of from a status line that is replaced with the list and never heard. A download
// in progress says so through it too.
const resultStatus = document.getElementById("result-status");
let resultTimer = null;
let resultPending = null;
function announceResults(text) {
  if (!resultStatus) return;
  window.clearTimeout(resultTimer);
  resultStatus.textContent = "";
  resultPending = text;
  resultTimer = window.setTimeout(() => { resultStatus.textContent = text; resultPending = null; }, 120);
}
// Takes back an announcement that no longer holds (a download that has ended), unless another replaced it meanwhile.
function withdrawAnnouncement(text) {
  if (!resultStatus) return;
  if (resultPending === text) { window.clearTimeout(resultTimer); resultPending = null; }
  if (resultStatus.textContent === text) resultStatus.textContent = "";
}

// Sign in again and come back to the same page; a session ended for inactivity says so on the sign-in page.
function signInAgainURL(idle = false) {
  return `/login?next=${encodeURIComponent(location.pathname + location.search)}${idle ? "&reason=idle" : ""}`;
}

let signingInAgain = false;
function recoverSession({ idle = false } = {}) {
  // Several requests can find the ended session at once; one navigation to sign-in, so none aborts another.
  if (!state.user || !window.SOCifyDrafts?.hasChanges()) {
    if (signingInAgain) return;
    signingInAgain = true;
    window.location.assign(signInAgainURL(idle));
    return;
  }
  const existing = document.getElementById("session-recovery");
  if (existing) { if (!existing.open) existing.showModal(); return; }
  const principal = { id: state.user.id, workspace_id: state.user.workspace_id };
  const previous = document.activeElement;
  const errors = node("p", { role: "alert", class: "notice", hidden: true });
  const login = node("a", { href: "/login", target: "_blank", rel: "noopener", class: "button primary", text: SOCifyLocale.text("تسجيل الدخول") });
  const dialog = node("dialog", { id: "session-recovery", class: "autopsy-modal", "aria-label": SOCifyLocale.text("تجديد الجلسة") });
  const resume = button(SOCifyLocale.text("متابعة العمل"), async () => {
    resume.disabled = true;
    errors.hidden = true;
    try {
      const current = await fetch("/api/auth/me", { credentials: "same-origin", headers: { Accept: "application/json" } });
      if (!current.ok) { await current.text(); throw new Error(SOCifyLocale.text("سجّل الدخول أولًا ثم تابع العمل.")); }
      const identity = await current.json();
      if (identity.user.id !== principal.id || identity.user.workspace_id !== principal.workspace_id) throw new Error(SOCifyLocale.text("سجّل الدخول بالحساب نفسه لمتابعة هذه المسودة."));
      const token = identity.csrf_token;
      if (typeof token !== "string" || !token) throw new Error(SOCifyLocale.text("تعذر تجديد الجلسة. أعد المحاولة."));
      state.csrf = token;
      state.permissions = new Set(identity.permissions);
      state.user = identity.user;
      dialog.close();
      // Background checks that stopped when the session ended (the notification count) start again.
      document.dispatchEvent(new CustomEvent("socify:session-renewed"));
    } catch (error) {
      errors.textContent = error instanceof TypeError ? SOCifyLocale.text("تعذر الاتصال. أعد المحاولة.") : error.message;
      errors.hidden = false;
    } finally { resume.disabled = false; }
  });
  dialog.append(node("h2", { text: SOCifyLocale.text("تجديد الجلسة") }), node("p", { text: SOCifyLocale.text("مسودتك باقية هنا. سجّل الدخول في النافذة الجديدة ثم تابع العمل.") }), node("div", { class: "action-row" }, [login, resume, button(SOCifyLocale.text("إغلاق"), () => dialog.close())]), errors);
  dialog.addEventListener("close", () => { dialog.remove(); if (previous?.isConnected) previous.focus(); });
  document.body.append(dialog);
  dialog.showModal();
}

// A request the browser drops because this page is being left is not a failure to show or log: the next page loads.
// The page counts as leaving on "pagehide", or on "beforeunload" when nothing (an unsaved-changes prompt, drafts.js)
// held the navigation back; that listener is added after load, so it runs after every other beforeunload listener.
// A request that fails meanwhile waits on pageLeaving, which settles only once the page turns out to stay: a download
// link fires beforeunload without leaving, and a navigation can be stopped. A page that really leaves never settles
// it, so its dropped requests are never reported, and a page that stays still reports a real failure, never swallows
// it. There is no time limit: a slow server must not turn the next page's wait into an error on this one.
let pageLeaving = null;
let pageStayed = () => {};
function pageLeft() {
  if (!pageLeaving) pageLeaving = new Promise((resolve) => { pageStayed = resolve; });
}
function pageStays() {
  if (!pageLeaving) return;
  pageLeaving = null;
  pageStayed();
}
window.addEventListener("load", () => window.addEventListener("beforeunload", (event) => { if (!event.defaultPrevented) pageLeft(); }));
window.addEventListener("pagehide", pageLeft);
window.addEventListener("pageshow", pageStays);
// The person using the page again (after a download, or after stopping a navigation) shows that it stayed.
for (const type of ["pointerdown", "keydown"]) window.addEventListener(type, pageStays, true);

// A session the account policy holds (a temporary password set by the server operator, or MFA the server requires of a
// manager) reaches only the profile page, where both are settled (socify.account_policy). Every page leads there, and so
// does a request refused for it, instead of showing its refusal; on the profile page the refusals of the shell's own
// requests (counts, menus) stay quiet, since the page itself says what to do.
const RESTRICTION_CODES = new Set(["PASSWORD_CHANGE_REQUIRED", "MFA_ENROLMENT_REQUIRED"]);
let leavingForProfile = false;
function toProfileStep() {
  if (location.pathname === "/profile" || leavingForProfile) return;
  leavingForProfile = true;
  window.location.assign("/profile");
}

// The error a refused request throws: the message in the interface language (the code's catalogue sentence, else the
// server's own message), with the code, status and details a caller can act on. A refusal for a held session leads to
// the profile page.
function requestError(response, payload) {
  const renewalRequired = ["CSRF_FAILED", "CSRF_VALIDATION_FAILED"].includes(payload?.error?.code);
  // A session ended after too many failed password checks must sign in again, like an expired one.
  if (renewalRequired || payload?.error?.details?.session_ended === true) recoverSession();
  const error = new Error(renewalRequired ? SOCifyLocale.text("تحتاج الجلسة إلى تجديد. سجّل الدخول ثم أعد محاولة الحفظ.") : SOCifyLocale.error(payload?.error?.code, payload?.error?.message) || SOCifyLocale.template`تعذر إكمال الطلب (${response.status})`);
  error.code = payload?.error?.code;
  error.status = response.status;
  error.details = payload?.error?.details;
  if (response.status === 403 && RESTRICTION_CODES.has(error.code)) {
    error.restricted = true;
    state.restriction = error.details?.restriction || state.restriction || "password_change";
    toProfileStep();
  }
  return error;
}

async function api(path, options = {}) {
  // Status polling passes background: true. The server still checks the session, but polling does not keep it alive.
  const { background = false, ...request } = options;
  const config = { credentials: "same-origin", ...request, headers: { Accept: "application/json", "X-SOCify-Language": SOCifyLocale.language, ...(background ? { "X-SOCify-Activity": "background" } : {}), ...(request.headers || {}) } };
  if (config.body && !(config.body instanceof FormData) && typeof config.body !== "string") {
    config.headers["Content-Type"] = "application/json";
    config.body = JSON.stringify(config.body);
  }
  if (config.method && !["GET", "HEAD"].includes(config.method.toUpperCase())) config.headers["X-CSRFToken"] = state.csrf;
  // A request, or its answer while it is being read, cut off: reported once the page turns out to stay (pageLeaving).
  const dropped = async (error, message) => {
    if (error.name === "AbortError") throw error;
    while (pageLeaving) await pageLeaving;
    throw new Error(SOCifyLocale.text(message));
  };
  let response;
  try { response = await fetch(path, config); }
  catch (error) { await dropped(error, "تعذر الاتصال. أعد المحاولة."); }
  if (response.status === 401) {
    const ended = await response.json().catch(() => null);
    recoverSession({ idle: ended?.error?.details?.reason === "idle" });
    const error = new Error(SOCifyLocale.text("انتهت الجلسة"));
    error.status = 401;
    throw error;
  }
  if (!background) window.SOCifySessionIdle?.activity();
  let payload = null;
  if (response.status !== 204) {
    const contentType = response.headers.get("content-type") || "";
    if (response.ok && !contentType.includes("json")) throw new Error(SOCifyLocale.text("تعذر قراءة الرد. أعد المحاولة."));
    try { payload = contentType.includes("json") ? await response.json() : await response.text(); }
    catch (error) { await dropped(error, "تعذر قراءة الرد. أعد المحاولة."); }
  }
  if (!response.ok) throw requestError(response, payload);
  return payload;
}

// Downloads (case capsules and their files, original imports, log exports, report files, quarantined samples, evidence
// content and the case report) pass the ingress, which sends at most four at once and answers the next one 429
// TOO_MANY_DOWNLOADS with Retry-After (deploy/nginx.conf; the same paths). Followed as a plain link, that answer would
// replace the page with its JSON, or be saved as the file; so a plain click on such a link fetches the file here. A
// refusal reads as a message in the interface language with how long to wait, and the file is saved under the name the
// server gave it. A link opened in a new tab or window (a modified click) is left to the browser.
const DOWNLOAD_PATH = /^\/api\/(?:cases\/\d+\/(?:capsule|capsules\/\d+\/file\/.+|imports\/\d+\/original|logs\/export|reports\/\d+\/files\/[^/]+|samples\/\d+\/download)|incidents\/\d+\/(?:evidence\/\d+\/content|report))$/;
function downloadName(disposition) {
  const encoded = /filename\*=UTF-8''([^;]+)/i.exec(disposition || "");
  if (encoded) {
    try { return decodeURIComponent(encoded[1]); } catch (_) { /* The quoted ASCII name stands in. */ }
  }
  return /filename="([^"]+)"/i.exec(disposition || "")?.[1] || "download";
}
async function downloadFile(target) {
  let response;
  try { response = await fetch(target, { credentials: "same-origin", headers: { "X-SOCify-Language": SOCifyLocale.language } }); }
  catch (error) {
    if (error.name === "AbortError") throw error;
    throw new Error(SOCifyLocale.text("تعذر الاتصال. أعد المحاولة."));
  }
  if (response.status === 401) {
    await response.text().catch(() => "");
    recoverSession();
    const error = new Error(SOCifyLocale.text("انتهت الجلسة"));
    error.status = 401;
    throw error;
  }
  window.SOCifySessionIdle?.activity();
  if (!response.ok) {
    const payload = (response.headers.get("content-type") || "").includes("json") ? await response.json().catch(() => null) : null;
    const error = requestError(response, payload);
    const wait = Number(response.headers.get("Retry-After"));
    if (Number.isSafeInteger(wait) && wait > 0 && !error.details?.retry_after) error.details = { ...(error.details || {}), retry_after: wait };
    throw error;
  }
  const address = URL.createObjectURL(await response.blob());
  const save = node("a", { href: address, download: downloadName(response.headers.get("content-disposition")), hidden: true });
  document.body.append(save);
  save.click();
  save.remove();
  window.setTimeout(() => URL.revokeObjectURL(address), 60000);
}
document.addEventListener("click", (event) => {
  const link = event.target instanceof Element ? event.target.closest("a[href]") : null;
  if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || link.target === "_blank" || link.hasAttribute("download")) return;
  const target = new URL(link.href, location.href);
  if (target.origin !== location.origin || !["http:", "https:"].includes(target.protocol) || !DOWNLOAD_PATH.test(target.pathname)) return;
  event.preventDefault();
  // The file is fetched and held whole before the browser's own download bar can show it, so until then the page says
  // the download is being prepared: beside the link, and once through the polite live region (again on a second click,
  // which starts nothing: one fetch per link at a time). Both go when the file is handed over or refused.
  const preparing = SOCifyLocale.text("جارٍ تجهيز التنزيل…");
  if (link.getAttribute("aria-busy") === "true") { announceResults(preparing); return; }
  link.setAttribute("aria-busy", "true");
  const note = node("span", { class: "download-progress", "aria-hidden": "true", text: preparing });
  link.after(note);
  announceResults(preparing);
  downloadFile(target).catch(handleError).finally(() => {
    link.removeAttribute("aria-busy");
    note.remove();
    withdrawAnnouncement(preparing);
  });
});

// The sidebar links scroll on a short screen. While links remain below, the list carries .has-more and fades at its
// lower edge (socify.css): a link half in view then reads as "more below", never as a link sliced by the footer.
function trackNavigationOverflow() {
  const nav = document.getElementById("primary-nav");
  if (!nav) return;
  const update = () => nav.classList.toggle("has-more", nav.scrollTop + nav.clientHeight < nav.scrollHeight - 2);
  nav.addEventListener("scroll", update, { passive: true });
  if (window.ResizeObserver) new ResizeObserver(update).observe(nav);
  new MutationObserver(update).observe(nav, { subtree: true, childList: true, attributes: true, attributeFilter: ["hidden"] });
  update();
}

function setHeading(section) {
  const [title] = titles[section] || titles.dashboard;
  document.getElementById("section-title").textContent = title;
  document.title = `${title} | SOCify`;
  document.querySelectorAll("#primary-nav a").forEach((link) => {
    const active = link.dataset.section === section || (section === "case" && link.dataset.section === "cases");
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  });
}

// A page redrawn in place (a pager, a search, a filter, a row action) replaces the control that had focus. begin()
// notes what it was; finish() puts focus back on the same control in the new page (the same id, field name, or label in
// the same place), or on the page's heading when it is gone, so keyboard and screen-reader users are not dropped at the
// top of the document. A first load (nothing in the workspace had focus) moves nothing.
// A part of a page redrawn on its own (a pager or a row action inside one panel) passes that part as the scope: focus
// comes back inside it (the same control, else the row it was in, else the same pager's other button), else on the
// panel's heading, never on the page's start.
let workspaceFocus = null;
function rememberFocus(scope = workspace) {
  const active = document.activeElement;
  if (!active || active === document.body || active === scope || !scope.contains(active)) return null;
  return { id: active.id || null, name: active.getAttribute("name"), tag: active.tagName.toLowerCase(), label: (active.getAttribute("aria-label") || active.textContent || "").trim(), paging: Boolean(active.closest(".pagination")), row: active.closest("tr[id], li[id]")?.id || null };
}
function restoreFocus(memory, scope = workspace) {
  const usable = (element) => element && scope.contains(element) && !element.disabled && element.getClientRects().length > 0;
  const row = memory.row ? document.getElementById(memory.row) : null;
  const candidates = [
    memory.id ? document.getElementById(memory.id) : null,
    memory.name ? [...scope.querySelectorAll(`${memory.tag}[name]`)].find((element) => element.getAttribute("name") === memory.name) : null,
    memory.label ? [...scope.querySelectorAll(memory.tag)].find((element) => (element.getAttribute("aria-label") || element.textContent || "").trim() === memory.label && Boolean(element.closest(".pagination")) === memory.paging) : null,
    row?.hasAttribute("tabindex") ? row : null,
    memory.paging ? [...scope.querySelectorAll(".pagination :is(a[href], button)")].find(usable) : null,
  ];
  const target = candidates.find(usable);
  if (target) { target.focus(); return; }
  const heading = scope === workspace ? workspace.querySelector("h1") : scope.closest(".panel, section")?.querySelector("h2, h3") || scope.querySelector("h2, h3");
  if (heading) { heading.tabIndex = -1; heading.focus(); } else if (scope === workspace) workspace.focus(); else { scope.tabIndex = -1; scope.focus(); }
}

// A part of a page redrawn in place (a panel after a row action, a pager, a poll, a form put into a slot) keeps the
// keyboard where it was. holdFocus(scope) notes the focused control inside scope before the redraw and returns the
// function to call after it: focus goes back to the same control in the new content (restoreFocus matches the id, the
// name, then the label, so a row action named with its row finds its own row), else to the panel's heading. It moves
// nothing when focus was elsewhere or is still on a control in the page. A redraw that replaced scope itself passes the
// new element.
function holdFocus(scope) {
  const memory = rememberFocus(scope);
  return (target = scope) => {
    const active = document.activeElement;
    if (memory && target?.isConnected && (!active || active === document.body || !active.isConnected)) restoreFocus(memory, target);
  };
}

function begin(section) {
  setHeading(section);
  workspaceFocus = rememberFocus() || workspaceFocus;
  workspace.setAttribute("aria-busy", "true");
  workspace.replaceChildren(node("div", { class: "loading" }, [node("span"), node("p", { text: SOCifyLocale.text("جارٍ التحميل…") })]));
}

function finish(content) {
  workspace.replaceChildren(content);
  workspace.setAttribute("aria-busy", "false");
  const memory = workspaceFocus;
  workspaceFocus = null;
  const active = document.activeElement;
  if (memory && (!active || active === document.body || !active.isConnected)) restoreFocus(memory);
  document.dispatchEvent(new CustomEvent("socify:workspace-ready"));
}

// Callers pass a page description as the second argument; the header shows only the title and actions. The title is the
// page's one <h1>: the narrow-screen top bar repeats it visually only (aria-hidden), so it is never announced twice. It
// takes focus from script only (tabindex -1), when a redraw removed the control that had it. A title a person wrote (a
// case's name) passes userContent: its own first strong character sets its direction, so "Phishing at HQ?" keeps its
// "?" at its end in the Arabic interface, as the list the person came from shows it.
function pageHead(title, _description, actions = [], { userContent = false } = {}) {
  return node("div", { class: "workspace-head" }, [node("div", {}, [node("h1", { text: title, tabindex: "-1", "data-user-content": userContent ? "true" : null })]), node("div", { class: "action-row" }, actions)]);
}

function emptyState(title, description, actions = []) {
  return node("div", { class: "empty" }, [node("strong", { text: title }), ...(description ? [node("p", { text: description })] : []), node("div", { class: "action-row" }, actions)]);
}

// An unbroken run this long is a hash, URL or key rather than a word: only such a cell may break inside a run.
const LONG_TOKEN = /\S{24,}/;

// A table wider or taller than its frame scrolls inside it, and only then is the frame a keyboard stop: a named region a
// keyboard user can scroll with the arrow keys. A table that fits (and a table laid out as cards on a phone) is no extra,
// empty stop. The frame is checked whenever it or its table changes size. Its name is its table's caption; else the
// title of the panel it sits in when it is that panel's only table; else the name it was given (its first column's
// header), so two tables in one panel never share a name.
const scrollFrames = typeof ResizeObserver === "function" ? new ResizeObserver((entries) => {
  for (const entry of entries) {
    const frame = entry.target.closest("[data-scroll-frame]");
    if (frame) syncScrollFrame(frame);
  }
}) : null;
function scrollFrameName(frame) {
  const caption = frame.querySelector("table")?.caption?.textContent.trim();
  if (caption) return SOCifyLocale.template`جدول: ${caption}`;
  const holder = frame.closest(".panel, section");
  const title = holder?.querySelector("h2, h3")?.textContent.trim();
  return title && holder.querySelectorAll("[data-scroll-frame]").length === 1 ? SOCifyLocale.template`جدول: ${title}` : frame.dataset.scrollFrame;
}
function syncScrollFrame(frame) {
  const scrolls = frame.scrollWidth > frame.clientWidth + 1 || frame.scrollHeight > frame.clientHeight + 1;
  if (!scrolls) {
    for (const attribute of ["tabindex", "role", "aria-label"]) frame.removeAttribute(attribute);
    return;
  }
  frame.setAttribute("tabindex", "0");
  frame.setAttribute("role", "region");
  frame.setAttribute("aria-label", scrollFrameName(frame));
}
function scrollFrame(frame, label) {
  frame.dataset.scrollFrame = label;
  if (scrollFrames) {
    scrollFrames.observe(frame);
    if (frame.firstElementChild) scrollFrames.observe(frame.firstElementChild);
  } else {
    // Without ResizeObserver the frame stays a stop, as before: a keyboard user can always reach a table that scrolls.
    frame.setAttribute("tabindex", "0");
    frame.setAttribute("role", "region");
    frame.setAttribute("aria-label", label);
  }
  return frame;
}

function table(columns, rows) {
  const head = node("thead", {}, node("tr", {}, columns.map((column) => node("th", { text: column.label, scope: "col", class: rows.some((row) => typeof (typeof column.value === "string" ? row[column.value] : undefined) === "number") ? "numeric-cell" : "" }))));
  const body = node("tbody");
  rows.forEach((row) => {
    body.append(node("tr", {}, columns.map((column) => {
      const value = typeof column.value === "function" ? column.value(row) : row[column.value];
      const text = value instanceof Node ? value.textContent : value == null ? "" : String(value);
      const style = [typeof value === "number" ? "numeric-cell" : "", LONG_TOKEN.test(text) ? "token-cell" : ""].filter(Boolean).join(" ");
      // A plain string may be text a person wrote (a task title, an alert's reason): its own first strong character sets
      // its direction, so "Review firewall logs." keeps its full stop at its end in the Arabic interface. A number reads
      // as it is.
      const content = value instanceof Node ? value : value == null || value === "" ? "—" : typeof value === "number" ? String(value) : node("bdi", { dir: "auto", text: value });
      return node("td", { class: style }, content);
    })));
  });
  return scrollFrame(node("div", { class: "table-wrap" }, node("table", {}, [head, body])), SOCifyLocale.template`جدول: ${columns[0]?.label || ""}`);
}

// A translated sentence whose {0}, {1} placeholders take nodes: a product, team or provider name goes in as its own
// isolate, so a Latin name keeps its place in an Arabic sentence and the sentence stays one catalogue entry.
function sentenceNodes(sentence, values) {
  return sentence.split(/(\{\d+\})/).filter(Boolean).map((part) => {
    const slot = /^\{(\d+)\}$/.exec(part);
    return slot ? values[Number(slot[1])] : part;
  });
}

// A label given as text, or as a node such as a meta line of separately isolated parts.
function labelled(attributes, label) {
  return label instanceof Node ? [attributes, label] : [{ ...attributes, text: label }, []];
}

function panel(title, content, wide = false, extra = null) {
  return node("section", { class: `panel${wide ? " wide" : ""}` }, [node("header", { class: "panel-head" }, [node("h2", ...labelled({}, title)), extra]), content]);
}

function stackedTable(columns, rows) {
  const content = table(columns, rows);
  content.classList.add("assignment-table");
  content.querySelector("table").setAttribute("role", "table");
  content.querySelectorAll("thead,tbody").forEach(group => group.setAttribute("role", "rowgroup"));
  content.querySelectorAll("tr").forEach(row => row.setAttribute("role", "row"));
  content.querySelectorAll("th").forEach(cell => cell.setAttribute("role", "columnheader"));
  content.querySelectorAll("tbody tr").forEach(row => [...row.cells].forEach((cell, index) => { cell.setAttribute("role", "cell"); cell.prepend(node("span", { class: "assignment-cell-label", "aria-hidden": "true", text: columns[index].label })); }));
  return content;
}

// A table that becomes one card per row on a narrow screen (.card-table in socify.css): every cell carries its column's
// label, the column marked card: "lead" opens the card across its width and the one marked card: "action" closes it.
// The table roles stay explicit, since a table laid out as a grid loses its semantics in some browsers.
function cardTable(columns, rows, name = "") {
  const content = table(columns, rows);
  content.classList.add("card-table", ...name.split(/\s+/).filter(Boolean));
  content.querySelector("table").setAttribute("role", "table");
  content.querySelectorAll("thead,tbody").forEach((group) => group.setAttribute("role", "rowgroup"));
  content.querySelectorAll("tr").forEach((row) => row.setAttribute("role", "row"));
  content.querySelectorAll("th").forEach((cell) => cell.setAttribute("role", "columnheader"));
  content.querySelectorAll("tbody tr").forEach((row) => [...row.cells].forEach((cell, index) => {
    cell.setAttribute("role", "cell");
    cell.dataset.label = columns[index].label;
    if (columns[index].card) cell.classList.add(`card-${columns[index].card}`);
  }));
  return content;
}

function metric(label, value, style = "", detail = SOCifyLocale.text("من قاعدة البيانات")) {
  return node("article", { class: `metric ${style}` }, [node("span", { text: label }), node("strong", { text: Number(value || 0).toLocaleString(SOCifyLocale.locale) }), node("small", { text: detail })]);
}

// Every action button runs one action at a time: a second click while the first is still running is ignored, and a
// failure the action did not handle itself (a thrown error or a rejected promise) is shown instead of being lost.
function button(label, handler, style = "ghost") {
  const element = node("button", ...labelled({ type: "button", class: `button ${style}` }, label));
  if (handler) element.addEventListener("click", (event) => {
    if (element.getAttribute("aria-busy") === "true") return;
    let result;
    try { result = handler(event); } catch (error) { handleError(error); return; }
    if (!result || typeof result.then !== "function") return;
    element.setAttribute("aria-busy", "true");
    Promise.resolve(result).catch(handleError).finally(() => element.removeAttribute("aria-busy"));
  });
  return element;
}

// The same rule for a hand-built form: its submit buttons are disabled until the handler settles, a second submission
// meanwhile is ignored, and a failure the handler did not catch is shown.
function onSubmit(form, handler) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (form.getAttribute("aria-busy") === "true") return;
    const controls = [...form.querySelectorAll('button[type="submit"], button:not([type])')].filter((control) => !control.disabled);
    // Disabling the pressed button drops the keyboard to the page before any redraw can note where it was. Once the
    // save is over, focus goes back to that button, or, when a redraw replaced the form, to its counterpart (else the
    // heading) in the nearest part of the page that is still shown.
    const memory = rememberFocus(form);
    const ancestors = [];
    for (let element = form; element && element !== document.body; element = element.parentElement) ancestors.push(element);
    form.setAttribute("aria-busy", "true");
    controls.forEach((control) => { control.disabled = true; });
    try { await handler(event); }
    catch (error) { handleError(error); }
    finally {
      form.removeAttribute("aria-busy");
      controls.forEach((control) => { control.disabled = false; });
      const active = document.activeElement;
      const scope = memory && (!active || active === document.body || !active.isConnected) ? ancestors.find((element) => element.isConnected) : null;
      if (scope) restoreFocus(memory, scope);
    }
  });
}

function linkedButton(label, href, style = "ghost") {
  return node("a", ...labelled({ class: `button ${style}`, href }, label));
}

function field(label, control, wide = false) {
  const caption = node("span", ...labelled({ id: uniqueId("field-label") }, label));
  const input = control.matches?.("input,select,textarea") ? control : control.querySelector?.("input,select,textarea");
  if (input && !input.hasAttribute("aria-label") && !input.hasAttribute("aria-labelledby")) input.setAttribute("aria-labelledby", caption.id);
  // A checkbox or radio reads as one line: the box first, then its label.
  if (control === input && ["checkbox", "radio"].includes(input.type)) return node("label", { class: `check-field${wide ? " span-2" : ""}` }, [control, caption]);
  return node("label", { class: wide ? "span-2" : "" }, [caption, control]);
}

function permission(name) {
  return state.permissions.has("*") || state.permissions.has(name);
}

const OPERATION_FORMS = { one: "عملية واحدة", two: "عمليتان", few: "{0} عمليات", other: "{0} عملية" };
async function renderAudit() {
  begin("audit");
  const t = SOCifyLocale.text;
  const url = new URL(location.href);
  const applied = Object.fromEntries(["q", "action", "resource", "result"].map(key => [key, url.searchParams.get(key) || ""]));
  const requestedPage = Number(url.searchParams.get("page") || 1);
  const page = Number.isSafeInteger(requestedPage) && requestedPage > 0 && requestedPage <= 1000000 ? requestedPage : 1;
  const params = new URLSearchParams({...applied, page, page_size:25});
  const data = await api(`/api/audit?${params}`);
  const label = auditLabel;
  // Enumerated values (a decision, a state, who initiated) read as words; booleans as yes/no; times in UTC; anything
  // else is the recorded value itself, isolated.
  const enumerated = new Set(["decision","result","status","state","origin","verdict","role","responsibility","severity","kind","mode","action","gate","from","to","previous","method"]);
  const reportValueKeys = new Set(["template","language","profile","regulator","step"]);
  const detailValue = (value, key = "") => {
    if (Array.isArray(value)) return value.length ? node("ul", {}, value.map(item => node("li", {}, detailValue(item,key)))) : node("span", {text:"—"});
    if (value && typeof value === "object") return node("dl", {}, Object.entries(value).flatMap(([name, item]) => [node("dt", {text:label(name)}),node("dd", {}, detailValue(item,name))]));
    if (typeof value === "boolean") return node("span", {text:value ? t("نعم") : t("لا")});
    if (typeof value === "string" && /_at$/.test(key) && Number.isFinite(Date.parse(value))) return timeNode(value);
    // Report templates, languages, sharing profiles, regulators and regulatory steps: the same words as the case
    // activity and custody views (autopsy_reports.js).
    const worded = typeof value === "string" && reportValueKeys.has(key) && typeof autopsyReportValue === "function" ? autopsyReportValue(key, value) : null;
    if (worded) return node("span", {text:worded});
    // A case member's responsibility: the same words as the case's members panel (autopsy.js).
    if (typeof value === "string" && key === "responsibility" && typeof caseResponsibilityLabel === "function") return node("span", {text:caseResponsibilityLabel(value)});
    if (typeof value === "string" && enumerated.has(key) && /^[a-z][a-z0-9_]*$/.test(value)) return node("span", {text:label(value)});
    return node("bdi", {text:String(value ?? "—")});
  };
  const navigate = async (filters, nextPage = 1) => {
    const next = new URL(location.href);
    for (const key of ["q", "action", "resource", "result"]) {
      if (filters[key]) next.searchParams.set(key, filters[key]); else next.searchParams.delete(key);
    }
    if (nextPage > 1) next.searchParams.set("page", nextPage); else next.searchParams.delete("page");
    history.replaceState(null, "", next.pathname + next.search + next.hash);
    try { await renderAudit(); } catch (error) { handleError(error); }
  };
  const query = node("input", {name:"q",type:"search",maxlength:200,value:applied.q});
  const controls = {};
  for (const [key, facet] of [["action","actions"],["resource","resources"],["result","results"]]) {
    const values = [...new Set([...(data.filters?.[facet] || []), ...(applied[key] ? [applied[key]] : [])])];
    controls[key] = node("select", {name:key}, [node("option", {value:"",text:t("الكل")}), ...values.map(value => node("option", {value,selected:value === applied[key],text:label(value)}))]);
  }
  const filters = node("form", {class:"filter-row", "aria-label":t("بحث سجل التدقيق")}, [field(t("بحث"),query),field(t("العملية"),controls.action),field(t("المورد"),controls.resource),field(t("النتيجة"),controls.result),node("button", {type:"submit",class:"button ghost",text:t("بحث")}),button(t("مسح المرشحات"), () => navigate({}))]);
  filters.addEventListener("submit", event => { event.preventDefault(); navigate({q:query.value.trim(),action:controls.action.value,resource:controls.resource.value,result:controls.result.value}); });
  const columns = [
    {label:t("الوقت"),value:row => timeNode(row.created_at)},
    {label:t("الفاعل"),value:row => row.actor_name ? node("span", {"data-user-content":"true",text:row.actor_name}) : t("النظام")},
    {label:t("العملية"),value:row => label(row.action)},
    {label:t("المورد"),value:row => node("div", {class:"cell-title"}, [node("strong", {text:row.resource_title || label(row.resource_type)}),node("bdi", {dir:"ltr",class:"cell-meta",text:row.resource_reference || (row.resource_id ? `#${row.resource_id}` : "—")})])},
    {label:t("النتيجة"),value:row => node("span", {class:`badge ${String(row.result).replace(/[^a-z_]/g, "")}`,text:label(row.result)})},
    {label:t("التفاصيل"),value:row => node("details", {class:"audit-entry-details"}, [autopsyRowAction(node("summary", {text:t("تفاصيل العملية")}), `${label(row.action)} ${formatTime(row.created_at)}`),node("dl", {}, [node("dt", {text:t("معرف التتبع")}),node("dd", {}, node("bdi", {text:row.correlation_id}))]),...(row.details && typeof row.details === "object" && Object.keys(row.details).length ? [detailValue(row.details)] : [])])}
  ];
  const operations = countText(data.total, OPERATION_FORMS);
  const pages = node("div", {class:"action-row pagination"}, node("p", {}, metaLine([operations, SOCifyLocale.template`الصفحة ${page}`], "")));
  if (page > 1) pages.append(button(t("السابق"), () => navigate(applied,page - 1)));
  if (page * data.page_size < data.total) pages.append(button(t("التالي"), () => navigate(applied,page + 1)));
  const root = node("div", {class:"audit-view"}, [pageHead(t("التدقيق"),null),filters,panel(t("النشاط"),data.items.length ? table(columns,data.items) : emptyState(t("لا توجد نتائج"),null),true),pages]);
  finish(root);
  announceResults(SOCifyLocale.template`${operations}، الصفحة ${page}`);
}

// Wrong codes in a row lock a member's code step (the server's MFA_LOCKED). An administrator reopens it here, keeping the
// member's MFA: the dialog names the member, asks why (kept in the audit log) and asks for the administrator's own
// password. On success the page is drawn again with focus on that member's row and a confirmation; a refusal stays in
// the dialog, with focus on the field to correct.
function adminUnlockMfa(row) {
  const t = SOCifyLocale.text;
  // The reason's length is checked below, not by the browser: its refusal then reads in the interface language, in the
  // dialog, with focus on the reason.
  const reason = node("textarea", { name: "reason", required: true, maxlength: 1000, rows: 3 });
  const password = node("input", { type: "password", name: "current_password", required: true, maxlength: 128, autocomplete: "current-password" });
  const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
  const submit = node("button", { type: "submit", class: "button primary", text: t("أعد فتح التحقق بالرمز") });
  const form = node("form", { class: "form-grid", "aria-label": t("أعد فتح التحقق بالرمز") }, [
    node("p", { class: "span-2", text: t("يعود الحساب إلى طلب رمز التحقق عند الدخول وتبقى مصادقته متعددة العوامل كما هي. تحقق من صاحب الحساب أولًا: قد تكون الرموز الخاطئة محاولة من شخص يعرف كلمة مروره.") }),
    field(t("سبب إعادة الفتح (من 10 إلى 1000 محرف)"), reason, true),
    field(t("كلمة مرورك للتأكيد"), password, true),
    errors,
    node("div", { class: "action-row span-2" }, submit),
  ]);
  // The member's name is their own text: an isolate of its own direction inside the sentence, so "Sara A. (L2)" keeps its
  // bracket at its end in Arabic.
  const named = (sentence) => node("span", {}, sentenceNodes(sentence, [userText(row.name, "bdi")]));
  const dialog = autopsyModal(named(SOCifyLocale.text("إعادة فتح التحقق بالرمز لحساب {0}")), form);
  onSubmit(form, async () => {
    errors.hidden = true;
    // Counted as the server counts it: characters, after the surrounding spaces are removed.
    const length = [...reason.value.trim()].length;
    if (length < 10 || length > 1000) {
      errors.textContent = t("يلزم سبب واضح من 10 إلى 1000 محرف لإعادة فتح التحقق بالرمز");
      errors.hidden = false;
      reason.focus();
      return;
    }
    try {
      await api(`/api/admin/users/${row.id}/mfa/unlock`, { method: "POST", body: { reason: reason.value.trim(), current_password: password.value } });
    } catch (error) {
      password.value = "";
      errors.textContent = error.message;
      errors.hidden = false;
      (error.code === "UNLOCK_REASON_REQUIRED" ? reason : password).focus();
      return;
    }
    password.value = "";
    dialog.close();
    await renderAdmin();
    const member = document.getElementById(`admin-user-${row.id}`);
    if (member) member.focus();
    showMessage(named(SOCifyLocale.text("أُعيد فتح التحقق بالرمز لحساب {0}")), "success");
  });
  reason.focus();
}

async function renderAdmin() {
  begin("admin");
  const [users, roles] = await Promise.all([api("/api/admin/users"), api("/api/admin/role-matrix")]);
  const root = node("div");
  const t = SOCifyLocale.text;
  const userColumns = [{ label: t("المستخدم"), value: (row) => node("div", { class: "cell-title" }, [node("strong", { "data-user-content": "true", text: row.name }), row.is_delegate ? delegateBadge(row.provider_name) : node("small", { dir: "ltr", text: row.email })]) }, { label: t("الدور"), value: (row) => roleBadge(row.role) }, { label: t("الفريق"), value: (row) => node("bdi", { "data-user-content": "true", text: row.team || "—" }) }, { label: t("نشط"), value: (row) => row.is_active ? t("نعم") : t("لا") }, { label: t("آخر دخول"), value: (row) => timeNode(row.last_login) }];
  // The unlock is offered only for a locked account, and only to those who manage users.
  if (users.items.some((row) => row.mfa_locked)) userColumns.push({ label: t("التحقق بالرمز"), value: (row) => row.mfa_locked ? node("div", { class: "action-row" }, [
    node("span", { class: "badge status-tone tone-danger", text: t("موقوف بعد رموز خاطئة") }),
    permission("users.manage") ? autopsyRowAction(button(t("أعد فتح التحقق بالرمز"), () => adminUnlockMfa(row)), row.name) : null,
  ]) : "—" });
  const roleColumns = [{ label: t("الدور"), value: (row) => roleBadge(row.role) }, { label: t("الصلاحيات"), value: (row) => node("ul", { class: "permission-list" }, row.permissions.map((name) => node("li", { text: permissionLabel(name) }))) }];
  const people = stackedTable(userColumns, users.items);
  people.querySelectorAll("tbody tr").forEach((tr, index) => { tr.id = `admin-user-${users.items[index].id}`; tr.tabIndex = -1; });
  root.append(pageHead(t("الصلاحيات"), null), node("div", { class: "panel-grid" }, [panel(t("المستخدمون"), people, true), panel(t("مصفوفة الصلاحيات"), stackedTable(roleColumns, roles.items), true)]));
  finish(root);
}

// How long to wait before trying again; the ingress always answers a busy download with ten seconds.
const RETRY_FORMS = { one: "أعد المحاولة بعد ثانية واحدة.", two: "أعد المحاولة بعد ثانيتين.", few: "أعد المحاولة بعد {0} ثوانٍ.", other: "أعد المحاولة بعد {0} ثانية." };
// The parts of an error's details a person can act on, as sentences in the interface language: how long to wait, what is
// still missing. Everything else in the details (record ids, versions, internal reasons) is for the console only, never
// raw JSON in the message.
function errorDetailSentences(details) {
  if (!details || typeof details !== "object") return [];
  const sentences = [];
  const wait = Number(details.retry_after);
  if (Number.isSafeInteger(wait) && wait > 0) sentences.push(countText(wait, RETRY_FORMS));
  // The line of an imported file a refusal is about: the server keeps it beside its message, not in it.
  const row = Number(details.row);
  if (Number.isSafeInteger(row) && row > 0) sentences.push(SOCifyLocale.template`السطر ${row}`);
  if (Array.isArray(details.missing) && details.missing.length) {
    // The server names what is missing in words (Arabic, as every server message), or as { label, tab } from the
    // closure readiness check; a recorded key reads through the shared labels.
    const missing = details.missing.map((item) => (typeof item === "string" ? item : item?.label)).filter((item) => typeof item === "string" && item)
      .map((item) => (/^[a-z][a-z0-9_]*$/.test(item) ? auditLabel(item) : SOCifyLocale.text(item)));
    if (missing.length) sentences.push(SOCifyLocale.template`ما زال ناقصًا: ${missing.join(SOCifyLocale.text("، "))}`);
  }
  return sentences;
}

// Sentences shown together each end with a full stop, so a server message without one never runs into the next.
function joinSentences(sentences) {
  return sentences.map((sentence) => String(sentence).trim()).filter(Boolean).map((sentence) => (/[.!?؟。:]$/u.test(sentence) ? sentence : `${sentence}.`)).join(" ");
}

function handleError(error) {
  // An aborted request (a replaced search) is not an error the person needs to see; nor is a refusal for a held session,
  // which leads to the profile page that explains it (toProfileStep).
  if (error?.name === "AbortError") return;
  if (error?.restricted) { console.warn(error.code, error.status || "", error.message); return; }
  const message = error.message || SOCifyLocale.text("حدث خطأ غير متوقع");
  const sentences = errorDetailSentences(error.details);
  showMessage(sentences.length ? joinSentences([message, ...sentences]) : message, "error");
  console.error(error.code || error.name, error.status || "", error.message, error.details ? JSON.stringify(error.details) : "");
}

// A secondary request whose failure must not block the page it decorates: its fallback stands in, and the failure is
// still reported. A refusal for this role (403) or an absent feature (404) is an expected empty answer and only logged.
function optional(request, fallback) {
  return request.catch((error) => {
    if (error?.name === "AbortError" || error?.restricted || [403, 404].includes(error?.status)) console.warn(error.code || error.name, error.status || "", error.message);
    else handleError(error);
    return fallback;
  });
}

async function initialize() {
  trackNavigationOverflow();
  const me = await api("/api/auth/me");
  state.user = me.user;
  state.permissions = new Set(me.permissions);
  state.restriction = me.session_restriction || null;
  if (state.restriction && location.pathname !== "/profile") { toProfileStep(); return; }
  const missed = Number(me.security_notice?.failed_sign_ins);
  if (Number.isSafeInteger(missed) && missed > 0) showMessage(countText(missed, { one: "سُجلت محاولة دخول خاطئة واحدة لحسابك منذ آخر دخول. إن لم تكن أنت، غيّر كلمة المرور وفعّل المصادقة متعددة العوامل.", two: "سُجلت محاولتا دخول خاطئتان لحسابك منذ آخر دخول. إن لم تكن أنت، غيّر كلمة المرور وفعّل المصادقة متعددة العوامل.", few: "سُجلت {0} محاولات دخول خاطئة لحسابك منذ آخر دخول. إن لم تكن أنت، غيّر كلمة المرور وفعّل المصادقة متعددة العوامل.", other: "سُجلت {0} محاولة دخول خاطئة لحسابك منذ آخر دخول. إن لم تكن أنت، غيّر كلمة المرور وفعّل المصادقة متعددة العوامل." }), "error", { persist: true });
  // MSSP staff: the Clients link and, while acting in a client team, the banner with the way back.
  // The shell works without the MSSP decoration (its API failure is already logged inside), but any other failure in
  // drawing it is reported, never swallowed, and the page still starts.
  if (!state.restriction) window.SOCifyMssp?.decorateShell().catch((error) => {
    if (error?.name !== "AbortError") console.error("MSSP_SHELL_UNAVAILABLE", error?.name || "", error?.message || "");
  });
  await window.SOCifyAutopsy.start();
}

const menu = document.getElementById("menu-toggle");
const navigationSidebar = document.querySelector(".sidebar");
const navigationCompact = window.matchMedia(document.body.classList.contains("autopsy-shell") ? "(max-width:1099px)" : "(max-width:900px)");
navigationSidebar.inert = navigationCompact.matches;
const navigationShade = node("div", { class: "navigation-shade", hidden: true, "aria-hidden": "true" });
document.body.append(navigationShade);
const navigationWorkspace = document.getElementById("workspace");
// One place sets the drawer's state. Below the compact breakpoint the open drawer is modal: the page behind the shade
// takes no focus, click or screen-reader browsing until it closes; on a wide screen nothing is ever inert.
function syncNavigation(open) {
  const compact = navigationCompact.matches;
  navigationSidebar.classList.toggle("open", open);
  menu.setAttribute("aria-expanded", String(open));
  navigationSidebar.inert = !open && compact;
  navigationShade.hidden = !open || !compact;
  navigationWorkspace.inert = Boolean(open && compact);
}
// The drawer's keyboard stops, in order. Its menu button sits after it in the page (in the top bar), so focus has to be
// placed and kept by hand: opened, the drawer takes focus on the current page's link (or its first link), and Tab and
// Shift+Tab cycle through the drawer and the menu button only until it closes.
// checkVisibility() also leaves out what a closed <details> (the account menu) holds, which still has layout boxes.
const drawerStops = () => [...navigationSidebar.querySelectorAll("a[href], button, select, summary, input, [tabindex]:not([tabindex='-1'])")]
  .filter((element) => !element.disabled && !element.closest("[hidden]") && (typeof element.checkVisibility === "function" ? element.checkVisibility({ visibilityProperty: true }) : element.getClientRects().length > 0));
menu.addEventListener("click", () => {
  const open = !navigationSidebar.classList.contains("open");
  syncNavigation(open);
  if (open) document.querySelector(".account-menu")?.removeAttribute("open");
  if (open && navigationCompact.matches) (navigationSidebar.querySelector("#primary-nav a[aria-current='page']:not([hidden])") || drawerStops()[0])?.focus();
});
document.addEventListener("keydown", (event) => {
  if (event.key !== "Tab" || !navigationCompact.matches || !navigationSidebar.classList.contains("open")) return;
  const stops = drawerStops();
  if (!stops.length) return;
  const first = stops[0];
  const last = stops[stops.length - 1];
  const active = document.activeElement;
  let next = null;
  if (active === menu) next = event.shiftKey ? last : first;
  else if (!event.shiftKey && active === last) next = menu;
  else if (event.shiftKey && active === first) next = menu;
  else if (!navigationSidebar.contains(active)) next = first;
  if (next) { event.preventDefault(); next.focus(); }
});
function closeNavigation() {
  syncNavigation(false);
}
// ArrowDown on the menu button opens the drawer, which places focus itself (on the current page's link); an already open
// drawer takes focus the same way. Focus moves once, never to one link and then another.
menu.addEventListener("keydown", event => {
  if (event.key !== "ArrowDown") return;
  event.preventDefault();
  if (menu.getAttribute("aria-expanded") !== "true") menu.click();
  if (!navigationSidebar.contains(document.activeElement)) (navigationSidebar.querySelector("#primary-nav a[aria-current='page']:not([hidden])") || navigationSidebar.querySelector("nav a:not([hidden])"))?.focus();
});
navigationCompact.addEventListener("change", () => {
  const focused = navigationSidebar.contains(document.activeElement);
  closeNavigation();
  if (navigationCompact.matches && focused) menu.focus();
});
// Focus moving elsewhere closes whichever of the two is open; with both closed, a focus change touches nothing.
document.addEventListener("focusin", event => {
  if (navigationSidebar.classList.contains("open") && !event.target.closest(".sidebar, #menu-toggle")) closeNavigation();
  const accountMenu = document.querySelector(".account-menu[open]");
  if (accountMenu && !event.target.closest(".account-menu")) accountMenu.removeAttribute("open");
});
// Escape closes the innermost layer first: the account menu, then the navigation drawer around it.
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  const account = document.querySelector(".account-menu[open]");
  if (account) { account.open = false; account.querySelector("summary").focus(); return; }
  if (document.querySelector(".sidebar.open")) { closeNavigation(); menu.focus(); }
});
document.addEventListener("click", (event) => {
  if (!event.target.closest(".sidebar, #menu-toggle")) closeNavigation();
  if (!event.target.closest(".account-menu")) document.querySelector(".account-menu")?.removeAttribute("open");
});

document.addEventListener("DOMContentLoaded", () => initialize().catch((error) => {
  handleError(error);
  finish(emptyState(SOCifyLocale.text("تعذر تحميل مساحة العمل"), error.message || SOCifyLocale.text("حدث خطأ غير متوقع"), [button(SOCifyLocale.text("إعادة المحاولة"), () => window.location.reload(), "primary")]));
}), { once: true });
