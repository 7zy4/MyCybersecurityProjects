"use strict";

// The static checks counted in a report's automatic summary, beside its logs and alerts.
const SCAN_FORMS = { one: "فحص واحد", two: "فحصان", few: "{0} فحوص", many: "{0} فحصًا", other: "{0} فحص" };

let autopsyReportTimer = null;
const autopsyReportProfiles = new Map();
const autopsyReportViews = new Map();

function autopsySavedReportProfile(key) {
  if (autopsyReportProfiles.has(key)) return autopsyReportProfiles.get(key);
  try { return localStorage.getItem(`socify-report-profile:${key}`); } catch (_) { return null; }
}

function autopsyRememberReportProfile(key, value) {
  autopsyReportProfiles.set(key, value);
  try { localStorage.setItem(`socify-report-profile:${key}`, value); } catch (_) { /* Keep this page's choice. */ }
}

function autopsyReportSharingLabel(profile) {
  return SOCifyLocale.text(profile === "full" ? "كامل للاستخدام الداخلي المصرح" : "منقح: بيانات إحصائية وحالة فقط");
}

const autopsyReportLabels = {
  evidenced_timeline: SOCifyLocale.text("السجل الزمني للأدلة"),
  legacy_closure: SOCifyLocale.text("قرارات الإغلاق السابقة"),
  shared_notes: SOCifyLocale.text("الملاحظات المشتركة"),
  content_inspection: SOCifyLocale.language === "ar" ? "فحص المحتوى والترميزات" : "Content and encoding inspection",
  investigation_assessment: SOCifyLocale.text("قرارات التحقيق"),
  summary: SOCifyLocale.text("الملخص التنفيذي"),
  case: SOCifyLocale.text("بيانات القضية ونطاق التحقيق"),
  context: SOCifyLocale.text("الهدف وقرار التنبيه ونتيجة الهجوم"),
  metrics: SOCifyLocale.text("قياسات مراحل الاستجابة"),
  scope: SOCifyLocale.text("نطاق الفحص وحدود الاستنتاج"),
  members: SOCifyLocale.text("المسؤوليات"),
  alerts: SOCifyLocale.text("التنبيهات"),
  records: SOCifyLocale.text("سجلات التحقيق"),
  tasks: SOCifyLocale.text("المهام"),
  evidence: SOCifyLocale.text("فهرس الأدلة وبصماتها"),
  imports: SOCifyLocale.text("الأصول المستوردة وإصدارات المعالجة"),
  custody: SOCifyLocale.text("سلامة سلسلة الحيازة"),
  history: SOCifyLocale.text("تاريخ حالات القضية"),
  limitations: SOCifyLocale.text("حدود التقرير والتحليل"),
  chronology: SOCifyLocale.text("الخط الزمني المشترك"),
  observables: SOCifyLocale.text("الإثراء المحلي"),
  workflow: SOCifyLocale.text("دورة التحقيق"),
  techniques: SOCifyLocale.text("تقنيات MITRE ATT&CK"),
  payload: SOCifyLocale.text("البيانات المسجلة"),
  id: SOCifyLocale.text("المعرف"),
  created_at: SOCifyLocale.text("وقت الإنشاء"),
  created_by: SOCifyLocale.text("معرف المؤلف"),
  updated_by: SOCifyLocale.text("معرف آخر محرر"),
  created_by_name: SOCifyLocale.language === "ar" ? "المؤلف" : "Author",
  updated_by_name: SOCifyLocale.language === "ar" ? "آخر محرر" : "Last editor",
  updated_at: SOCifyLocale.text("آخر تعديل"),
  reference: SOCifyLocale.text("مرجع القضية"),
  source_version: SOCifyLocale.text("إصدار القضية"),
  revision: SOCifyLocale.text("إصدار التقرير"),
  profile: SOCifyLocale.text("سياسة المشاركة"),
  generated_at: SOCifyLocale.text("وقت إعداد النسخة"),
  entries: SOCifyLocale.text("عدد حركات الحيازة"),
  name: SOCifyLocale.text("الاسم"),
  role: SOCifyLocale.text("الدور"),
  responsibility: SOCifyLocale.text("المسؤولية"),
  title: SOCifyLocale.text("العنوان"),
  status: SOCifyLocale.text("الحالة"),
  classification: SOCifyLocale.text("تصنيف السرية"),
  attack_outcome: SOCifyLocale.text("نتيجة الهجوم"),
  alert_verdict: SOCifyLocale.text("قرار التنبيه"),
  sha256: SOCifyLocale.text("بصمة SHA-256"),
  version: SOCifyLocale.text("الإصدار"),
  objective: SOCifyLocale.text("الهدف"),
  reason: SOCifyLocale.text("السبب"),
  severity: SOCifyLocale.text("درجة الخطورة"),
  priority: SOCifyLocale.text("الأولوية"),
  source: SOCifyLocale.text("المصدر"),
  conclusion: SOCifyLocale.text("الاستنتاج"),
  evidence_id: SOCifyLocale.text("مرجع الدليل"),
  event_time: SOCifyLocale.text("وقت الحدث"),
  performed_at: SOCifyLocale.text("وقت التنفيذ"),
  details: SOCifyLocale.text("تفاصيل التحقيق"),
  counts: SOCifyLocale.text("موجز الأدلة المتاحة"),
  evidence_type: SOCifyLocale.text("نوع الدليل"),
  original_filename: SOCifyLocale.text("اسم الأصل"),
  parser_version: SOCifyLocale.text("إصدار المحلل"),
  accepted: SOCifyLocale.text("السجلات المقبولة"),
  rejected: SOCifyLocale.text("السجلات المرفوضة"),
  head_sha256: SOCifyLocale.text("بصمة رأس سلسلة الحيازة"),
  basis: SOCifyLocale.text("أساس حساب القياسات وحدودها"),
  integrity_valid: SOCifyLocale.text("سلامة سلسلة الحيازة"),
  normalized_logs: SOCifyLocale.text("السجلات المطبَّعة"),
  status_at_preparation: SOCifyLocale.text("حالة القضية عند إعداد النسخة"),
  closed_at: SOCifyLocale.text("وقت الإغلاق"),
  legal_hold: SOCifyLocale.text("الحجز القانوني"),
  retention_until: SOCifyLocale.text("الاحتفاظ حتى"),
  // Regulatory and branded snapshots.
  compliance: SOCifyLocale.text("الامتثال التنظيمي"),
  containment: SOCifyLocale.text("إجراءات الاحتواء"),
  brand: SOCifyLocale.text("هوية التقرير"),
  template: SOCifyLocale.text("قالب التقرير"),
  language: SOCifyLocale.text("لغة التقرير"),
  regulators: SOCifyLocale.text("الجهات التنظيمية"),
  regulator: SOCifyLocale.text("الجهة التنظيمية"),
  deadlines: SOCifyLocale.text("المهل"),
  gates: SOCifyLocale.text("الخطوات التنظيمية"),
  figures: SOCifyLocale.text("أرقام الأثر لتقرير البنك المركزي"),
  customers_impacted: SOCifyLocale.text("عدد العملاء المتأثرين"),
  estimated_cost: SOCifyLocale.text("إجمالي التكلفة التقديرية للحادثة"),
  corrective_cost: SOCifyLocale.text("التكلفة التقديرية للإجراءات التصحيحية"),
  currency: SOCifyLocale.text("العملة"),
  impact: SOCifyLocale.text("وصف الأثر"),
  clock_started_at: SOCifyLocale.text("بدء العد"),
  clock_basis: SOCifyLocale.text("أساس بدء العد"),
  controls: SOCifyLocale.text("الضوابط المتأثرة"),
  step: SOCifyLocale.text("الخطوة"),
  due_at: SOCifyLocale.text("الموعد"),
  done_at: SOCifyLocale.text("وقت الإنجاز"),
  occurred_at: SOCifyLocale.text("وقت الحدوث"),
  recorded_at: SOCifyLocale.text("وقت التسجيل"),
  recorded_by_name: SOCifyLocale.text("سجّله"),
  note: SOCifyLocale.text("ملاحظة"),
  action: SOCifyLocale.text("الإجراء"),
  target_type: SOCifyLocale.text("نوع الهدف"),
  target_value: SOCifyLocale.text("هدف الإجراء"),
  state: SOCifyLocale.text("الحالة"),
  dry_run: SOCifyLocale.text("محاكاة"),
  executed_at: SOCifyLocale.text("وقت التنفيذ"),
  rolled_back_at: SOCifyLocale.text("وقت التراجع"),
  display_name: SOCifyLocale.text("الاسم على التقارير"),
  accent: SOCifyLocale.text("لون الهوية"),
  header: SOCifyLocale.text("سطر الترويسة"),
  footer: SOCifyLocale.text("سطر التذييل"),
  logo: SOCifyLocale.text("الشعار"),
  catalog: SOCifyLocale.text("الكتالوج"),
  code: SOCifyLocale.text("الإطار"),
  text: SOCifyLocale.text("النص"),
  value: SOCifyLocale.text("القيمة")
};

// Recorded enumerations in words: report templates, languages, regulators, deadline states, containment actions.
function autopsyReportValue(key, value) {
  if (typeof value === "boolean") return SOCifyLocale.text(value ? "نعم" : "لا");
  if (typeof value !== "string") return null;
  if (key === "template") return { investigation: SOCifyLocale.text("تقرير التحقيق"), executive_brief: SOCifyLocale.text("موجز تنفيذي"), nca_notification: SOCifyLocale.text("تقرير إبلاغ الهيئة وإغلاق الحادثة"), sama_formal: SOCifyLocale.text("التقرير الرسمي للبنك المركزي") }[value] || null;
  if (key === "language") return { ar: "العربية", en: "English" }[value] || null;
  if (key === "profile") return { full: SOCifyLocale.text("كامل للاستخدام الداخلي المصرح"), metadata_only_v1: SOCifyLocale.text("منقح: بيانات إحصائية وحالة فقط") }[value] || null;
  if (["regulator", "step", "reason"].includes(key) || (key === "status" && window.SOCifyCompliance?.label("status", value))) return window.SOCifyCompliance?.label(key, value) || null;
  if (["action", "state", "target_type"].includes(key)) return window.SOCifyContainment?.label(key, value) || null;
  if (key === "value") return window.SOCifyCompliance?.label("value", value) || null;
  if (key === "clock_basis") return { recorded: SOCifyLocale.text("مسجّل"), case_created: SOCifyLocale.text("مفترض من وقت إنشاء القضية") }[value] || null;
  return null;
}

function autopsyReportHasContent(value) {
  if (value === null || value === undefined || value === "") return false;
  if (typeof value === "object") return Object.values(value).some(autopsyReportHasContent);
  return true;
}

function autopsyReportFieldLabel(key) {
  return autopsyReportLabels[key] || (autopsy.catalog.report_labels?.[key] ? SOCifyLocale.text(autopsy.catalog.report_labels[key]) : window.SOCifyCompliance?.gateLabel(key) || auditLabel(key));
}

function autopsyReportPreview(value, depth = 0, fieldKey = "", view = null, path = [], recordContext = "") {
  if (value === null || typeof value !== "object") {
    let text = value === null ? "—" : String(value);
    const worded = autopsyReportValue(fieldKey, value);
    if (worded) text = worded;
    if (fieldKey === "basis" && typeof value === "string") {
      const translated = SOCifyLocale.text(value);
      if (typeof translated === "string") text = translated;
    }
    if (["phase", "status"].includes(fieldKey) && typeof value === "string" && Object.prototype.hasOwnProperty.call(autopsyLabels, value)) text = autopsyLabel(value);
    if (fieldKey === "profile") text = value === "full" ? SOCifyLocale.text("كامل للاستخدام الداخلي المصرح") : value === "metadata_only_v1" ? SOCifyLocale.text("منقح: بيانات إحصائية وحالة فقط") : text;
    if ((["generated_at", "event_time", "retention_until"].includes(fieldKey) || /_at$/.test(fieldKey)) && typeof value === "string" && Number.isFinite(Date.parse(value))) return timeNode(value);
    return node("span", { "data-user-content": "true", text });
  }
  if (depth >= 8) return node("p", { text: SOCifyLocale.text("تفاصيل إضافية متاحة في ملف JSON الكامل.") });
  const entries = (Array.isArray(value) ? value.map((item, index) => {
    let source = item;
    let identity = item && typeof item === "object" && ["question", "reference", "title", "name", "original_filename"].find(key => item[key] !== null && item[key] !== undefined && item[key] !== "");
    if (!identity && item?.payload && typeof item.payload === "object") {
      identity = ["title", "name"].find(key => typeof item.payload[key] === "string" && item.payload[key].trim());
      if (identity) source = item.payload;
    }
    if (!identity && item && typeof item === "object" && item.id !== null && item.id !== undefined && item.id !== "") identity = "id";
    return [identity ? { label: autopsyReportFieldLabel(identity), value: source[identity] } : `${SOCifyLocale.text("العنصر")} ${index + 1}`, item];
  }) : Object.entries(value).filter(([key]) => !["schema", "revision", "version", "source_version", "parser_version"].includes(key)
    && !(recordContext === "record" && ["id", "kind", "created_by", "updated_by"].includes(key)))).filter(([, item]) => autopsyReportHasContent(item));
  if (!entries.length) return node("p", { text: SOCifyLocale.text("لا توجد عناصر مسجلة") });
  const body = node("dl", { class: "report-data" });
  for (const [index, [key, item]] of entries.slice(0, 100).entries()) {
    const label = Array.isArray(value) ? key : autopsyReportFieldLabel(key);
    // An entry named by its own title or file name: the label in the interface's words, the name isolated in its own
    // direction, so "report.pdf" or an Arabic title in the English interface keeps its order.
    body.append(typeof label === "object" ? node("dt", {}, [label.label, ": ", node("bdi", { "data-user-content": "true", text: String(label.value) })]) : node("dt", { text: label }));
    const detail = node("dd");
    if (item !== null && typeof item === "object") {
      const entryPath = [...path, index], identity = JSON.stringify(entryPath);
      const childRecordContext = fieldKey === "records" ? "records" : Array.isArray(value) && recordContext === "records" ? "record" : "";
      const expand = node("details", { open: view?.has(identity) || false }, node("summary", { text: Array.isArray(item) ? SOCifyLocale.template`عناصر مسجلة: ${item.length}` : SOCifyLocale.text("عرض التفاصيل") }));
      const populate = () => { if (expand.open && expand.children.length === 1) expand.append(autopsyReportPreview(item, depth + 1, typeof key === "object" ? `${key.label}: ${key.value}` : key, view, entryPath, childRecordContext)); };
      expand.addEventListener("toggle", () => { if (view && expand.isConnected) { if (expand.open) view.add(identity); else view.delete(identity); } populate(); });
      populate();
      detail.append(expand);
    } else detail.append(autopsyReportPreview(item, depth + 1, key));
    body.append(detail);
  }
  if (entries.length > 100) body.append(node("dd", { text: SOCifyLocale.text("تُعرض أول 100 نتيجة؛ الملف الكامل متاح للتنزيل.") }));
  return body;
}

// A quick report label is "Arabic (English)": the half for the interface's language. A question's number («1. ») belongs
// to both halves, so the English one keeps it ("1. Incident classification"), as the print page and the report show it.
function autopsyQuickChoiceLabel(value) {
  const parts = String(value).match(/^(.*)\s+\(([^()]*)\)$/u);
  if (!parts) return SOCifyLocale.text(value);
  if (SOCifyLocale.language === "ar") return parts[1];
  const number = parts[1].match(/^\d+\.\s/u)?.[0] || "";
  return `${number}${parts[2]}`;
}

function autopsyQuickReportLabel(value) {
  return SOCifyLocale.text({ draft: "مسودة", escalated: "أُحيل للمراجعة", acknowledged: "تمت المراجعة", approved: "معتمد", needs_followup: "يتطلب متابعة", closed: "مغلقة" }[value] || "—");
}

function autopsyReportProcessingLabel(value) {
  return SOCifyLocale.text({ queued: "بانتظار المعالجة", processing: "تجري المعالجة", completed: "جاهز للتنزيل", failed: "تعذرت المعالجة", cancelled: "أُلغيت المعالجة" }[value] || "غير متاحة");
}

function autopsyReportIssue(job) {
  if (!job.error_code || ["completed", "cancelled"].includes(job.state)) return null;
  const retrying = job.state === "queued";
  const messages = {
    ANALYSIS_UNAVAILABLE: retrying ? "إعداد التقرير متوقف مؤقتًا. ستتم إعادة المحاولة تلقائيًا." : "تعذر إعداد التقرير حاليًا. بيانات التحقيق محفوظة.",
    RESOURCE_LIMIT: "تجاوز إعداد التقرير الوقت المتاح. بيانات التحقيق محفوظة.",
    ACCESS_REVOKED: "تغيرت صلاحيات صاحب طلب التقرير. راجع صلاحياته أو أعد إعداد التقرير.",
    LEASE_EXPIRED: retrying ? "توقفت المعالجة قبل الاكتمال. ستتم إعادة المحاولة تلقائيًا." : "توقفت المعالجة قبل الاكتمال. بيانات التحقيق محفوظة.",
  };
  const notice = node("div", { class: "notice report-issue", role: "status" }, node("p", { text: SOCifyLocale.text(messages[job.error_code] || "تعذر إكمال إعداد التقرير. بيانات التحقيق محفوظة.") }));
  if (job.state === "failed" && job.attempts >= 3) notice.append(node("p", { text: SOCifyLocale.text("انتهت محاولات الإعداد. يمكنك طلب تقرير جديد لاحقًا.") }));
  return notice;
}

const autopsyReportSignature = report => JSON.stringify([report.state, report.job.state, report.job.error_code, report.job.attempts, report.formats]);

async function autopsyQuickDropdownReportPanel(caseId) {
  const data = await api(`/api/cases/${caseId}/quick-report`);
  // Without a saved review, answers from the case's accepted AI triage are offered as defaults; the analyst still saves them.
  const suggested = !data.report && Object.keys(data.ai_suggested_answers || {}).length ? data.ai_suggested_answers : null;
  const savedAnswers = data.report?.answers || { ...(data.default_answers || {}), ...(suggested || {}) };
  const selects = Object.create(null);
  const label = autopsyQuickChoiceLabel;
  const grid = node("form", { class: "form-grid", "aria-label": SOCifyLocale.text("قرارات التحقيق") });

  const sum = data.auto_summary;
  grid.append(node("p", { class: "span-2" }, metaLine([
    countText(sum.logs_count, LOG_FORMS),
    countText(sum.alerts_count, ALERT_FORMS),
    countText(sum.static_triage_items.length, SCAN_FORMS),
  ], "")));

  for (const q of data.questions) {
    const sel = node(
      "select",
      { name: q.id, required:true, disabled: !autopsy.current.can_update || autopsy.current.status === "closed" },
      [node("option", {value:"", selected:!savedAnswers[q.id], disabled:true, text:SOCifyLocale.text("اختر الإجابة")}), ...q.options.map((opt) => node("option", { value: opt.value, selected: opt.value === savedAnswers[q.id], text: label(opt.label) }))],
    );
    selects[q.id] = sel;
    grid.append(field(label(q.label), sel));
  }

  const noteInput = node("input", {
    name: "executive_note",
    maxlength: 280,
    value: data.report?.executive_note || "",
    disabled: !autopsy.current.can_update || autopsy.current.status === "closed",
    placeholder: SOCifyLocale.text("اختياري: سطر واحد فقط عند الحاجة (بحد أقصى 280 حرفًا)…"),
  });
  grid.append(field(SOCifyLocale.text("ملاحظة مختصرة (اختيارية)"), noteInput));

  const collectPayload = () => ({
    answers: Object.fromEntries(Object.entries(selects).map(([k, el]) => [k, el.value])),
    executive_note: noteInput.value.trim(),
    case_version: data.case_version,
  });

  const statusNotice = node("div", { class: "span-2", "aria-live": "polite" });
  if (data.report) {
    statusNotice.append(node("p", {
      text: `${SOCifyLocale.text("الحالة")}: ${autopsyQuickReportLabel(data.report.status)}`,
    }));
  }

  const printLink = linkedButton(SOCifyLocale.text("فتح التقرير"), data.print_url);
  printLink.target = "_blank";
  printLink.rel = "noopener";

  const actions = node("div", { class: "action-row span-2" }, data.report ? [printLink] : []);
  let escalateHint = null;
  if (autopsy.current.can_update && autopsy.current.status !== "closed") {
    const saveBtn = node("button", { type: "submit", class: "button ghost", text: SOCifyLocale.text("حفظ إجابات التقرير") });
    const escalateBtn = button(SOCifyLocale.text("حفظ وتصعيد مباشر للمدير"), async () => {
      if (!grid.reportValidity()) return;
      escalateBtn.disabled = true;
      try {
        await api(`/api/cases/${caseId}/quick-report/escalate`, { method: "POST", body: collectPayload() });
        SOCifyDrafts.saved(grid);
        await autopsyCase(caseId);
      } catch (error) {
        statusNotice.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message }));
      } finally {
        escalateBtn.disabled = false;
      }
    }, "primary");
    // What escalating does is written under the buttons, readable without a mouse, and tied to the button.
    escalateHint = node("p", { class: "field-hint span-2", id: uniqueId("escalate-hint"), text: SOCifyLocale.text("يحفظ الإجابات ويرسل التقرير السريع إلى مدير الأمن السيبراني ليقرر: اعتماد أو استكمال أو إغلاق") });
    escalateBtn.setAttribute("aria-describedby", escalateHint.id);
    actions.prepend(saveBtn, escalateBtn);
  }
  grid.append(...[actions, escalateHint, statusNotice].filter(Boolean));

  onSubmit(grid, async (event) => {
    event.preventDefault();
    try {
      await api(`/api/cases/${caseId}/quick-report`, { method: "PUT", body: collectPayload() });
      SOCifyDrafts.saved(grid);
      await autopsyCase(caseId);
    } catch (error) {
      statusNotice.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message }));
    }
  });

  SOCifyDrafts.track(grid);
  const container = node("div", { class: "panel-body" }, [grid]);
  if (data.report?.manager_decision) {
    container.prepend(node("div", { class: "notice review-decision", role: "status" }, [
      node("strong", { text: `${SOCifyLocale.text("قرار المدير")}: ${autopsyQuickReportLabel(data.report.manager_decision)}` }),
      data.report.manager_comment ? node("p", { "data-user-content": "true", text: data.report.manager_comment }) : null,
    ]));
  }
  if (data.closure && !data.closure.closed) {
    const requirements = node("details", { class: "closure-requirements" }, [
      node("summary", { text: SOCifyLocale.text("متطلبات الإغلاق") }),
    ]);
    if (data.closure.ready) requirements.append(node("p", { text: SOCifyLocale.text("القضية جاهزة للإغلاق") }));
    else requirements.append(node("ul", {}, data.closure.missing.map(item => node("li", {}, [
      node("a", { href: autopsyCaseURL(caseId, { tab: item.tab }), text: SOCifyLocale.text(item.label) }),
    ]))));
    container.append(requirements);
  }
  // A manager decides a report once it reaches them: escalated, or reviewed and decided again. A draft or a closed
  // report takes no decision (the server refuses a draft), so its form is not offered.
  if (data.can_acknowledge_as_manager && ["escalated", "acknowledged"].includes(data.report?.status)) {
    const decSelect = node("select", { name: "decision" }, [
      ["approved", SOCifyLocale.text("اعتماد التقرير والإجراءات")],
      ["needs_followup", SOCifyLocale.text("طلب استكمال تحقيق إضافي")],
      ...(data.closure?.can_close ? [["closed", SOCifyLocale.text("اعتماد وإغلاق القضية")]] : []),
    ].map(([v, l]) => node("option", { value: v, selected: v === (data.report.manager_decision || "approved"), text: l })));
    const mgrComment = node("input", { name: "comment", maxlength: 500, value: data.report.manager_comment || "", placeholder: SOCifyLocale.text("توجيه أو تعليق مدير الأمن السيبراني…") });
    // A refused decision is said in this form, beside the button that sent it, not in the answers form above.
    const decisionError = node("p", { class: "notice", role: "alert", hidden: true });
    const mgrForm = node("form", { class: "filter-row" }, [
      field(SOCifyLocale.text("قرار مدير الأمن السيبراني"), decSelect),
      field(SOCifyLocale.text("تعليق المدير"), mgrComment),
      node("button", { type: "submit", class: "button primary", text: SOCifyLocale.text("اعتماد قرار المدير") }),
      decisionError,
    ]);
    onSubmit(mgrForm, async (event) => {
      event.preventDefault();
      decisionError.hidden = true;
      try {
        await api(`/api/cases/${caseId}/quick-report/acknowledge`, { method: "POST", body: { decision: decSelect.value, comment: mgrComment.value.trim(), case_version: data.case_version } });
        SOCifyDrafts.saved(mgrForm);
        await autopsyCase(caseId);
      } catch (error) {
        decisionError.textContent = error.message;
        decisionError.hidden = false;
        if (error.code === "CASE_CLOSURE_INCOMPLETE") {
          const requirements = container.querySelector(".closure-requirements");
          if (requirements) { requirements.open = true; requirements.scrollIntoView({ block: "center" }); }
        }
      }
    });
    container.append(SOCifyDrafts.track(mgrForm));
  }
  return panel(SOCifyLocale.text("قرارات التحقيق"), container, true);
}

window.SOCifyAutopsy.reports = async (caseId) => {
  clearTimeout(autopsyReportTimer);
  const rootWrap = node("div", { class: "case-content" });
  try {
    rootWrap.append(await autopsyQuickDropdownReportPanel(caseId));
  } catch (error) {
    handleError(error);
  }
  const current = autopsy.current;
  const body = node("div", { class: "panel-body" });
  const profiles = permission("evidence.download") ? [{ value: "full", label: SOCifyLocale.text("كامل للاستخدام الداخلي المصرح") }, { value: "metadata_only_v1", label: SOCifyLocale.text("منقح: بيانات إحصائية وحالة فقط") }] : [{ value: "metadata_only_v1", label: SOCifyLocale.text("منقح: بيانات إحصائية وحالة فقط") }];
  const profileKey = `${state.user.id}:${caseId}`;
  const retainedProfile = autopsySavedReportProfile(profileKey);
  const choice = autopsyChoice("profile", profiles, profiles.some(item => item.value === retainedProfile) ? retainedProfile : profiles[0].value, true);
  choice.input.addEventListener("input", () => {
    const selected = profiles.find(item => item.label === choice.input.value);
    if (selected) autopsyRememberReportProfile(profileKey, selected.value);
  });
  // The investigation report, or a regulatory template in Arabic or English; templates need the full profile.
  const templates = { investigation: SOCifyLocale.text("تقرير التحقيق"), executive_brief: SOCifyLocale.text("موجز تنفيذي"), nca_notification: SOCifyLocale.text("تقرير إبلاغ الهيئة وإغلاق الحادثة"), sama_formal: SOCifyLocale.text("التقرير الرسمي للبنك المركزي") };
  const template = node("select", { name: "template" }, Object.entries(templates).map(([value, label]) => node("option", { value, text: label })));
  const language = node("select", { name: "language" }, [node("option", { value: "ar", text: "العربية" }), node("option", { value: "en", text: "English" })]);
  const createError = node("div", { class: "report-create-error" });
  const create = button(SOCifyLocale.text("إعداد تقرير جديد"), async () => {
    if (!SOCifyDrafts.confirmDiscard(workspace)) return;
    create.disabled = true;
    createError.replaceChildren();
    try { await api(`/api/cases/${caseId}/reports`, { method: "POST", body: { version: current.version, profile: choice.input.autopsyValue(), template: template.value, language: language.value } }); await autopsyCase(caseId); }
    catch (error) { createError.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })); create.disabled = false; }
  }, "primary");
  body.append(node("div", { class: "report-create-options" }, [field(SOCifyLocale.text("سياسة مشاركة التقرير"), choice.control), field(SOCifyLocale.text("نوع التقرير"), template), field(SOCifyLocale.text("لغة التقرير"), language)]), node("p", { class: "field-hint", text: SOCifyLocale.text("التقارير التنظيمية تُعد من التقرير الكامل وتقرأ بيانات تبويب الامتثال.") }), create, button(SOCifyLocale.text("تحديث حالة التقارير"), () => autopsyCase(caseId).catch(handleError)), createError);
  let pending = false;
  const reportStates = new Map();
  if (current.archived_reports?.length) body.append(panel(SOCifyLocale.text("أرشيف التقارير"), table([{ label: SOCifyLocale.text("الإصدار"), value: "revision" }, { label: SOCifyLocale.text("الصيغة"), value: "format" }, { label: SOCifyLocale.text("البصمة"), value: "sha256" }, { label: SOCifyLocale.text("الملف"), value: (item) => permission("evidence.download") ? autopsyRowAction(linkedButton(SOCifyLocale.text("تنزيل النسخة المؤرشفة"), `/api/incidents/${caseId}/report?format=${item.format}&revision=${item.revision}`), SOCifyLocale.template`تقرير ${item.revision} ${String(item.format).toUpperCase()}`) : SOCifyLocale.text("التنزيل يتطلب صلاحية مستقلة") }], current.archived_reports)));
  // Every report is read at once, as the poll below does: the tab's first paint waits for one round trip, not one per report.
  const fullReports = await Promise.all(current.reports.map((item) => api(`/api/cases/${caseId}/reports/${item.id}`)));
  for (const report of fullReports) {
    reportStates.set(report.id, autopsyReportSignature(report));
    const stale = report.source_version !== current.version;
    const viewKey = `${profileKey}:${report.id}`;
    if (!autopsyReportViews.has(viewKey)) autopsyReportViews.set(viewKey, new Set());
    const view = autopsyReportViews.get(viewKey);
    const card = node("article", { class: "card report-revision" }, [
      node("h3", {}, metaLine([SOCifyLocale.template`تقرير ${report.revision}`, report.payload?.template && report.payload.template !== "investigation" ? templates[report.payload.template] || report.payload.template : null, report.payload?.language === "en" ? node("bdi", { dir: "ltr", lang: "en", text: "English" }) : null], "")),
      node("p", { class: "report-sharing", text: autopsyReportSharingLabel(report.profile) }),
      node("p", { class: "report-status" }, metaLine([autopsyQuickReportLabel(report.state), autopsyReportProcessingLabel(report.job.state)], "")),
      node("p", { text: SOCifyLocale.text(stale ? "تغيرت القضية بعد إعداد هذا التقرير" : "يتضمن أحدث بيانات القضية") }),
      node("p", {}, metaLine([metaPair(SOCifyLocale.text("تاريخ الإعداد"), timeNode(report.created_at)), report.approved_at ? metaPair(SOCifyLocale.text("تاريخ الاعتماد"), timeNode(report.approved_at)) : null], "")),
      node("details", {}, [node("summary", { text: SOCifyLocale.text("بصمة الملف") }), node("bdi", { dir: "ltr", text: `SHA-256: ${report.sha256}` })]),
    ]);
    // Several versions sit on the tab: each action is named with the report it acts on.
    const subject = SOCifyLocale.template`تقرير ${report.revision}`;
    const named = (control) => autopsyRowAction(control, subject);
    const links = node("div", { class: "action-row report-downloads" });
    const available = report.formats.filter(format => ["json", "html", "pdf", "md", "docx"].includes(format));
    for (const format of available) links.append(named(linkedButton(SOCifyLocale.template`تنزيل ${format.toUpperCase()}`, `/api/cases/${caseId}/reports/${report.id}/files/${format}`)));
    card.append(links);
    if (report.payload) {
      const preview = node("details", { open: view.has("preview") }, [node("summary", { text: SOCifyLocale.text("عرض بيانات النسخة للمراجعة") }), node("div", { class: "report-preview" }, autopsyReportPreview(report.payload, 0, "", view))]);
      preview.addEventListener("toggle", () => { if (preview.isConnected) { if (preview.open) view.add("preview"); else view.delete("preview"); } });
      card.append(preview);
    }
    const issue = autopsyReportIssue(report.job);
    if (issue) card.append(issue);
    if (["queued", "processing"].includes(report.job.state)) {
      pending = true;
      if (report.created_by === state.user.id || current.can_manage) card.append(named(button(SOCifyLocale.text("إلغاء المعالجة"), async () => { try { await api(`/api/cases/${caseId}/jobs/${report.job.id}/cancel`, { method: "POST", body: {} }); await autopsyCase(caseId); } catch (error) { handleError(error); } })));
    } else if (["failed", "cancelled"].includes(report.job.state) && report.job.attempts < 3 && (report.created_by === state.user.id || current.can_manage)) {
      // A retry the server holds back (the queue is full, or this person or the report's author already has as many
      // reports being prepared as allowed) is said beside its button, which keeps the keyboard; it can be pressed again.
      const held = node("p", { class: "notice", role: "alert", hidden: true });
      card.append(node("div", { class: "inline-action" }, [named(button(SOCifyLocale.text("إعادة المحاولة"), async () => {
        held.hidden = true;
        try { await api(`/api/cases/${caseId}/jobs/${report.job.id}/retry`, { method: "POST", body: {} }); await autopsyCase(caseId); }
        catch (error) { if (error.status === 429) { held.textContent = error.message; held.hidden = false; } else handleError(error); }
      })), held]));
    }
    if (current.can_approve && report.state === "draft" && !stale && report.formats.length === 5 && report.payload?.profile === "full") card.append(named(button(SOCifyLocale.text("مراجعة واعتماد النسخة"), () => {
      let dialog;
      const form = autopsyForm({ override_reason: { max: 1000 } }, async (payload) => { await api(`/api/cases/${caseId}/reports/${report.id}/approve`, { method: "POST", body: { ...payload, version: current.version } }); dialog.close(); await autopsyCase(caseId); });
      dialog = autopsyModal(SOCifyLocale.text("اعتماد نسخة ثابتة؛ اعتماد المؤلف نفسه يتطلب استثناء مدير مسبب"), form);
    }, "primary")));
    body.append(card);
  }
  if (pending) {
    let updates = 0;
    const poll = async () => {
      if (!body.isConnected || ++updates > 40) return;
      if (SOCifyDrafts.hasChanges(workspace) || !profiles.some(item => item.label === choice.input.value)) { autopsyReportTimer = setTimeout(poll, 2500); return; }
      try {
        const latest = await api(`/api/cases/${caseId}`, { background: true });
        if (!body.isConnected) return;
        if (latest.full_case_access === false || latest.version !== current.version) { await autopsyCase(caseId); return; }
        const statuses = await Promise.all(latest.reports.slice(0, 20).map((item) => api(`/api/cases/${caseId}/reports/${item.id}`, { background: true })));
        if (!body.isConnected) return;
        if (statuses.some(item => reportStates.get(item.id) !== autopsyReportSignature(item)) || !statuses.some(item => ["queued", "processing"].includes(item.job.state))) {
          if (SOCifyDrafts.hasChanges(workspace) || !profiles.some(item => item.label === choice.input.value)) { autopsyReportTimer = setTimeout(poll, 2500); return; }
          const selectedProfile = choice.input.value;
          autopsy.current = latest;
          const replacement = await window.SOCifyAutopsy.reports(caseId);
          if (!rootWrap.isConnected) return;
          if (SOCifyDrafts.hasChanges(workspace) || choice.input.value !== selectedProfile) { autopsyReportTimer = setTimeout(poll, 2500); return; }
          const position = { top: window.scrollY, left: window.scrollX, behavior: "instant" };
          // The next report's type and language are plain choices outside any tracked form: the new tab keeps them,
          // and focus returns to the control that held it, so a status change never resets what the person picked.
          const kept = { template: template.value, language: language.value };
          const settle = holdFocus(rootWrap);
          for (const [name, value] of Object.entries(kept)) {
            const select = replacement.querySelector(`select[name="${name}"]`);
            if (select && [...select.options].some((option) => option.value === value)) select.value = value;
          }
          rootWrap.replaceWith(replacement);
          window.scrollTo(position);
          settle(replacement);
          return;
        }
        autopsyReportTimer = setTimeout(poll, 2500);
      } catch (error) { handleError(error); }
    };
    autopsyReportTimer = setTimeout(poll, 2500);
  }
  rootWrap.append(panel(SOCifyLocale.text("التقارير والمراجعة"), body, true));
  return rootWrap;
};
