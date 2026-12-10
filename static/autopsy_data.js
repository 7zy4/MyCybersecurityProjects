"use strict";

autopsyLabels.event_id = SOCifyLocale.text("السجل المعتمد كدليل");

// The import states that are still moving: the server counts them live (LIVE_IMPORT_STATES), and the page keeps asking
// about a job in one of them until it settles. A stop that was asked for is one: the worker cancels the job a moment later.
const AUTOPSY_LIVE_IMPORTS = ["queued", "processing", "interrupted", "cancel_requested"];

function autopsyImportStatus(value) {
  const label = { queued: "بانتظار المعالجة", processing: "تجري المعالجة", completed_with_errors: "اكتمل مع استثناءات", interrupted: "توقفت المعالجة", cancel_requested: "جارٍ الإلغاء" }[value];
  return label ? SOCifyLocale.text(label) : autopsyLabel(value);
}

// Where a row is in the file: a frame of a capture, a record of a structured file, a line of a text log.
function autopsyImportPlace(format, row) {
  if (!Number.isSafeInteger(row) || row < 1) return null;
  if (["pcap", "pcapng"].includes(format)) return SOCifyLocale.template`الإطار ${row}`;
  return ["json", "evtx", "sysmon_xml"].includes(format) ? SOCifyLocale.template`السجل ${row}` : SOCifyLocale.template`السطر ${row}`;
}

// Rows the parser refused, one line each: where it is in the file and why, in the page's language.
function autopsyImportRowList(format, caption, rows) {
  return node("div", { class: "import-errors" }, [
    node("p", {}, caption),
    node("ul", {}, rows.map((item) => node("li", {}, metaLine([autopsyImportPlace(format, item.row), SOCifyLocale.text(String(item.message || ""))], "")))),
  ]);
}

// The rows an import rejected, each where it is in the file and why. A failure of the whole job names no row. The server
// sends the first 100; the count says when there are more.
function autopsyImportErrors(result) {
  const errors = Array.isArray(result.errors) ? result.errors : [];
  if (!errors.length) return null;
  const total = Number(result.errors_total);
  const caption = metaLine([SOCifyLocale.text("أخطاء الاستيراد"), total > errors.length ? SOCifyLocale.template`يُعرض ${errors.length} من ${total}` : null], "");
  return autopsyImportRowList(result.format, caption, errors.map((item) => ({ row: item.row_number, message: item.message })));
}

// A preview before the commit: the records as the parser read them, in a named region read left to right, and above it
// the records it could not read, with the same wording as the rejected rows of a finished import. The parser's internal
// marker for such a record never reaches the screen.
function autopsyImportPreview(result) {
  const unreadable = result.preview.filter((record) => record && Object.hasOwn(record, "__parse_error"));
  const readable = result.preview.filter((record) => !unreadable.includes(record));
  const region = node("pre", { role: "region", "aria-label": SOCifyLocale.text("معاينة السجلات"), tabindex: 0, dir: "ltr", text: readable.length ? JSON.stringify(readable, null, 2) : SOCifyLocale.text("لا سجلات مقروءة في المعاينة") });
  const rows = unreadable.map((record) => ({ row: Number(record.provenance?.row), message: record.__parse_error }));
  return [unreadable.length ? autopsyImportRowList(result.format, SOCifyLocale.text("سجلات تعذرت قراءتها في المعاينة"), rows) : null, region];
}

// A refused preview or import, with the line of the file it is about when the server names one (as handleError reads it).
function autopsyImportRefusal(error) {
  const sentences = errorDetailSentences(error.details);
  return sentences.length ? joinSentences([error.message, ...sentences]) : error.message;
}

function autopsyImportForm(caseId) {
  const file = node("input", { type: "file", name: "file", required: true, accept: ".csv,.json,.jsonl,.ndjson,.txt,.log,.xml,.evtx,.pcap,.pcapng,.cef" });
  const source = node("input", { name: "source_label", maxlength: 100, value: "file-import", required: true });
  const format = autopsySelect("format", autopsy.catalog.import_formats, "auto");
  const zone = autopsyChoice("source_timezone", autopsy.catalog.source_timezones, "UTC", true);
  const encoding = autopsySelect("encoding", ["utf-8-sig", "utf-8", "utf-16", "latin-1"], "utf-8-sig");
  const delimiter = node("select", { name: "delimiter" }, [[",", SOCifyLocale.text("فاصلة ,")], [";", SOCifyLocale.text("فاصلة منقوطة ;")], ["\t", "Tab"], ["|", SOCifyLocale.text("فاصل |")]].map(([value, label]) => node("option", { value, text: label })));
  const options = node("details", { class: "import-options span-2" }, [node("summary", { text: SOCifyLocale.text("خيارات الاستيراد") }), node("div", { class: "form-grid" }, [field(SOCifyLocale.text("مصدر جمع السجلات"), source), field(SOCifyLocale.text("الصيغة"), format), field(SOCifyLocale.text("المنطقة الزمنية للمصدر"), zone.control), field(SOCifyLocale.text("الترميز"), encoding), field(SOCifyLocale.text("فاصل CSV"), delimiter)])]);
  const form = node("form", { class: "form-grid import-form", "aria-label": SOCifyLocale.text("استيراد أدلة القضية") }, [field(SOCifyLocale.text("ملف السجلات أو الأدلة الشبكية"), file, true), options]);
  const preview = node("div", { class: "span-2", "aria-live": "polite" });
  const mappingView = node("div", { class: "span-2" });
  const mapping = Object.create(null);
  // The source fields the mapping editor was built from, so a preview of another file (other columns) builds it again.
  let mappedFields = null;
  let confirmed = null;
  const identity = () => JSON.stringify([file.files[0]?.name, file.files[0]?.size, file.files[0]?.lastModified, source.value, format.value, zone.input.value, encoding.value, delimiter.value, mapping]);
  const commit = node("button", { type: "submit", class: "button primary", text: SOCifyLocale.text("اعتماد الاستيراد"), disabled: true, hidden: true });
  const body = () => {
    if (!file.files[0]) throw new Error(SOCifyLocale.text("اختر ملفًا أولًا"));
    const data = new FormData();
    data.set("file", file.files[0]);
    data.set("source_label", source.value);
    data.set("format", format.value);
    data.set("source_timezone", zone.input.autopsyValue());
    data.set("encoding", encoding.value);
    data.set("delimiter", delimiter.value);
    data.set("mapping", JSON.stringify(mapping));
    return data;
  };
  const markChanged = () => { if (identity() !== confirmed) commit.disabled = true; };
  form.addEventListener("input", markChanged);
  form.addEventListener("change", markChanged);
  const previewButton = button(SOCifyLocale.text("معاينة السجلات والبصمة"), async () => {
    previewButton.disabled = true;
    try {
      const result = await api(`/api/cases/${caseId}/imports/preview`, { method: "POST", body: body() });
      preview.replaceChildren(node("p", {}, metaLine([metaPair(SOCifyLocale.text("الصيغة"), node("bdi", { dir: "ltr", text: result.format })), metaPair("SHA-256", node("bdi", { dir: "ltr", class: "mono", text: result.content_hash }))], "")), ...autopsyImportPreview(result));
      // The field names come from the first record the parser could read.
      const raw = result.preview.find((record) => !Object.hasOwn(record, "__parse_error") && record.raw_payload)?.raw_payload;
      const header = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : null;
      const fields = header ? Object.keys(header) : [];
      if (JSON.stringify(fields) !== JSON.stringify(mappedFields)) {
        // Another file, other columns: a mapping from a column it does not have is dropped, and the editor offers its own.
        for (const sourceField of Object.keys(mapping)) if (!fields.includes(sourceField)) delete mapping[sourceField];
        mappingView.replaceChildren();
        mappedFields = fields;
      }
      if (header && !mappingView.children.length) {
        const from = autopsyChoice("mapping_from", fields, "", true);
        const to = autopsyChoice("mapping_to", autopsy.catalog.mapping_fields, "", true);
        const list = node("div", { "aria-live": "polite" });
        const renderMappings = () => list.replaceChildren(...Object.entries(mapping).map(([sourceField, target]) => node("p", {}, [node("bdi", { text: `${sourceField} → ${target}` }), button(SOCifyLocale.text("إزالة الربط"), () => {
          delete mapping[sourceField];
          renderMappings();
          markChanged();
          from.input.focus();
        })])));
        mappingView.append(node("fieldset", {}, [node("legend", { text: SOCifyLocale.text("ربط حقول المصدر بالحقول الموحّدة") }), field(SOCifyLocale.text("حقل المصدر"), from.control), field(SOCifyLocale.text("الحقل الموحّد"), to.control), button(SOCifyLocale.text("إضافة ربط حقل"), () => {
          try {
            mapping[from.input.autopsyValue()] = to.input.autopsyValue();
            renderMappings();
            markChanged();
          } catch (error) { handleError(error); }
        }), list]));
        renderMappings();
        from.input.required = false;
        to.input.required = false;
      }
      confirmed = identity();
      commit.hidden = false;
      commit.disabled = false;
    } catch (error) { preview.replaceChildren(node("p", { class: "notice", role: "alert", text: autopsyImportRefusal(error) })); commit.disabled = true; }
    finally { previewButton.disabled = false; }
  }, "ghost");
  const quickImportButton = button(SOCifyLocale.text("استيراد وفحص فوري"), async () => {
    quickImportButton.disabled = true;
    try {
      await api(`/api/cases/${caseId}/imports`, { method: "POST", body: body() });
      await autopsyCase(caseId);
    } catch (error) {
      preview.replaceChildren(node("p", { class: "notice", role: "alert", text: autopsyImportRefusal(error) }));
    } finally {
      quickImportButton.disabled = false;
    }
  }, "primary");
  form.append(node("div", { class: "action-row span-2" }, [quickImportButton, previewButton, commit]), mappingView, preview);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (confirmed !== identity()) return;
    commit.disabled = true;
    try { await api(`/api/cases/${caseId}/imports`, { method: "POST", body: body() }); await autopsyCase(caseId); }
    catch (error) { preview.replaceChildren(node("p", { class: "notice", role: "alert", text: autopsyImportRefusal(error) })); commit.disabled = false; }
  });
  return form;
}

// A source's own actions, each named with the source (several sources share one table). A retired source has none: its
// key, stored credential and address are gone and it cannot be resumed.
function autopsySourceActions(caseId, item) {
  if (item.retired_at) return "—";
  const path = `/api/sources/${item.id}`;
  const named = (control) => autopsyRowAction(control, item.name);
  const edit = button(SOCifyLocale.text("تعديل المصدر"), () => {
    const form = autopsyForm({
      name: { required: true, max: 100, label: SOCifyLocale.text("اسم مصدر SIEM") },
      endpoint: { max: 500, label: SOCifyLocale.text("رابط السحب المباشر (اختياري)") },
      credential: { max: 512, label: SOCifyLocale.text("رمز مصادقة جديد للسحب (اختياري)") },
    }, async (values) => {
      const body = { ...values, endpoint: values.endpoint || null };
      if (remove?.checked) body.credential = null;
      try { await api(path, { method: "PATCH", body }); }
      catch (error) {
        // The stored credential is never sent to a new address: the server asks for it again (or for its removal).
        if (error.code === "SOURCE_CREDENTIAL_REQUIRED") { credential.required = true; hint.hidden = false; credential.focus(); }
        throw error;
      }
      SOCifyDrafts.saved(form);
      dialog.close();
      await autopsyCase(caseId);
    }, { name: item.name, endpoint: item.endpoint });
    const credential = form.querySelector('[name="credential"]');
    const endpoint = form.querySelector('[name="endpoint"]');
    credential.type = "password";
    credential.autocomplete = "new-password";
    endpoint.dir = "ltr";
    // A source that holds a credential: a new address needs the credential again, or its removal, before it is saved.
    const hint = node("p", { class: "field-hint span-2", role: "note", id: uniqueId("source-credential-hint"), hidden: true, text: SOCifyLocale.text("تغيّر العنوان: أدخل رمز المصادقة من جديد أو احذف المحفوظ؛ لا يُرسل الرمز المحفوظ إلى عنوان جديد.") });
    const remove = item.credentials_stored ? node("input", { type: "checkbox", name: "remove_credential" }) : null;
    if (remove) {
      credential.closest("label").after(field(SOCifyLocale.text("حذف رمز المصادقة المحفوظ"), remove, true), hint);
      credential.setAttribute("aria-describedby", hint.id);
      const sync = () => {
        const moved = (endpoint.value.trim() || null) !== (item.endpoint || null);
        hint.hidden = !moved;
        credential.required = moved && !remove.checked;
        credential.disabled = remove.checked;
      };
      endpoint.addEventListener("input", sync);
      remove.addEventListener("change", sync);
    }
    const dialog = autopsyModal(SOCifyLocale.text("تعديل المصدر"), form);
  }, "ghost");
  const rotate = button(SOCifyLocale.text("تجديد مفتاح الإرسال"), async () => {
    if (!confirm(SOCifyLocale.template`تجديد مفتاح الإرسال للمصدر ${isolated(item.name)}؟ سيتوقف المفتاح السابق فورًا.`)) return;
    rotate.disabled = true;
    try {
      const updated = await api(`${path}/rotate-key`, { method: "POST", body: {} });
      autopsyModal(SOCifyLocale.text("انسخ مفتاح الإرسال الجديد"), node("pre", { dir: "ltr", text: `X-SOCify-Source-Key: ${updated.ingest_key}` }));
    } catch (error) { handleError(error); }
    finally { rotate.disabled = false; }
  }, "ghost");
  const toggle = button(SOCifyLocale.text(item.is_active ? "إيقاف استقبال السجلات" : "استئناف استقبال السجلات"), async () => {
    if (item.is_active && !confirm(SOCifyLocale.template`إيقاف الاستقبال من المصدر ${isolated(item.name)}؟ ستبقى السجلات السابقة محفوظة، ويمكن استئنافه لاحقًا.`)) return;
    toggle.disabled = true;
    try {
      await api(path, item.is_active ? { method: "DELETE" } : { method: "PATCH", body: { is_active: true } });
      await autopsyCase(caseId);
    } catch (error) { handleError(error); }
    finally { toggle.disabled = false; }
  }, "ghost");
  // Pausing can be undone; retiring cannot, and the question says so before anything is erased.
  const retire = button(SOCifyLocale.text("إنهاء المصدر نهائيًا"), async () => {
    if (!confirm(SOCifyLocale.template`إنهاء المصدر ${isolated(item.name)} نهائيًا؟ يُحذف مفتاح الإرسال ورمز المصادقة المحفوظ والعنوان، ولا يمكن التراجع عن ذلك؛ يبقى اسمه وسجلاته السابقة.`)) return;
    retire.disabled = true;
    try {
      await api(`${path}/retire`, { method: "POST", body: {} });
      await autopsyCase(caseId);
    } catch (error) { handleError(error); }
    finally { retire.disabled = false; }
  }, "ghost");
  // A linked MSSP account issues no ingest key and retires nothing (both would outlive the grant); the team's own
  // manager does.
  const actions = state.user?.is_delegate ? [edit, toggle] : [edit, rotate, toggle, retire];
  return node("details", {}, [named(node("summary", { text: SOCifyLocale.text("إدارة المصدر") })), node("div", { class: "action-row" }, actions.map(named))]);
}

// A source's state in words; a retired one with the day it ended.
function autopsySourceState(item) {
  if (item.retired_at) return metaLine([node("span", { "data-source-state": "retired", text: SOCifyLocale.text("أُنهي") }), timeNode(item.retired_at)], "");
  return SOCifyLocale.text(!item.is_active ? "متوقف" : item.status === "connected" ? "تم استقبال السجلات" : item.status === "failed" ? "تعذر استقبال السجلات" : "بانتظار السجلات");
}

function autopsySiemConnectorPanel(caseId, connectors) {
  const body = node("div", { class: "panel-body" });
  // A case source issues an ingest key and may pull from outside, so only a source manager configures or pulls it.
  if (autopsy.current.can_update && autopsy.current.status !== "closed" && !state.user?.is_delegate && permission("sources.manage")) {
    const nameInput = node("input", { name: "name", required: true, maxlength: 100, placeholder: "Splunk HEC / Elastic / Syslog" });
    const typeSelect = autopsySelect("type", ["http", "syslog", "cef", "windows", "linux", "web"], "http");
    const endpointInput = node("input", { name: "endpoint", maxlength: 500, placeholder: "https://siem.example/api/events" });
    const credInput = node("input", { type: "password", name: "credential", maxlength: 512, autocomplete: "off" });
    const statusBox = node("div", { class: "span-2", "aria-live": "polite" });
    const createBtn = node("button", { type: "submit", class: "button ghost", text: SOCifyLocale.text("إنشاء موصل SIEM مباشر") });
    const form = node("form", { class: "form-grid", "aria-label": SOCifyLocale.text("ربط SIEM مباشر") }, [
      field(SOCifyLocale.text("اسم مصدر SIEM"), nameInput),
      field(SOCifyLocale.text("نوع الاتصال"), typeSelect),
      field(SOCifyLocale.text("رابط السحب المباشر (اختياري)"), endpointInput),
      field(SOCifyLocale.text("رمز المصادقة للسحب (اختياري)"), credInput),
      node("div", { class: "action-row span-2" }, [createBtn]),
      statusBox,
    ]);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      createBtn.disabled = true;
      try {
        const payload = { name: nameInput.value.trim(), type: typeSelect.value };
        if (endpointInput.value.trim()) payload.endpoint = endpointInput.value.trim();
        if (credInput.value.trim()) payload.credential = credInput.value.trim();
        const created = await api(`/api/cases/${caseId}/siem-connectors`, { method: "POST", body: payload });
        // The address and the header are read left to right in either language (as in the sources table and the
        // rotated-key dialog): in an Arabic sentence the address keeps its leading slash, and a key ending in "-" keeps it.
        autopsyModal(SOCifyLocale.text("تم إنشاء موصل SIEM - انسخ مفتاح الإرسال لمرة واحدة"), node("div", {}, [
          node("p", {}, sentenceNodes(SOCifyLocale.text("رابط الاستقبال: {0}"), [ltrText(created.ingest_url, { class: "mono" })])),
          node("p", { text: SOCifyLocale.text("أرسل سجلات JSON / NDJSON / CEF / Syslog / Windows XML عبر الترويسة X-SOCify-Source-Key أو Authorization: Splunk <key>:") }),
          node("pre", { dir: "ltr", text: `X-SOCify-Source-Key: ${created.ingest_key}` }),
        ]));
        await autopsyCase(caseId);
      } catch (error) {
        statusBox.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message }));
      } finally {
        createBtn.disabled = false;
      }
    });
    body.append(node("details", { class: "import-options" }, [node("summary", { text: SOCifyLocale.text("إضافة مصدر SIEM") }), form]));
  }
  const items = connectors?.items || [];
  if (items.length) {
    const cols = [
      { label: SOCifyLocale.text("المصدر"), value: (item) => userText(item.name) },
      { label: SOCifyLocale.text("النوع"), value: "type" },
      { label: SOCifyLocale.text("الحالة"), value: autopsySourceState },
      { label: SOCifyLocale.text("السجلات المستقبلة"), value: "rows_ingested" },
      // A path read left to right: in the Arabic table its leading slash stays at its start.
      { label: SOCifyLocale.text("نقطة الاستقبال"), value: (item) => (item.retired_at ? "—" : ltrText(`/api/sources/${item.id}/ingest`, { class: "mono" })) },
      {
        label: SOCifyLocale.text("سحب فوري"),
        value: (item) => (item.is_active && item.endpoint && autopsy.current.can_update && autopsy.current.status !== "closed" && permission("sources.manage"))
          ? autopsyRowAction(button(SOCifyLocale.text("سحب السجلات الآن"), async () => {
              try {
                await api(`/api/cases/${caseId}/siem-connectors/${item.id}/pull`, { method: "POST", body: {} });
                await autopsyCase(caseId);
              } catch (error) { handleError(error); }
            }, "ghost"), item.name)
          : item.endpoint ? "—" : "Webhook",
      },
    ];
    if (permission("sources.manage")) cols.push({ label: SOCifyLocale.text("الإجراءات"), value: (item) => autopsySourceActions(caseId, item) });
    body.append(table(cols, items));
  }
  return body.childElementCount ? panel(SOCifyLocale.text("ربط SIEM مباشر بالقضية"), body, Boolean(items.length)) : null;
}

async function autopsyLogsPanel(caseId) {
  const query = new URLSearchParams(window.location.search).get("q") || "";
  const page = Math.max(1, Number(new URLSearchParams(window.location.search).get("page")) || 1);
  const selectedJob = new URLSearchParams(window.location.search).get("job_id") || "";
  const jobFilter = selectedJob ? `&job_id=${encodeURIComponent(selectedJob)}` : "";
  const [data, imports, connectors] = await Promise.all([api(`/api/cases/${caseId}/logs?q=${encodeURIComponent(query)}&page=${page}${jobFilter}`), api(`/api/cases/${caseId}/imports`), optional(api(`/api/cases/${caseId}/siem-connectors`), { items: [] })]);
  const root = node("div", { class: "case-content" });
  const latest = imports.items[0];
  if (latest && ["completed", "completed_with_errors"].includes(latest.status)) {
    root.append(node("section", { class: "import-result", role: "status", "aria-label": SOCifyLocale.text("نتيجة الاستيراد") }, [
      node("strong", { "data-user-content": true, text: latest.original_filename || latest.filename }),
      node("p", {}, metaLine([SOCifyLocale.template`${latest.accepted} مقبول`, SOCifyLocale.template`${latest.rejected} مرفوض`, SOCifyLocale.template`${latest.skipped} متكرر`], "")),
      latest.accepted > 0 ? linkedButton(SOCifyLocale.text("مراجعة التنبيهات"), `/monitoring?case_id=${caseId}&channel=${["closed", "cancelled"].includes(autopsy.current.status) ? "closed" : ["new", "open", "triaged"].includes(autopsy.current.status) ? "main" : "investigation"}`, "primary") : null,
    ]));
  }
  if (autopsy.current.can_update && autopsy.current.status !== "closed") root.append(panel(SOCifyLocale.text("استيراد مرتبط بالقضية"), node("div", { class: "panel-body" }, autopsyImportForm(caseId)), true));
  const connectorPanel = autopsySiemConnectorPanel(caseId, connectors);
  if (connectorPanel) root.append(connectorPanel);
  // Every import row repeats the same controls: each is named with its file, so a list of buttons tells them apart.
  const jobName = (job) => job.original_filename || job.filename;
  const jobColumns = [{ label: SOCifyLocale.text("الملف"), value: (job) => userText(job.original_filename || job.filename) }, { label: SOCifyLocale.text("الحالة"), value: (job) => autopsyImportStatus(job.status) }, { label: SOCifyLocale.text("مقبول"), value: "accepted" }, { label: SOCifyLocale.text("مرفوض"), value: "rejected" }, { label: SOCifyLocale.text("متكرر"), value: "skipped" }, { label: SOCifyLocale.text("الأصل", "file"), value: (job) => permission("evidence.download") ? autopsyRowAction(linkedButton(SOCifyLocale.text("تنزيل الأصل"), `/api/cases/${caseId}/imports/${job.id}/original`), jobName(job)) : "—" }, { label: SOCifyLocale.text("التفاصيل"), value: (job) => autopsyRowAction(button(SOCifyLocale.text("حالة الاستيراد"), async () => {
    try {
      const result = await api(`/api/cases/${caseId}/imports/${job.id}`);
      const content = node("div", {}, [node("p", {}, metaLine([metaPair(SOCifyLocale.text("الحالة"), autopsyImportStatus(result.status)), SOCifyLocale.template`${result.accepted} مقبول`, SOCifyLocale.template`${result.rejected} مرفوض`], "")), node("p", {}, metaPair("SHA-256", node("bdi", { dir: "ltr", class: "mono", text: result.content_hash }))), autopsyImportErrors(result)]);
      if (autopsy.current.can_update && ["queued", "processing", "interrupted"].includes(result.status)) content.append(button(SOCifyLocale.text("إلغاء الاستيراد"), async () => { try { await api(`/api/cases/${caseId}/imports/${job.id}/cancel`, { method: "POST", body: {} }); await autopsyCase(caseId); } catch (error) { handleError(error); } }));
      if (autopsy.current.can_update && ["failed", "interrupted", "cancelled"].includes(result.status)) content.append(button(SOCifyLocale.text("استئناف الاستيراد"), async () => { try { await api(`/api/cases/${caseId}/imports/${job.id}/resume`, { method: "POST", body: {} }); await autopsyCase(caseId); } catch (error) { handleError(error); } }));
      autopsyModal(SOCifyLocale.text("حالة الأصل ومهمة المعالجة"), content);
    } catch (error) { handleError(error); }
  }), jobName(job)) }];
  jobColumns.push({ label: SOCifyLocale.text("الإصدار المشتق"), value: (job) => metaLine([job.active_version ? SOCifyLocale.text("فعال") : SOCifyLocale.text("تاريخي"), job.restricted ? SOCifyLocale.text("وصول مقيد") : null], "") }, { label: SOCifyLocale.text("النطاق"), value: (job) => autopsyRowAction(linkedButton(SOCifyLocale.text("سجلات هذه النسخة"), autopsyCaseURL(caseId, { tab: "logs", job_id: job.id, page: null })), jobName(job)) });
  if (autopsy.current.can_manage) jobColumns.push({ label: SOCifyLocale.text("إدارة النسخة والدفعة"), value: (job) => autopsyRowAction(autopsyAction(SOCifyLocale.text("إدارة الدفعة"), async () => {
    const members = node("select", { multiple: true, "aria-label": SOCifyLocale.text("أعضاء الدفعة") }, autopsy.team.members.filter((member) => member.is_active).map((member) => node("option", { value: member.id, selected: job.batch_members?.includes(member.id), text: `${member.name} | ${autopsyLabel(member.role)}` })));
    const content = node("div");
    const form = autopsyForm({ scope: { required: true, choices: ["team", "restricted"] }, reason: { required: true, max: 1000 } }, async (body) => { await api(`/api/cases/${caseId}/imports/${job.id}/access`, { method: "PUT", body: { restricted: body.scope === "restricted", members: [...members.selectedOptions].map((option) => Number(option.value)), reason: body.reason } }); await autopsyCase(caseId); }, { scope: job.restricted ? "restricted" : "team" });
    form.prepend(field(SOCifyLocale.text("أعضاء مخولون عند تقييد الدفعة؛ يبقى مالك الأصل والمدير مخولين"), members)); content.append(form);
    if (!job.active_version && ["completed", "completed_with_errors"].includes(job.status) && job.accepted > 0) content.append(autopsyForm({ reason: { required: true, max: 1000 } }, async (body) => { await api(`/api/cases/${caseId}/imports/${job.id}/activate`, { method: "POST", body: { ...body, version: autopsy.current.version } }); await autopsyCase(caseId); }));
    autopsyModal(SOCifyLocale.text("نطاق الدفعة وتفعيل النسخة؛ أعد فحص القواعد بعد التفعيل"), content);
  }), jobName(job)) });
  if (selectedJob) root.append(node("p", { text: SOCifyLocale.text("تعرض سجلات نسخة محددة، وقد تكون تاريخية.") }), linkedButton(SOCifyLocale.text("عرض النسخ الفعالة"), autopsyCaseURL(caseId, { tab: "logs", job_id: null, page: null })));
  if (imports.items.length) {
    // The server sends the imports a page at a time (newest 100 first): "Show more" brings older ones under the list.
    let importPage = 1;
    const jobsTable = (items) => { const jobs = table(jobColumns, items); jobs.classList.add("import-jobs"); return jobs; };
    const nextImports = () => api(`/api/cases/${caseId}/imports?page=${++importPage}`).then((answer) => ({ items: answer.items, more: answer.has_more }));
    const describe = (items) => (items.length < imports.total ? SOCifyLocale.template`يُعرض ${items.length} من ${imports.total}` : null);
    root.append(panel(SOCifyLocale.text("أصول الاستيراد والمعالجة"), pagedList(jobsTable, { items: imports.items, more: imports.has_more }, nextImports, SOCifyLocale.text("عرض استيرادات أقدم"), describe), true));
  }
  const search = node("input", { type: "search", name: "q", dir: "auto", value: query, maxlength: 200 });
  const form = node("form", { class: "filter-row", "aria-label": SOCifyLocale.text("بحث سجلات القضية") }, [field(SOCifyLocale.text("عنوان أو عنوان شبكة أو مستخدم أو مضيف"), search), node("button", { type: "submit", class: "button ghost", text: SOCifyLocale.text("بحث السجلات") })]);
  form.addEventListener("submit", (event) => { event.preventDefault(); window.location.assign(autopsyCaseURL(caseId, { tab: "logs", q: search.value, page: null })); });
  const exports = node("div", { class: "action-row" });
  if (data.total > 0 && permission("cases.export")) for (const format of ["csv", "json", "jsonl"]) {
    exports.append(linkedButton(metaLine([node("bdi", { dir: "ltr", text: format.toUpperCase() }), SOCifyLocale.text("بيانات وصفية محجوبة")], ""), `/api/cases/${caseId}/logs/export?format=${format}&redacted=1&q=${encodeURIComponent(query)}${jobFilter}`));
    if (permission("evidence.download")) exports.append(linkedButton(metaLine([node("bdi", { dir: "ltr", text: format.toUpperCase() }), SOCifyLocale.text("غير منقّح")], ""), `/api/cases/${caseId}/logs/export?format=${format}&redacted=0&q=${encodeURIComponent(query)}${jobFilter}`));
  }
  const columns = [{ label: SOCifyLocale.text("وقت الحدث"), value: (row) => row.normalized_fields.event_time_known === false ? SOCifyLocale.text("غير متوفر؛ محفوظ وقت الإدخال") : timeNode(row.event_time) }, { label: SOCifyLocale.text("العنوان"), value: (row) => (row.title ? userText(row.title) : "—") }, { label: SOCifyLocale.text("المصدر"), value: (row) => (row.source ? userText(row.source) : "—") }, { label: SOCifyLocale.text("الخطورة"), value: (row) => autopsyBadge(row.severity) }, { label: SOCifyLocale.text("فحص"), value: (row) => autopsyRowAction(button(SOCifyLocale.text("تفاصيل السجل"), async () => { try { const detail = await api(`/api/cases/${caseId}/logs/${row.id}`); autopsyModal(SOCifyLocale.text("السجل الخام والمطبع"), node("pre", { text: JSON.stringify(detail, null, 2) })); } catch (error) { handleError(error); } }), row.title || String(row.id)) }];
  const tableContent = node("div", { class: "panel-body" }, [form, exports, node("p", {}, metaLine([SOCifyLocale.template`${data.total_relation === "gte" ? SOCifyLocale.text("على الأقل ") : ""}${data.total} سجل في نطاق البحث`, data.total_relation === "gte" ? SOCifyLocale.text("الحد الأدنى للعدد يحافظ على سرعة البحث؛ تستمر الصفحات التالية") : null], "")), data.items.length ? table(columns, data.items) : emptyState(SOCifyLocale.text("لا سجلات في النطاق"),null)]);
  if (page > 1) tableContent.append(linkedButton(SOCifyLocale.text("السجلات السابقة"), autopsyCaseURL(caseId, { tab: "logs", page: page - 1 })));
  if (data.has_next ?? (page * data.limit < data.total)) tableContent.append(linkedButton(SOCifyLocale.text("السجلات التالية"), autopsyCaseURL(caseId, { tab: "logs", page: page + 1 })));
  if (data.items.length && autopsy.current.can_update && autopsy.current.status !== "closed") {
    tableContent.append(autopsyForm({ event_id: { required: true, choices: data.items.map((item) => ({ value: item.id, label: `${item.title} | ${item.event_id}` })) } }, async (body) => {
      await api(`/api/cases/${caseId}/logs/${body.event_id}/exhibit`, { method: "POST", body: {} });
      await autopsyCase(caseId);
    }));
  }
  root.append(panel(SOCifyLocale.text("مستكشف سجلات القضية"), tableContent, true));
  if (imports.items.some((job) => AUTOPSY_LIVE_IMPORTS.includes(job.status))) {
    let remaining = 60;
    const poll = async () => {
      if (!root.isConnected || remaining-- <= 0) return;
      try {
        const latest = await api(`/api/cases/${caseId}/imports`, { background: true });
        if (JSON.stringify(latest.items.map((job) => [job.id, job.status, job.progress])) !== JSON.stringify(imports.items.map((job) => [job.id, job.status, job.progress]))) { await autopsyCase(caseId); return; }
        window.setTimeout(poll, 1500);
      } catch (error) { handleError(error); }
    };
    window.setTimeout(poll, 1500);
  }
  return root;
}

window.SOCifyAutopsy.logs = autopsyLogsPanel;
