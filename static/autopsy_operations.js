"use strict";

function autopsyAction(label, action, style = "ghost") {
  const control = button(label, async () => {
    control.disabled = true;
    try { await action(); } catch (error) { handleError(error); }
    finally { control.disabled = false; }
  }, style);
  return control;
}

async function autopsyReadJSON(input, maximum = 2 * 1024 * 1024) {
  const file = input.files?.[0];
  if (!file || file.size > maximum) throw new Error(SOCifyLocale.text("اختر ملف JSON محليًا ضمن حد الحجم المعلن"));
  // The browser's own parser message is English engine text ("Unexpected token…"): the form shows the sentence instead.
  try { return JSON.parse(await file.text()); }
  catch (error) { if (error instanceof SyntaxError) throw new Error(SOCifyLocale.text("الملف ليس JSON صالحًا")); throw error; }
}

function autopsyIntelligenceVerdict(value) {
  return SOCifyLocale.text({ malicious: "خبيث", benign: "حميد", suspicious: "مشتبه", unknown: "غير معروف" }[value] || "غير معروف");
}

function autopsyIntelligenceStatus(value) {
  return SOCifyLocale.text({ matched: "تطابق مع المصادر", no_match: "لا يوجد تطابق", not_configured: "لا توجد مصادر مفعلة" }[value] || "غير معروف");
}

function autopsyEnrichmentDetails(result) {
  const t = SOCifyLocale.text;
  const value = item => node("bdi", { dir: "auto", "data-user-content": "true", text: item ?? "—" });
  const facts = (caption, rows) => node("table", { class: "alert-property-table" }, [node("caption", { text: caption }), node("tbody", {}, rows.map(([label, item]) => node("tr", {}, [node("th", { scope: "row", text: label }), node("td", {}, value(item))])))]);
  const confidence = item => item === null || item === undefined ? "—" : new Intl.NumberFormat(SOCifyLocale.locale, { style: "percent" }).format(item / 100);
  const matches = result.matches || [];
  const root = node("div", { class: "enrichment-detail" }, facts(t("نتيجة الفحص"), [
    [t("المؤشر"), result.value], [t("الحالة"), autopsyIntelligenceStatus(result.status)],
    [t("تصنيف المصدر"), autopsyIntelligenceVerdict(result.verdict)], [t("الثقة"), confidence(result.confidence)],
    [t("وقت الفحص"), result.checked_at ? timeNode(result.checked_at) : "—"]
  ]));
  if (new Set(matches.map(item => item.verdict).filter(item => item !== "unknown")).size > 1) root.append(node("p", { class: "notice", text: t("نتائج متعارضة") }));
  for (const match of matches) {
    const rows = [[t("المصدر"), match.source], [t("المؤشر"), match.value], [t("تصنيف المصدر"), autopsyIntelligenceVerdict(match.verdict)], [t("الثقة"), confidence(match.confidence)], [t("الرخصة وحق الاستخدام"), match.license]];
    if (match.country) rows.push([t("الدولة"), match.country]);
    if (match.asn) rows.push(["ASN", match.asn]);
    if (match.valid_from) rows.push([t("بدء صلاحية المؤشر"), timeNode(match.valid_from)]);
    if (match.valid_until) rows.push([t("انتهاء صلاحية المؤشر"), timeNode(match.valid_until)]);
    if (match.expires_at) rows.push([t("انتهاء صلاحية المصدر"), timeNode(match.expires_at)]);
    if (match.notes) rows.push([t("ملاحظة"), match.notes]);
    root.append(facts(match.name, rows));
    if (match.sha256) root.append(node("details", {}, [node("summary", { text: t("بصمة المصدر") }), node("p", {}, value(match.sha256))]));
  }
  if (result.matches_truncated) root.append(node("p", { class: "notice", text: t("تُعرض أول 100 نتيجة مطابقة") }));
  return root;
}

Object.assign(autopsyLabels, { source: SOCifyLocale.text("المصدر"), license: SOCifyLocale.text("الرخصة وحق الاستخدام"), version: SOCifyLocale.text("الإصدار"), format: SOCifyLocale.text("الصيغة"), minutes: SOCifyLocale.text("مهلة الاستجابة بالدقائق"), mode: SOCifyLocale.text("تقويم الاحتساب"), timezone: SOCifyLocale.text("المنطقة الزمنية"), start_hour: SOCifyLocale.text("ساعة بدء العمل"), end_hour: SOCifyLocale.text("ساعة انتهاء العمل"), weekdays: SOCifyLocale.text("أيام العمل"), mon_fri: SOCifyLocale.text("الاثنين إلى الجمعة"), sun_thu: SOCifyLocale.text("الأحد إلى الخميس"), "24x7": SOCifyLocale.text("كل ساعات الأسبوع"), business: SOCifyLocale.text("ساعات العمل"), recipe_id: SOCifyLocale.text("وصفة الجمع"), collector_id: SOCifyLocale.text("الجامع المخول"), tool: SOCifyLocale.text("أداة الجمع وإصدارها"), collected_at: SOCifyLocale.text("وقت الجمع"), executive_summary: SOCifyLocale.text("الملخص التنفيذي المراجع"), lessons: SOCifyLocale.text("الدروس والتوصيات"), override_reason: SOCifyLocale.text("سبب استثناء المراجعة المستقلة للمدير"), unverified: SOCifyLocale.text("لم يُتحقق منه"), group: SOCifyLocale.text("مجموعة التنبيهات"), suppressed_until: SOCifyLocale.text("إخفاء الإشعار حتى") });

function autopsySigmaSummary(compiled, fixtures, caption = SOCifyLocale.text("نتيجة اختبار القاعدة")) {
  const t = SOCifyLocale.text;
  const value = item => node("bdi", { dir: "auto", "data-user-content": "true", text: String(item) });
  const operators = { equals: "يساوي", contains: "يحتوي على", starts_with: "يبدأ بـ", ends_with: "ينتهي بـ", cidr: "ضمن الشبكة", exists: "وجود الحقل" };
  const condition = item => {
    if (item.logic) return node("div", {}, [node("strong", { text: t({ and: "جميع الشروط", or: "أحد الشروط", not: "استبعاد الشرط" }[item.logic]) }), node("ul", {}, item.conditions.map(child => node("li", {}, condition(child))))]);
    return node("div", {}, [node("strong", { text: autopsyLabel(item.field) }), document.createTextNode(` ${t(operators[item.operator] || item.operator)} `), value(typeof item.value === "boolean" ? t(item.value ? "نعم" : "لا") : item.value)]);
  };
  const source = compiled.logsource.category === "socify_normalized" ? t("سجلات القضية") : compiled.logsource.service === "sysmon" ? "Windows Sysmon" : "Linux auth";
  const rows = [[t("الاسم"), value(compiled.title)], [t("الخطورة"), autopsyBadge(compiled.level)], [t("المصدر"), value(source)], [t("شروط المطابقة"), condition(compiled.dsl.condition)]];
  if (fixtures) rows.push([t("أمثلة مطابقة اجتازت الاختبار"), value(fixtures.positive.length)], [t("أمثلة غير مطابقة اجتازت الاختبار"), value(fixtures.negative.length)]);
  if (compiled.dsl.mitre_ids.length) rows.push(["MITRE ATT&CK", metaLine(compiled.dsl.mitre_ids.map((id) => node("bdi", { dir: "ltr", text: id })), "")]);
  return node("div", { class: "sigma-summary" }, node("table", { class: "alert-property-table" }, [node("caption", { text: caption }), node("tbody", {}, rows.map(([label, content]) => node("tr", {}, [node("th", { scope: "row", text: label }), node("td", {}, content)])))]));
}

autopsyLabels.rule_id = SOCifyLocale.text("القاعدة المنشورة");
autopsyLabels.origin = SOCifyLocale.text("المصدر");
let autopsyLibraryRequest = 0, autopsyLibraryRendered = 0;

window.SOCifyAutopsy.library = async ({ refresh = false, savedForm = null } = {}) => {
  const request = ++autopsyLibraryRequest;
  if (!refresh) begin("analysis-library");
  const root = node("div", {}, pageHead(SOCifyLocale.text("مكتبة القواعد"), null));
  const bundles = await api("/api/autopsy/intelligence");
  root.append(panel(SOCifyLocale.text("إصدارات مصادر TI و GeoIP"), table([{ label: SOCifyLocale.text("الاسم"), value: (row) => userText(row.name) }, { label: SOCifyLocale.text("الإصدار"), value: (row) => ltrText(row.version) }, { label: SOCifyLocale.text("المصدر والرخصة"), value: (row) => metaLine([node("bdi", { dir: "auto", text: row.source }), node("bdi", { dir: "auto", text: row.license })], "") }, { label: SOCifyLocale.text("المؤشرات"), value: "entries" }, { label: SOCifyLocale.text("الصلاحية"), value: (row) => timeNode(row.expires_at) }, { label: SOCifyLocale.text("التفعيل"), value: (row) => row.active ? SOCifyLocale.text("الإصدار المختار") : permission("intel.manage") ? autopsyAction(SOCifyLocale.text("تفعيل الإصدار"), async () => { await api(`/api/autopsy/intelligence/${row.id}/activate`, { method: "POST", body: {} }); await window.SOCifyAutopsy.library({ refresh: true }); }) : SOCifyLocale.text("غير مختار") }], bundles.items), true));
  if (permission("intel.manage")) {
    const file = node("input", { type: "file", accept: ".json,application/json", required: true, "aria-label": SOCifyLocale.text("حزمة TI المحلية") });
    const form = autopsyForm({ name: { required: true, max: 160 }, version: { required: true, max: 80 }, source: { required: true, max: 500 }, license: { required: true, max: 500 }, expires_at: { required: true, timestamp: true }, format: { required: true, choices: bundles.formats } }, async (body) => {
      const intent = await autopsyWriteIntent("intel-import", { ...body, content: await autopsyReadJSON(file) }, { preserveBaseVersion: false });
      await api("/api/autopsy/intelligence", { method: "POST", headers: { "Idempotency-Key": intent.key }, body: intent.body });
      try { await window.SOCifyAutopsy.library({ refresh: true, savedForm: form }); }
      catch (_) { throw new Error(SOCifyLocale.text("حُفظ المصدر. تعذر تحديث القائمة؛ أعد المحاولة.")); }
      intent.acknowledged();
    });
    form.dataset.libraryForm = "intelligence";
    form.prepend(field(metaLine([SOCifyLocale.text("ملف JSON محلي"), SOCifyLocale.text("حتى 2 MiB")], ""), file));
    root.append(panel(SOCifyLocale.text("استيراد إصدار محلي جديد"), node("div", { class: "panel-body" }, [node("p", { text: SOCifyLocale.text("flat: قائمة type/value/verdict/confidence؛ geoip: CIDR مع country أو asn. STIX يدعم مساواة مؤشر مفرد، و MISP Attribute بأنواع معلنة. يلزم التفعيل بعد الاستيراد؛ لا تتضمن المنصة قاعدة سمعة مرخصة جاهزة.") }), form]), true));
  }
  if (permission("rules.manage")) {
    const rules = await api("/api/autopsy/sigma/rules");
    root.append(panel(SOCifyLocale.text("قواعد Sigma المنشورة"), table([{ label: SOCifyLocale.text("الاسم"), value: (row) => userText(row.name) }, { label: SOCifyLocale.text("الوصف"), value: row => row.description ? userText(row.description) : "—" }, { label: SOCifyLocale.text("الحالة"), value: row => SOCifyLocale.text(row.is_active ? "مفعّلة" : "غير مفعّلة") }], rules.items), true));
    const source = node("input", { type: "file", accept: ".yml,.yaml,text/yaml", required: true, "aria-label": SOCifyLocale.text("ملف Sigma") });
    const fixtures = node("input", { type: "file", accept: ".json,application/json", required: true, "aria-label": SOCifyLocale.text("اختبارات القاعدة") });
    const preview = node("div", { "aria-live": "polite", class: "span-2 sigma-preview" });
    const previewError = node("p", { class: "notice span-2", role: "alert", hidden: true });
    const currentPreview = node("div", { class: "span-2" });
    let revision = 0;
    const rule = autopsyChoice("rule_id", rules.items.map((item) => ({ value: item.id, label: item.name })));
    const invalidate = () => { revision += 1; preview.replaceChildren(); previewError.hidden = true; previewError.textContent = ""; };
    source.addEventListener("change", invalidate);
    fixtures.addEventListener("change", invalidate);
    rule.input.addEventListener("input", () => { invalidate(); currentPreview.replaceChildren(); loadCurrent.hidden = true; });
    const compile = async () => {
      if (!source.files[0] || source.files[0].size > 65536) throw new Error(SOCifyLocale.text("ملف Sigma مطلوب وبحد 64 KiB"));
      const selectedSource = source.files[0];
      const selectedFixtures = fixtures.files[0];
      if (!selectedFixtures || selectedFixtures.size > 512 * 1024) throw new Error(SOCifyLocale.text("ملف اختبارات القاعدة مطلوب وبحد 512 KiB"));
      try { return { source: await selectedSource.text(), fixtures: JSON.parse(await selectedFixtures.text()) }; }
      catch (error) { if (error instanceof SyntaxError) throw new Error(SOCifyLocale.text("ملف اختبارات القاعدة ليس JSON صالحًا")); throw error; }
    };
    const form = autopsyForm({ reason: { required: true, max: 1000 } }, async (body) => {
      const controls = [...form.querySelectorAll("input,button")].filter(control => !control.disabled);
      controls.forEach(control => { control.disabled = true; });
      let intent;
      try {
        const id = rule.input.autopsyValue();
        const current = rules.items.find((item) => item.id === id);
        const input = await compile();
        const payload = { ...body, ...input, ...(current ? { rule_id: id, version: current.version } : {}) };
        intent = await autopsyWriteIntent("sigma", payload);
        await api("/api/autopsy/sigma/publish", { method: "POST", headers: { "Idempotency-Key": intent.key }, body: intent.body });
        try { await window.SOCifyAutopsy.library({ refresh: true, savedForm: form }); }
        catch (_) { throw new Error(SOCifyLocale.text("حُفظت القاعدة. تعذر تحديث القائمة؛ أعد المحاولة.")); }
        intent.acknowledged();
      } catch (error) { if (error.code === "RULE_VERSION_CONFLICT") { intent?.acknowledged(); invalidate(); loadCurrent.hidden = false; } throw error; }
      finally { controls.forEach(control => { control.disabled = false; }); }
    });
    const loadCurrent = autopsyAction(SOCifyLocale.text("تحميل القاعدة الحالية"), async () => {
      const id = rule.input.autopsyValue();
      const selectedRevision = revision;
      const latest = await api("/api/autopsy/sigma/rules");
      const current = latest.items.find(item => item.id === id);
      if (!current) throw new Error(SOCifyLocale.text("القاعدة غير متاحة"));
      const result = await api("/api/autopsy/sigma/compile", { method: "POST", body: { source: current.source, fixtures: current.fixtures } });
      if (selectedRevision !== revision) return;
      rules.items = latest.items;
      invalidate();
      currentPreview.replaceChildren(autopsySigmaSummary(result.compiled, null, SOCifyLocale.text("القاعدة المنشورة حاليًا")));
      form.querySelector('[role="alert"]').hidden = true;
      loadCurrent.hidden = true;
    });
    loadCurrent.hidden = true;
    form.dataset.libraryForm = "sigma";
    form.prepend(field(SOCifyLocale.text("مصدر Sigma"), source), field(metaLine([SOCifyLocale.text("اختبارات القاعدة"), node("bdi", { dir: "ltr", text: "JSON" })], ""), fixtures), field(metaLine([SOCifyLocale.text("تحديث قاعدة منشورة"), SOCifyLocale.text("اختياري")], ""), rule.control));
    form.append(autopsyAction(SOCifyLocale.text("تحقق من الترجمة والاختبارات دون نشر"), async () => {
      invalidate();
      const selectedRevision = revision;
      try {
        const input = await compile();
        const result = await api("/api/autopsy/sigma/compile", { method: "POST", body: input });
        if (selectedRevision === revision) preview.replaceChildren(node("p", { text: SOCifyLocale.text("اجتازت الأمثلة الإيجابية والسلبية. التحقق لا يثبت تغطية جميع التهديدات.") }), autopsySigmaSummary(result.compiled, input.fixtures));
      } catch (error) { if (selectedRevision === revision) { previewError.textContent = error.message; previewError.hidden = false; } }
    }), loadCurrent, previewError, currentPreview, preview);
    root.append(panel(SOCifyLocale.text("اختبار قاعدة ونشرها"), node("div", { class: "panel-body" }, form), true));
  }
  const yara = await api("/api/autopsy/yara");
  const yaraBody = node("div", { class: "panel-body" }, [node("p", { text: SOCifyLocale.text("حزم محلية ثابتة بإصدارات ورخص وبصمات. تنشر بعد تجميع معزول ونجاح أمثلة إيجابية وسلبية؛ لا تنزيل أو تحديث خارجي. لا يثبت غياب التطابق سلامة العينة.") }), table([{ label: SOCifyLocale.text("الاسم"), value: (row) => userText(row.name) }, { label: SOCifyLocale.text("الإصدار"), value: (row) => ltrText(row.version) }, { label: SOCifyLocale.text("المصدر والرخصة"), value: (row) => metaLine([node("bdi", { dir: "auto", text: row.origin }), node("bdi", { dir: "auto", text: row.license })], "") }, { label: "SHA-256", value: (row) => ltrText(row.sha256) }], yara.items)]);
  if (permission("rules.manage")) {
    const packFile = node("input", { type: "file", accept: ".yar,.yara,text/plain", required: true, "aria-label": SOCifyLocale.text("ملف قواعد YARA") });
    const fixtureFile = node("input", { type: "file", accept: ".json,application/json", required: true, "aria-label": SOCifyLocale.text("أمثلة YARA الاصطناعية") });
    const form = autopsyForm({ name: { required: true, max: 120 }, version: { required: true, integer: true, min: 1, max: 1000000 }, origin: { required: true, max: 1000 }, license: { required: true, max: 500 } }, async (body) => { if (!packFile.files[0] || packFile.files[0].size > 65536) throw new Error(SOCifyLocale.text("ملف YARA مطلوب بحد 64 KiB")); await api("/api/autopsy/yara", { method: "POST", body: { ...body, source: await packFile.files[0].text(), fixtures: await autopsyReadJSON(fixtureFile, 768 * 1024) } });
      // Saved: a failed reload says so rather than inviting a second save, which the server refuses as an existing version.
      try { await window.SOCifyAutopsy.library({ refresh: true, savedForm: form }); }
      catch (_) { throw new Error(SOCifyLocale.text("حُفظت الحزمة. تعذر تحديث القائمة؛ أعد المحاولة.")); }
    });
    form.dataset.libraryForm = "yara";
    form.prepend(field(metaLine([SOCifyLocale.text("قواعد YARA محلية"), SOCifyLocale.text("حتى 64 KiB")], ""), packFile), field(SOCifyLocale.text("fixtures JSON: positive و negative، كل قائمة عينات base64 اصطناعية"), fixtureFile));
    yaraBody.append(form);
  }
  root.append(panel(SOCifyLocale.text("حزم YARA المحلية"), yaraBody, true));
  if (permission("cases.create") && permission("evidence.add")) {
    const file = node("input", { type: "file", accept: ".zip,application/zip", required: true, "aria-label": SOCifyLocale.text("حزمة قضية محلية") });
    const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
    const form = node("form", { class: "form-grid" }, [field(metaLine([SOCifyLocale.text("حزمة ZIP محلية"), SOCifyLocale.text("حتى 64 MiB موسعة")], ""), file), errors, node("button", { type: "submit", class: "button primary", text: SOCifyLocale.text("استعادة كقضية جديدة") })]);
    form.addEventListener("submit", async (event) => { event.preventDefault(); const control = form.querySelector("button"); control.disabled = true; errors.hidden = true; try { if (!file.files[0] || file.files[0].size > 64 * 1024 * 1024 + 524288) throw new Error(SOCifyLocale.text("حجم الحزمة يتجاوز الحد")); const body = new FormData(); body.set("file", file.files[0]); const result = await api("/api/cases/import-capsule", { method: "POST", body }); capsuleNoteRestore(result); window.location.assign(`/cases/${result.case_id}?tab=reports`); } catch (error) { errors.textContent = error.message; errors.hidden = false; control.disabled = false; } });
    form.dataset.libraryForm = "capsule";
    root.append(panel(SOCifyLocale.text("استعادة حزمة قضية"), node("div", { class: "panel-body" }, [node("p", { text: SOCifyLocale.text("تُفحص البصمات والمسارات والحدود قبل الاستعادة. تحفظ إفادات واعتمادات المالك السابق في أرشيف ثابت للمراجعة ولا تمنح صلاحية أو اعتمادًا محليًا تلقائيًا.") }), form]), true));
  }
  if (request < autopsyLibraryRendered) {
    // A later completed refresh owns the lists. Finish only this saved form,
    // if that exact form survived while its refresh was pending.
    if (savedForm?.isConnected) {
      const replacement = root.querySelector(`form[data-library-form="${savedForm.dataset.libraryForm}"]`);
      if (replacement) savedForm.replaceWith(replacement);
    }
    return;
  }
  const active = document.activeElement;
  let retainedFocus = false;
  if (refresh) {
    for (const form of document.querySelectorAll("#workspace form[data-library-form]")) {
      if (form === savedForm || (!SOCifyDrafts.hasChanges(form) && form.dataset.saving !== "true")) continue;
      const replacement = root.querySelector(`form[data-library-form="${form.dataset.libraryForm}"]`);
      if (!replacement) continue;
      retainedFocus ||= form.contains(active);
      replacement.replaceWith(form);
    }
  }
  finish(root);
  autopsyLibraryRendered = request;
  if (retainedFocus && active?.isConnected) active.focus({ preventScroll: true });
};

function autopsyDetectionState(value) {
  return SOCifyLocale.text({ queued: "بانتظار المعالجة", processing: "تجري المعالجة", completed: "اكتمل التحليل", failed: "تعذرت المعالجة", cancelled: "أُلغيت المعالجة" }[value] || "غير متاحة");
}

function autopsyDetectionMode(value) {
  return SOCifyLocale.text(value === "anomaly" ? "مقارنة بالسجلات السابقة" : "فحص القواعد");
}

function autopsyDetectionFacts(caption, rows) {
  return node("table", { class: "alert-property-table" }, [node("caption", { text: caption }), node("tbody", {}, rows.map(([label, value]) => node("tr", {}, [node("th", { scope: "row", text: label }), node("td", {}, value instanceof Node ? value : node("bdi", { dir: "auto", text: value ?? "—" }))])))]);
}

async function autopsyQueueDetection(caseId, mode, after = 0, changed = () => {}) {
  const current = await api(`/api/cases/${caseId}`);
  const initial = await api(`/api/cases/${caseId}/detection`, { method: "POST", body: { version: current.version, mode, after_id: after } });
  autopsyModal(SOCifyLocale.text("حالة فحص السجلات"), autopsyDetectionJob(caseId, initial, changed));
  await changed();
}

function autopsyDetectionResult(record, caseId, changed = () => {}) {
  const t = SOCifyLocale.text, result = record.payload;
  const count = value => Number(value || 0).toLocaleString(SOCifyLocale.locale);
  const root = node("div", { class: "detection-result" });
  const rows = [[t("نوع الفحص"), autopsyDetectionMode(result.mode)], [t("السجلات المفحوصة"), count(result.evaluated_events)]];
  if(result.mode === "anomaly") rows.push([t("سجلات المقارنة السابقة"), count(result.baseline_events)], [t("اختلافات تحتاج المراجعة"), count(result.findings?.length)]);
  else rows.push([t("التنبيهات الجديدة"), count(result.alert_ids?.length)]);
  root.append(autopsyDetectionFacts(t("نتيجة فحص السجلات"), rows));
  if(result.status === "insufficient_baseline") root.append(node("p", { class: "notice", text: t("السجلات السابقة غير كافية للمقارنة") }));
  else if(result.mode === "anomaly" && !result.findings?.length) root.append(node("p", { text: t("لا اختلافات عن السجلات السابقة ضمن النطاق المفحوص") }));
  if(result.mode === "anomaly" && result.findings?.length) {
    root.append(node("p", { class: "notice", text: t("الاختلاف لا يثبت نشاطًا خبيثًا") }));
    for(const item of result.findings)root.append(autopsyDetectionFacts(t("اختلاف يحتاج المراجعة"), [[t("عنوان IP"), item.source_ip], [t("اسم الجهاز"), item.hostname], [t("الدليل"), autopsyRowAction(autopsyAction(t("عرض السجل"), async () => {
      const event = await api(`/api/cases/${caseId}/logs/${item.event_id}`);
      autopsyModal(t("تفاصيل السجل"), node("div", { class: "detection-result" }, [autopsyDetectionFacts(event.title, [[t("وقت الحدث"), event.normalized_fields?.event_time_known === false ? t("غير معروف") : timeNode(event.event_time)], [t("المصدر"), event.source], [t("الخطورة"), autopsyBadge(event.severity)]]), node("details", {}, [node("summary", { text: t("السجل الخام") }), node("pre", { dir: "auto", text: typeof event.raw_data === "string" ? event.raw_data : JSON.stringify(event.raw_data, null, 2) })])]));
    }), SOCifyLocale.template`سجل ${item.event_id}`)]]));
  }
  if(result.alert_ids?.length) root.append(linkedButton(t("عرض التنبيهات"), `/monitoring?case_id=${caseId}`));
  if(result.next_after_id && autopsy.current?.can_update && autopsy.current.status !== "closed") root.append(autopsyAction(t("استكمال فحص الدفعة التالية"), async () => {
    root.closest("dialog")?.close();
    await autopsyQueueDetection(caseId, result.mode, result.next_after_id, changed);
  }));
  return root;
}

// A log scan followed in its dialog (autopsyJobView): its state, why it stopped, and its result.
function autopsyDetectionJob(caseId, initial, changed = () => {}) {
  const t = SOCifyLocale.text;
  return autopsyJobView(caseId, initial, {
    classes: { root: "detection-job", body: "detection-job-body" },
    state: (job) => autopsyDetectionState(job.state),
    notices: (job) => {
      if (job.scope_changed) return [node("p", { class: "notice", text: t("تغيرت القضية؛ ابدأ فحصًا جديدًا لمراجعة السجلات الحالية") })];
      if (job.error_code) return [node("p", { class: "notice", text: t(job.error_code === "ACCESS_REVOKED" ? "تغيرت صلاحيات الفحص أو نطاق القضية" : "تعذر إكمال الفحص") })];
      return [];
    },
    result: { title: t("نتيجة فحص السجلات"), view: (record) => autopsyDetectionResult(record, caseId, changed) },
    changed,
  });
}

window.SOCifyAutopsy.localDetection = async (caseId) => {
  const base = `/api/cases/${caseId}`;
  const params=new URLSearchParams(location.search);
  const pageOf=key=>Math.max(1,Math.min(1000000,Number(params.get(key))||1));
  const [observables, alerts] = await Promise.all([api(base + `/observables?page=${pageOf("observables_page")}`), api(base + `/alerts?page=${pageOf("alerts_page")}`)]);
  const root = node("div", { class: "panel-body" });
  const paging=(key,data)=>{
    const nav=node("nav",{class:"pagination","aria-label":key==="alerts_page"?SOCifyLocale.text("التنبيهات"):SOCifyLocale.text("المؤشرات")});
    const link=(page,label)=>{const target=new URL(location.href);target.searchParams.set(key,String(page));return linkedButton(label,target.pathname+target.search);};
    if(data.page>1)nav.append(link(data.page-1,SOCifyLocale.text("السابق")));
    if(data.page*100<data.total)nav.append(link(data.page+1,SOCifyLocale.text("التالي")));
    if(nav.childNodes.length)root.append(nav);
  };
  root.append(linkedButton(SOCifyLocale.text("مكتبة المصادر والقواعد"), "/analysis-library"));
  root.append(table([{ label: SOCifyLocale.text("القيمة"), value: (row) => ltrText(row.value) }, { label: SOCifyLocale.text("النوع"), value: "type" }, { label: SOCifyLocale.text("السجلات الفعالة"), value: "occurrences" }, { label: SOCifyLocale.text("نتيجة آخر فحص"), value: (row) => metaLine([autopsyIntelligenceStatus(row.enrichment.status), autopsyIntelligenceVerdict(row.enrichment.verdict)], "") }, { label: SOCifyLocale.text("المصدر والتحقق"), value: (row) => autopsyRowAction(autopsyAction(SOCifyLocale.text("تفاصيل الإثراء"), async () => {
    const content = autopsyEnrichmentDetails(row.enrichment);
    let dialog = null;
    // The dialog shows the result it was opened with: it closes before the case is redrawn with the new one, and a status
    // line says the run finished, as the other actions of this tab do.
    if (autopsy.current.can_update && autopsy.current.status !== "closed") content.append(autopsyAction(SOCifyLocale.text("إثراء محلي بالإصدارات الحالية"), async () => {
      await api(base + `/observables/${row.id}/enrich`, { method: "POST", body: {} });
      dialog.close();
      await autopsyCase(caseId);
      showMessage(SOCifyLocale.text("اكتمل الإثراء"), "success");
    }));
    dialog = autopsyModal(SOCifyLocale.text("مصدر نتيجة الإثراء وحدودها"), content);
  }), isolated(row.value)) }], observables.items));
  paging("observables_page",observables);
  const history = node("div");
  const refreshHistory = async () => {
    const scans = await api(base + `/detection?page=${pageOf("detections_page")}`);
    history.replaceChildren(node("h3", { text: SOCifyLocale.text("فحوص السجلات") }), table([{ label: SOCifyLocale.text("نوع الفحص"), value: item => autopsyDetectionMode(item.mode) }, { label: SOCifyLocale.text("وقت الطلب"), value: item => timeNode(item.created_at) }, { label: SOCifyLocale.text("الحالة"), value: item => autopsyDetectionState(item.state) }, { label: SOCifyLocale.text("فتح"), value: item => autopsyRowAction(autopsyAction(SOCifyLocale.text("متابعة الفحص"), async () => { const current = await api(base + `/jobs/${item.id}`); autopsyModal(SOCifyLocale.text("حالة فحص السجلات"), autopsyDetectionJob(caseId, current, refreshHistory)); }), SOCifyLocale.template`فحص ${item.id}`) }], scans.items));
    const navigation = node("nav", { class: "pagination", "aria-label": SOCifyLocale.text("فحوص السجلات") });
    for(const [page, label] of [[scans.page > 1 ? scans.page - 1 : null, "السابق"], [scans.has_next ? scans.page + 1 : null, "التالي"]])if(page) { const target = new URL(location.href); target.searchParams.set("detections_page", String(page)); navigation.append(linkedButton(SOCifyLocale.text(label), target.pathname + target.search)); }
    if(navigation.childNodes.length)history.append(navigation);
  };
  if (autopsy.current.can_update && autopsy.current.status !== "closed") {
    const form = autopsyForm({ mode: { label: SOCifyLocale.text("نوع الفحص"), required: true, choices: ["rules", "anomaly"].map(value => ({ value, label: autopsyDetectionMode(value) })) }, start_event: { label: SOCifyLocale.text("ابدأ من سجل"), reference: { kind: "event", caseId } } }, async (body) => autopsyQueueDetection(caseId, body.mode, body.start_event ? body.start_event - 1 : 0, refreshHistory), { mode: "rules" });
    form.querySelector("[name=start_event]").placeholder = SOCifyLocale.text("كل السجلات");
    root.append(form);
  }
  await refreshHistory(); root.append(history);
  const reviewControl = row => {
    const control = autopsyAction(SOCifyLocale.text("تفاصيل ومراجعة"), async () => {
      const evidence = node("div", { class: "dossier-content" });
      const disclosure = node("details", {}, [node("summary", { text: SOCifyLocale.text("تفاصيل التنبيه") }), evidence]);
      const content = node("div", {}, disclosure);
      let loaded = false, loading = false;
      const loadDetails = async () => {
        if (loaded || loading) return;
        loading = true;
        evidence.setAttribute("aria-busy", "true");
        evidence.replaceChildren(node("p", { role: "status", text: SOCifyLocale.text("جارٍ التحميل…") }));
        try {
          await window.SOCifyInsights.dossier({ ...row, case_id: caseId }, evidence);
          loaded = true;
        } catch (error) {
          evidence.replaceChildren(node("p", { role: "alert", text: error.message }), autopsyAction(SOCifyLocale.text("إعادة المحاولة"), loadDetails));
        } finally {
          loading = false;
          evidence.removeAttribute("aria-busy");
        }
      };
      disclosure.addEventListener("toggle", () => { if (disclosure.open) loadDetails(); });
      const view = location.pathname + location.search;
      const refreshSavedReview = async () => {
        if (location.pathname + location.search !== view) return;
        try {
          await autopsyCase(caseId);
          if (location.pathname + location.search === view) document.querySelector(`[data-alert-review-id="${row.id}"]`)?.focus();
        } catch (error) {
          if (location.pathname + location.search !== view) return;
          const retry = autopsyAction(SOCifyLocale.text("إعادة المحاولة"), refreshSavedReview, "primary");
          finish(node("section", { class: "panel-body" }, [node("p", { role: "status", text: SOCifyLocale.text("حُفظ قرار التنبيه؛ تعذر تحديث العرض.") }), node("p", { class: "notice", role: "alert", text: error.message }), retry]));
          retry.focus();
        }
      };
      if (autopsy.current.can_update && autopsy.current.status !== "closed") content.append(autopsyForm({ verdict: { label: SOCifyLocale.text("قرار المحلل"), required: true, choices: autopsy.catalog.verdicts }, attack_outcome: { label: SOCifyLocale.text("نتيجة الهجوم"), required: true, choices: autopsy.catalog.outcomes }, group: { label: SOCifyLocale.text("مجموعة التنبيهات"), max: 100 }, suppressed_until: { label: SOCifyLocale.text("إخفاء الإشعار حتى"), timestamp: true }, reason: { label: SOCifyLocale.text("سبب القرار"), required: true, max: 2000 } }, async (body) => {
        await api(base + `/alerts/${row.id}`, { method: "PATCH", body: { ...body, version: row.review_version, group: body.group || "", suppressed_until: body.suppressed_until || null } });
        content.closest("dialog")?.close();
        await refreshSavedReview();
      }, row.review, { freezeWhileSaving: true }));
      content.querySelector("textarea[name=reason]")?.setAttribute("dir", "auto");
      autopsyModal(SOCifyLocale.text("مراجعة التنبيه"), content);
    });
    control.dataset.alertReviewId = row.id;
    return autopsyRowAction(control, isolated(row.reason));
  };
  root.append(table([{ label: SOCifyLocale.text("التنبيه"), value: "reason" }, { label: SOCifyLocale.text("الخطر"), value: (row) => autopsyBadge(row.severity) }, { label: SOCifyLocale.text("تقييم المحقق"), value: (row) => metaLine([autopsyLabel(row.review.verdict), autopsyLabel(row.review.attack_outcome)], "") }, { label: SOCifyLocale.text("مجموعة / نطاق"), value: (row) => metaLine([node("bdi", { dir: "auto", "data-user-content": true, text: row.review.group || "—" }), row.historical_derivation ? SOCifyLocale.text("نسخة تاريخية") : null, row.suppressed ? SOCifyLocale.text("إشعار مخفي مؤقتًا") : null], "") }, { label: SOCifyLocale.text("المراجعة"), value: reviewControl }], alerts.items));
  paging("alerts_page",alerts);
  return panel(SOCifyLocale.text("الإثراء والكشف ومراجعة التنبيهات"), root, true);
};

// Stray control characters in a capsule's event text are replaced on restore, not refused: the count is said once on the
// new case's page (which the restore opens), kept for this tab only until then.
const CAPSULE_RESTORE_NOTICE = "socify:capsule-restored";
const CHARACTERS_REPLACED_FORMS = {
  one: "استُبدل محرف تحكم واحد في نص السجلات عند استعادة الحزمة",
  two: "استُبدل محرفا تحكم في نص السجلات عند استعادة الحزمة",
  few: "استُبدلت {0} محارف تحكم في نص السجلات عند استعادة الحزمة",
  other: "استُبدل {0} محرف تحكم في نص السجلات عند استعادة الحزمة",
};
function capsuleNoteRestore(result) {
  if (!(result.characters_replaced > 0)) return;
  try { sessionStorage.setItem(CAPSULE_RESTORE_NOTICE, JSON.stringify({ case_id: result.case_id, replaced: result.characters_replaced })); } catch (_) { /* Without storage the restore still opens the case. */ }
}
function capsuleShowRestoreNotice(caseId) {
  let notice = null;
  try { notice = JSON.parse(sessionStorage.getItem(CAPSULE_RESTORE_NOTICE)); } catch (_) { /* Storage may be blocked. */ }
  if (!notice || String(notice.case_id) !== String(caseId)) return;
  try { sessionStorage.removeItem(CAPSULE_RESTORE_NOTICE); } catch (_) { /* Shown once either way. */ }
  showMessage(countText(notice.replaced, CHARACTERS_REPLACED_FORMS), "success");
}

window.SOCifyAutopsy.capsules = async (caseId) => {
  capsuleShowRestoreNotice(caseId);
  const root = node("div", { class: "panel-body" }, [node("p", { text: SOCifyLocale.text("حزمة الفريق تستبعد الملاحظات الخاصة والعينات وملفات التقارير الأصلية. النسخة الكاملة تحفظها وتتطلب المدير وصلاحية تنزيل العينات. SHA-256 يثبت اتساق المحتوى ولا يثبت هوية المصدر الخارجي.") }), linkedButton(SOCifyLocale.text("استعادة حزمة كقضية جديدة"), "/analysis-library")]);
  if (permission("cases.export") && permission("evidence.download")) {
    root.append(linkedButton(SOCifyLocale.text("تصدير حزمة الفريق"), `/api/cases/${caseId}/capsule?profile=team`));
    if (autopsy.current.can_manage && permission("samples.download")) root.append(linkedButton(SOCifyLocale.text("تنزيل نسخة كاملة حساسة"), `/api/cases/${caseId}/capsule?profile=backup`));
  }
  const archives = await api(`/api/cases/${caseId}/capsules`);
  const t = SOCifyLocale.text;
  const profiles = { team: () => t("حزمة الفريق"), backup: () => t("نسخة كاملة") };
  root.append(table([{ label: t("مرجع المصدر"), value: (row) => ltrText(row.source_reference) }, { label: t("السياسة"), value: (row) => (profiles[row.profile] ? profiles[row.profile]() : ltrText(row.profile)) }, { label: t("البصمة"), value: (row) => ltrText(row.sha256) }, { label: t("الأرشيف الأجنبي"), value: (row) => autopsyRowAction(autopsyAction(t("فحص الأرشيف"), async () => {
    // Each stored section in the reader's words; the JSON itself is machine text and reads left to right.
    const sections = { case: t("القضية"), context: t("سياق القضية"), autopsy_records: t("سجلات التحليل"), revisions: t("إصدارات السجلات"), autopsy_custody: t("سلسلة الحيازة"), autopsy_reports: t("التقارير"), case_tasks: t("المهام"), case_history: t("تاريخ القضية"), actors: t("المستخدمون"), manifest: t("محتويات الحزمة") };
    const select = node("select", { name: "section" }, Object.entries(sections).map(([value, label]) => node("option", { value, text: label })));
    const display = node("pre", { dir: "ltr", class: "capsule-snapshot" });
    const position = node("p", { class: "cell-meta", "aria-live": "polite" });
    let page = 1, pages = 1, busy = false;
    // The page moves only once the server has answered, and Next stops at the last page, so a failed or empty request
    // never leaves the counter ahead of what is shown.
    const show = async (target) => {
      const data = await api(`/api/cases/${caseId}/capsules/${row.id}/snapshot?section=${select.value}&page=${target}`);
      page = data.page;
      pages = Math.max(1, Math.ceil(data.total / data.limit));
      display.textContent = JSON.stringify(data, null, 2);
      position.textContent = SOCifyLocale.template`الصفحة ${page} من ${pages}`;
      const focused = document.activeElement;
      previous.disabled = page <= 1;
      next.disabled = page >= pages;
      if (focused === next && next.disabled && !previous.disabled) previous.focus();
      else if (focused === previous && previous.disabled && !next.disabled) next.focus();
    };
    const step = (label, delta) => button(label, async () => {
      if (busy) return;
      busy = true;
      try { await show(page + delta); } catch (error) { handleError(error); } finally { busy = false; }
    });
    const previous = step(t("السابق"), -1);
    const next = step(t("التالي"), 1);
    select.addEventListener("change", () => { show(1).catch(handleError); });
    autopsyModal(t("أرشيف ثابت غير معتمد محليًا"), node("div", {}, [field(t("القسم التاريخي"), select), node("nav", { class: "pagination", "aria-label": t("صفحات قسم الأرشيف") }, [previous, position, next]), display]));
    await show(1);
  }), isolated(row.source_reference)) }], archives.items));
  return panel(SOCifyLocale.text("حزم القضية والاستعادة والأرشيف"), root, true);
};

function autopsyWorkflowState(value) {
  return SOCifyLocale.text({ not_configured: "لم تُحدد المهلة", running: "المهلة جارية", paused: "المهلة معلقة", breached: "تجاوز المهلة", closed: "مغلقة", pending_approval: "بانتظار الاعتماد", approved: "معتمد", rejected: "مرفوض", documented: "وُثق الجمع", documented_with_gaps: "وُثق الجمع جزئيًا", draft: "مسودة", reviewed: "تمت المراجعة" }[value] || value);
}

function autopsySLASummary(sla) {
  const minutes = (seconds) => SOCifyLocale.template`${new Intl.NumberFormat(SOCifyLocale.locale, { maximumFractionDigits: 1 }).format(Math.abs(seconds) / 60)} دقيقة`;
  const rows = [{ label: SOCifyLocale.text("الحالة"), value: autopsyWorkflowState(sla.status) }];
  if (sla.configured) {
    rows.push(
      { label: SOCifyLocale.text("مهلة الاستجابة"), value: minutes(sla.policy.minutes * 60) },
      { label: SOCifyLocale.text("الوقت المحتسب"), value: minutes(sla.elapsed_work_seconds) },
      { label: SOCifyLocale.text(sla.remaining_work_seconds < 0 ? "مدة التجاوز" : "الوقت المتبقي"), value: minutes(sla.remaining_work_seconds) },
      { label: SOCifyLocale.text("الموعد المتوقع"), value: sla.status === "paused" ? SOCifyLocale.text("بعد استئناف المهلة") : sla.projected_due_at ? timeNode(sla.projected_due_at) : "—" },
      { label: SOCifyLocale.text("تقويم الاحتساب"), value: metaLine([autopsyLabel(sla.policy.calendar.mode), node("bdi", { dir: "ltr", text: sla.policy.calendar.timezone })], "") }
    );
    if (sla.paused_work_seconds > 0) rows.push({ label: SOCifyLocale.text("الوقت المستثنى بالتعليق"), value: minutes(sla.paused_work_seconds) });
    if (sla.policy.calendar.mode === "business") rows.push({ label: SOCifyLocale.text("ساعات العمل"), value: metaLine([autopsyLabel(sla.policy.calendar.weekdays.includes(6) ? "sun_thu" : "mon_fri"), node("bdi", { dir: "ltr", text: `${sla.policy.calendar.start_hour}:00–${sla.policy.calendar.end_hour}:00` })], "") });
  }
  const result = table([{ label: SOCifyLocale.text("مهلة الاستجابة"), value: "label" }, { label: SOCifyLocale.text("القيمة"), value: "value" }], rows);
  result.classList.add("sla-summary");
  return result;
}

function autopsyResponseMetrics(metrics) {
  const labels = {
    detection_delay_seconds: "المدة حتى الرصد بالثواني",
    first_response_delay_seconds: "المدة حتى أول استجابة بالثواني",
    acknowledgement_delay_seconds: "المدة حتى الإقرار بالثواني",
    containment_delay_seconds: "المدة حتى الاحتواء بالثواني",
    recovery_delay_seconds: "المدة حتى التعافي بالثواني",
    closure_delay_seconds: "المدة من الرصد حتى الإغلاق بالثواني",
  };
  const milestones = {
    first_evidenced_activity: "أقدم نشاط مثبت بالدليل",
    detection: "وقت الرصد المثبت",
    first_response: "وقت أول استجابة مثبتة",
    acknowledgement: "وقت إقرار الاستلام",
    containment: "وقت الاحتواء المثبت",
    recovery: "وقت التعافي المثبت",
  };
  const phases = { first_evidenced_activity: "أول نشاط مثبت", detection: "الرصد", first_response: "أول استجابة", acknowledgement: "إقرار الاستلام", containment: "الاحتواء", recovery: "التعافي", closure: "إغلاق القضية" };
  const reasons = {
    "negative interval excluded": "نهاية الفترة تسبق بدايتها؛ لم تُحسب المدة.",
    "future timestamp": "وقت مستقبلي؛ لا يدخل القياسات المؤكدة.",
    "missing or invalid timestamp": "وقت مفقود أو غير صالح؛ لا يمكن حساب المدة.",
  };
  const number = new Intl.NumberFormat(SOCifyLocale.locale, { maximumFractionDigits: 6 });
  const durations = table([
    { label: SOCifyLocale.text("المقياس"), value: row => SOCifyLocale.text(row.label) },
    { label: SOCifyLocale.text("القيمة"), value: row => node("span", { "data-response-duration": row.key, text: Number.isFinite(row.value) && row.value >= 0 ? number.format(row.value) : SOCifyLocale.text("غير مقاس") }) },
  ], Object.entries(labels).map(([key, label]) => ({ key, label, value: metrics[key] })));
  durations.classList.add("response-metric-durations");
  const root = node("details", { class: "response-metrics" }, [node("summary", { text: SOCifyLocale.text("قياسات الاستجابة وأساس حسابها") }), durations]);
  if (metrics.issues?.length) root.append(node("ul", { class: "response-metric-issues" }, metrics.issues.map(issue => {
    const [phase, reason] = String(issue).split(": ");
    return node("li", { text: `${SOCifyLocale.text(phases[phase] || "قياس الاستجابة")}: ${SOCifyLocale.text(reasons[reason] || "تعذر احتساب هذا القياس؛ راجع أوقات الاستجابة.")}` });
  })));
  const moments = Object.entries(milestones).filter(([key]) => metrics.milestones?.[key] && Number.isFinite(Date.parse(metrics.milestones[key])));
  if (moments.length) root.append(table([
    { label: SOCifyLocale.text("مراحل الاستجابة"), value: row => SOCifyLocale.text(row.label) },
    { label: SOCifyLocale.text("وقت الحدث"), value: row => timeNode(row.value) },
  ], moments.map(([key, label]) => ({ label, value: metrics.milestones[key] }))));
  if (metrics.basis) root.append(node("p", { text: SOCifyLocale.text(metrics.basis) }));
  return root;
}

// The sources a collection recipe asks for (RECIPES in socify/autopsy_workflow.py), by name in the documenting dialog and
// in the collected and missing tables (the investigation report prints the same names: ARTIFACT_LABELS). The stored
// identifier stays the option's value; one with no name (a recipe added later) is shown as written, left to right.
const autopsyArtifactLabels = Object.assign(Object.create(null), {
  security_evtx: SOCifyLocale.text("سجل الأمان (EVTX)"),
  sysmon_evtx: SOCifyLocale.text("سجل Sysmon (EVTX)"),
  collection_manifest: SOCifyLocale.text("بيان الجمع"),
  auth_logs: SOCifyLocale.text("سجلات المصادقة"),
  system_logs: SOCifyLocale.text("سجلات النظام"),
  access_logs: SOCifyLocale.text("سجلات الوصول إلى خادم الويب"),
  application_logs: SOCifyLocale.text("سجلات التطبيق"),
  security_control_logs: SOCifyLocale.text("سجلات الضوابط الأمنية"),
  pcap_or_pcapng: SOCifyLocale.text("تسجيل حزم الشبكة (PCAP أو PCAPNG)"),
  sensor_metadata: SOCifyLocale.text("البيانات الوصفية للمستشعر"),
});
Object.assign(autopsyLabels, autopsyArtifactLabels);
function autopsyArtifactName(value) {
  return autopsyArtifactLabels[value] ? node("span", { text: autopsyArtifactLabels[value] }) : ltrText(String(value));
}

// The earliest observation the case holds, read as a record card reads it: the asset and the evidence by name beside
// their numbers, the time in the reader's zone, the confidence and the stated limits. The server sends nothing when no
// observation qualifies.
function autopsyEarliestObservation(observation) {
  if (!observation) return node("p", { text: SOCifyLocale.text("لا ملاحظة محفوظة") });
  const asset = (autopsy.assets || []).find((record) => String(record.id) === String(observation.asset_id));
  const evidence = (autopsy.current?.evidence || []).find((item) => String(item.id) === String(observation.evidence_id));
  const reference = (name, id) => metaLine([name ? userText(name, "bdi") : null, id == null ? null : ltrText(String(id))], "");
  const rows = [
    [autopsyLabel("asset_id"), reference(asset?.payload?.name, observation.asset_id)],
    [autopsyLabel("evidence_id"), reference(evidence?.title, observation.evidence_id)],
    [autopsyLabel("first_observed_at"), timeNode(observation.first_observed_at)],
    [autopsyLabel("confidence"), node("span", { text: observation.confidence ?? "—" })],
    [autopsyLabel("limitations"), observation.limitations ? userText(observation.limitations) : node("span", { text: "—" })],
  ];
  return node("table", { class: "alert-property-table scope-observation", "aria-label": SOCifyLocale.text("أقدم ملاحظة وأدلتها") }, node("tbody", {}, rows.map(([label, value]) => node("tr", {}, [node("th", { scope: "row", text: label }), node("td", {}, value)]))));
}

window.SOCifyAutopsy.workflow = async (caseId) => {
  const data = await api(`/api/cases/${caseId}/workflow`), current = autopsy.current, base = `/api/cases/${caseId}`;
  const root = node("div", { class: "panel-body" }, [autopsySLASummary(data.sla), autopsyResponseMetrics(data.metrics)]);
  if (data.scope) root.append(node("details", {}, [node("summary", { text: SOCifyLocale.text("نطاق الفحص وحدوده") }), node("p", { text: SOCifyLocale.text(data.scope.limitations) }), table([{ label: SOCifyLocale.text("تقييم الأصل"), value: (row) => autopsyLabel(row.assessment) }, { label: SOCifyLocale.text("الأصول الموثقة"), value: "count" }], Object.entries(data.scope.counts_by_assessment).map(([assessment, count]) => ({ assessment, count }))), node("details", {}, [node("summary", {}, metaLine([SOCifyLocale.text("أقدم ملاحظة وأدلتها"), SOCifyLocale.text("لا تثبت بداية الهجوم")], "")), autopsyEarliestObservation(data.scope.earliest_retained_observation)])]));
  if (current.can_manage && current.status !== "closed") {
    const policy = data.sla.policy, calendar = policy?.calendar;
    const form = autopsyForm({ minutes: { required: true, integer: true, min: 1, max: 525600 }, mode: { required: true, choices: ["24x7", "business"] }, timezone: { required: true, choices: autopsy.catalog.source_timezones }, weekdays: { required: true, choices: ["mon_fri", "sun_thu"] }, start_hour: { required: true, integer: true, min: 0, max: 23 }, end_hour: { required: true, integer: true, min: 1, max: 24 }, reason: { required: true, max: 1000 } }, async (body) => { const calendar = { mode: body.mode, timezone: body.timezone }; if (body.mode === "business") Object.assign(calendar, { weekdays: body.weekdays === "sun_thu" ? [6, 0, 1, 2, 3] : [0, 1, 2, 3, 4], start_hour: body.start_hour, end_hour: body.end_hour, holidays: [] }); await api(base + "/sla", { method: "POST", body: { version: current.version, minutes: body.minutes, calendar, reason: body.reason } }); await autopsyCase(caseId); }, { minutes: policy?.minutes, mode: calendar?.mode || "24x7", timezone: calendar?.timezone || "Asia/Riyadh", weekdays: calendar?.weekdays && !calendar.weekdays.includes(6) ? "mon_fri" : "sun_thu", start_hour: calendar?.start_hour ?? 9, end_hour: calendar?.end_hour ?? 17 });
    const mode = form.querySelector("input[name=mode]");
    const showHours = () => { for (const key of ["weekdays", "start_hour", "end_hour"]) { const input = form.querySelector(`[name=${key}]`); input.closest("label").hidden = mode.value !== autopsyLabel("business"); input.required = !input.closest("label").hidden; } };
    mode.addEventListener("input", showHours); showHours();
    root.append(data.sla.configured ? node("details", { class: "sla-settings" }, [node("summary", { text: SOCifyLocale.text("تعديل مهلة الاستجابة") }), form]) : form);
    if (data.sla.configured) root.append(autopsyAction(data.sla.status === "paused" ? SOCifyLocale.text("استئناف مهلة الاستجابة") : SOCifyLocale.text("إيقاف مهلة الاستجابة مؤقتًا"), async () => { let dialog; dialog = autopsyModal(SOCifyLocale.text("تغيير ساعة مهلة الاستجابة مع توثيق السبب"), autopsyForm({ reason: { required: true, max: 1000 } }, async (body) => { await api(base + `/sla/${data.sla.status === "paused" ? "resume" : "pause"}`, { method: "POST", body: { ...body, version: current.version } }); dialog.close(); await autopsyCase(caseId); })); }));
  }
  if (current.can_update && current.status !== "closed") root.append(autopsyForm({ recipe_id: { required: true, choices: Object.entries(data.recipes).map(([value, item]) => ({ value, label: SOCifyLocale.text(item.title) })) }, collector_id: { required: true, user: true, case_member: true }, reason: { required: true, max: 2000 } }, async (body) => { await api(base + "/collections", { method: "POST", body: { ...body, version: current.version } }); await autopsyCase(caseId); }));
  for (const item of data.collections) {
    const body = item.payload;
    const card = node("article", { class: "card" }, [node("h4", { text: SOCifyLocale.text(body.recipe_snapshot.title) }), node("p", {}, metaLine([autopsyWorkflowState(body.state), node("bdi", { dir: "auto", "data-user-content": true, text: body.reason })], "")), node("details", {}, [node("summary", { text: SOCifyLocale.text("نطاق الجمع") }), node("p", { text: SOCifyLocale.text(body.recipe_snapshot.guidance) })])]);
    if (current.can_manage && body.state === "pending_approval") for (const action of ["approve", "reject"]) card.append(autopsyRowAction(autopsyAction(action === "approve" ? SOCifyLocale.text("اعتماد نطاق الجمع") : SOCifyLocale.text("رفض نطاق الجمع"), async () => { let dialog; dialog = autopsyModal(SOCifyLocale.text("توثيق قرار نطاق الجمع"), autopsyForm({ reason: { required: true, max: 1000 } }, async (values) => { await api(base + `/collections/${item.id}/${action}`, { method: "POST", body: { ...values, version: item.version, case_version: current.version } }); dialog.close(); await autopsyCase(caseId); })); }), SOCifyLocale.text(body.recipe_snapshot.title)));
    if (body.artifacts?.length) card.append(table([{ label: SOCifyLocale.text("المصادر المجمعة فعليًا"), value: (row) => autopsyArtifactName(row.value) }], body.artifacts.map((value) => ({ value }))));
    if (body.missing_artifacts?.length) card.append(table([{ label: SOCifyLocale.text("المصادر التي لم تُجمع"), value: (row) => autopsyArtifactName(row.value) }], body.missing_artifacts.map((value) => ({ value }))));
    if (current.can_update && current.status !== "closed" && ["approved", "documented_with_gaps"].includes(body.state) && (current.can_manage || body.collector_id === state.user.id)) card.append(autopsyAction(SOCifyLocale.text(body.state === "documented_with_gaps" ? "استكمال توثيق الجمع" : "توثيق الجمع المنفذ محليًا"), async () => {
      let dialog;
      const artifacts = node("select", { multiple: true, required: true, "aria-label": SOCifyLocale.text("المصادر المجمعة فعليًا") }, body.recipe_snapshot.artifacts.map((value) => node("option", { value, text: autopsyArtifactLabels[value] || value, dir: autopsyArtifactLabels[value] ? null : "ltr", selected: body.artifacts?.includes(value) })));
      const form = autopsyForm({ evidence_id: { required: true, evidence: true }, tool: { required: true, max: 255 }, source: { required: true, max: 500 }, collected_at: { required: true, timestamp: true } }, async (values) => { await api(base + `/collections/${item.id}/document`, { method: "POST", body: { ...values, artifacts: [...artifacts.selectedOptions].map((option) => option.value), version: item.version, case_version: current.version } }); dialog.close(); await autopsyCase(caseId); }, body);
      form.prepend(field(metaLine([SOCifyLocale.text("المصادر التي جُمعت فعليًا"), SOCifyLocale.text("يمكن اختيار عدة عناصر")], ""), artifacts));
      dialog = autopsyModal(SOCifyLocale.text("توثيق جمع أدلة مخول؛ لا تنفيذ أوامر على الأجهزة"), form);
    }));
    root.append(card);
  }
  if (current.can_update && ["closed", "awaiting_review", "recovered", "remediated", "contained"].includes(current.status)) root.append(autopsyAction(SOCifyLocale.text("إنشاء مسودة مراجعة ما بعد الحادثة"), async () => { await api(base + "/postmortems", { method: "POST", body: { version: current.version } }); await autopsyCase(caseId); }));
  for (const item of data.postmortems) {
    const card = node("article", { class: "card" }, [node("h4", {}, metaLine([SOCifyLocale.text("مراجعة ما بعد الحادثة"), autopsyWorkflowState(item.payload.state)], "")), userText(item.payload.executive_summary, "p"), item.payload.lessons ? userText(item.payload.lessons, "p") : node("p", { text: SOCifyLocale.text("الدروس تحتاج مراجعة المحقق") }), userText(item.payload.limitations, "p")]);
    if (current.can_approve && item.payload.state === "draft") card.append(autopsyAction(SOCifyLocale.text("مراجعة المسودة"), async () => { let dialog; dialog = autopsyModal(SOCifyLocale.text("مراجعة مستقلة للدروس والقيود"), autopsyForm({ executive_summary: { required: true, max: 5000 }, lessons: { required: true, max: 5000 }, limitations: { required: true, max: 5000 }, override_reason: { max: 1000 } }, async (values) => { await api(base + `/postmortems/${item.id}/review`, { method: "POST", body: { ...values, version: item.version, case_version: current.version } }); dialog.close(); await autopsyCase(caseId); }, item.payload)); }));
    root.append(card);
  }
  return panel(SOCifyLocale.text("مهلة الاستجابة وجمع الأدلة ومراجعة ما بعد الحادثة"), root, true);
};
