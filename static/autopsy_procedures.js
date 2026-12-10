"use strict";

Object.assign(autopsyLabels, { draft: SOCifyLocale.text("مسودة"), published: SOCifyLocale.text("منشور") });

Object.assign(autopsyLabels, { any: SOCifyLocale.text("أي عضو مخول"), manager: autopsyLabels.soc_manager, analysis: SOCifyLocale.text("التحليل"), review: SOCifyLocale.text("المراجعة"), pending: SOCifyLocale.text("بانتظار التنفيذ"), awaiting_approval: SOCifyLocale.text("بانتظار اعتماد المدير"), notes: SOCifyLocale.text("ملاحظة القرار أو النتيجة"), override_reason: SOCifyLocale.text("سبب استثناء استقلال المراجع إن لزم"), user_id: SOCifyLocale.text("عضو الفريق"), responsibility: SOCifyLocale.text("المسؤولية") });

// A playbook's steps, and how many of the library's playbooks a filter shows ({1} of {0}: the noun follows the total).
const STEP_FORMS = { one: "خطوة واحدة", two: "خطوتان", few: "{0} خطوات", other: "{0} خطوة" };
const SHOWN_PLAYBOOK_FORMS = { one: "{1} من كتيب واحد", two: "{1} من كتيبين", few: "{1} من {0} كتيبات", many: "{1} من {0} كتيبًا", other: "{1} من {0} كتيب" };
// What a pack update added: playbooks it published, and new versions it left as drafts for review. Each is counted in its
// own sentence and a part that is zero is left out, so the message never says "0 new versions".
const PUBLISHED_PLAYBOOK_FORMS = { one: "أُضيف كتيب منشور واحد", two: "أُضيف كتيبان منشوران", few: "أُضيفت {0} كتيبات منشورة", many: "أُضيف {0} كتيبًا منشورًا", other: "أُضيف {0} كتيب منشور" };
const DRAFT_VERSION_FORMS = { one: "أُضيف إصدار جديد واحد مسودةً للمراجعة", two: "أُضيف إصداران جديدان مسودتين للمراجعة", few: "أُضيفت {0} إصدارات جديدة مسودات للمراجعة", many: "أُضيف {0} إصدارًا جديدًا مسودةً للمراجعة", other: "أُضيف {0} إصدار جديد مسودةً للمراجعة" };

// Pack and custom templates carry Arabic text with optional English beside it; older templates rely on the catalogue.
const procedureEnglish = () => SOCifyLocale.language === "en";
const procedureName = (item) => (procedureEnglish() ? item.name_en || item.template_name_en || SOCifyLocale.text(item.name || item.template_name) : item.name || item.template_name);
const procedureTitle = (step) => (procedureEnglish() ? step.title_en || SOCifyLocale.text(step.title) : step.title);
const procedureDescription = (step) => (procedureEnglish() ? step.description_en || step.description : step.description);
const procedurePair = (item) => (procedureEnglish() ? item.en || item.ar : item.ar);
const procedureContainment = {
  isolate_host: () => SOCifyLocale.text("عزل جهاز"),
  disable_user_and_revoke_sessions: () => SOCifyLocale.text("تعطيل حساب وإلغاء جلساته"),
  block_indicator: () => SOCifyLocale.text("حظر مؤشر"),
  quarantine_artifact: () => SOCifyLocale.text("حجر ملف"),
};

function procedureEvidence(step) {
  if (!step.evidence?.length) return null;
  return node("div", { class: "procedure-evidence" }, [
    node("p", { class: "procedure-evidence-title", text: SOCifyLocale.text("الأدلة المطلوبة") }),
    node("ul", {}, step.evidence.map((item) => node("li", { text: procedurePair(item) }))),
  ]);
}

function procedureEscalation(items) {
  if (!items?.length) return null;
  return node("details", { class: "procedure-escalation" }, [
    node("summary", { text: SOCifyLocale.text("متى تصعّد") }),
    node("ul", {}, items.map((item) => node("li", { text: procedurePair(item) }))),
  ]);
}

function procedureReasons(reasons) {
  return node("div", { class: "tag-list" }, reasons.map((reason) => node("span", { class: "badge", dir: reason.kind === "technique" ? "ltr" : "auto", text: reason.value })));
}

// confirmed: the caller already asked about unsaved work before its request (a publish or a pack update), so the redraw
// that follows it never asks after the change has been made.
async function autopsyProcedureLibrary({ confirmed = false } = {}) {
  if (!confirmed && !SOCifyDrafts.confirmDiscard(workspace, true)) return;
  begin("playbooks");
  const library = await api("/api/autopsy/procedures");
  let copyTemplate = null;
  const root = node("div", {}, pageHead(SOCifyLocale.text("الكتيبات"), null));
  if (library.can_manage) {
    const installed = library.pack?.installed;
    const outcome = node("p", { class: "field-hint", role: "status" });
    const install = button(SOCifyLocale.text(installed ? "التحقق من تحديث كتيبات SOCify" : "إضافة كتيبات SOCify"), async () => {
      if (!SOCifyDrafts.confirmDiscard(workspace, true)) return;
      try {
        const result = await api("/api/autopsy/procedures/seed", { method: "POST", body: {} });
        await autopsyProcedureLibrary({ confirmed: true });
        const parts = [result.added ? countText(result.added, PUBLISHED_PLAYBOOK_FORMS) : null, result.updated ? countText(result.updated, DRAFT_VERSION_FORMS) : null].filter(Boolean);
        showMessage(parts.length ? parts.join(SOCifyLocale.text("؛ ")) : SOCifyLocale.text("كتيبات SOCify محدثة"), "success");
      } catch (error) { handleError(error); }
    }, installed ? "" : "primary");
    outcome.textContent = installed
      ? SOCifyLocale.template`كتيبات SOCify ${library.pack.version} مضافة. التحديث اللاحق يصل مسودةً لتراجعها قبل النشر.`
      : SOCifyLocale.text("ثمانية كتيبات استجابة جاهزة بالعربية والإنجليزية: الفدية، والتصيد واختراق البريد التجاري، والحساب المخترق، وسرقة الجلسة، والبرمجية الخبيثة، وتسرب البيانات، واستغلال تطبيقات الويب، والحركة الجانبية. تُضاف منشورة ويمكنك تعديلها بإصدار جديد.");
    root.append(panel(SOCifyLocale.text("كتيبات SOCify"), node("div", { class: "panel-body" }, [outcome, node("div", { class: "action-row" }, install)]), true));
    const name = node("input", { required: true, maxlength: 160 });
    const nameEn = node("input", { maxlength: 160, dir: "ltr" });
    const steps = node("div");
    let templateDetails = null;
    const MAXIMUM_STEPS = 30;
    const limitHint = node("p", { class: "field-hint", id: uniqueId("steps-limit"), hidden: true, text: SOCifyLocale.text("بلغ الكتيب الحد الأعلى: 30 خطوة") });
    let addStep = null;
    // Each step's legend carries its number (and the delete button its step), renumbered after a delete; at the limit
    // the add button is disabled and says why.
    const renumber = () => {
      [...steps.children].forEach((row, index) => {
        const label = SOCifyLocale.template`خطوة موثقة ${index + 1}`;
        row.querySelector("legend").textContent = label;
        row.querySelector(".procedure-step-remove").setAttribute("aria-label", `${SOCifyLocale.text("حذف الخطوة")}: ${label}`);
      });
      if (!addStep) return;
      const full = steps.children.length >= MAXIMUM_STEPS;
      addStep.disabled = full;
      limitHint.hidden = !full;
    };
    const add = (initial = {}) => {
      const title = node("input", { required: true, maxlength: 255, value: initial.title || "" });
      const titleEn = node("input", { maxlength: 255, dir: "ltr", value: initial.title_en || "" });
      const description = node("textarea", { maxlength: 2000 }, initial.description || "");
      const descriptionEn = node("textarea", { maxlength: 2000, dir: "ltr" }, initial.description_en || "");
      const evidence = node("textarea", { maxlength: 6000, rows: 3 }, (initial.evidence || []).map((item) => (item.en ? `${item.ar} | ${item.en}` : item.ar)).join("\n"));
      const containment = node("select", {}, [node("option", { value: "", text: SOCifyLocale.text("لا يوجد") }), ...Object.entries(procedureContainment).map(([value, label]) => node("option", { value, selected: initial.containment === value, text: label() }))]);
      const phase = autopsySelect("phase", ["triage", "analysis", "containment", "eradication", "recovery", "validation", "review"], initial.phase || "analysis");
      const role = autopsySelect("role", ["any", "l1", "l2", "investigator", "reviewer", "manager"], initial.role || "any");
      const required = node("input", { type: "checkbox", checked: initial.required !== false });
      const approval = node("input", { type: "checkbox", checked: !!initial.approval_required });
      const row = node("fieldset", { class: "form-grid" }, [
        node("legend"),
        field(SOCifyLocale.text("العنوان"), title), field(SOCifyLocale.text("العنوان بالإنجليزية"), titleEn),
        field(SOCifyLocale.text("التفاصيل"), description), field(SOCifyLocale.text("التفاصيل بالإنجليزية"), descriptionEn),
        field(SOCifyLocale.text("المرحلة"), phase), field(SOCifyLocale.text("دور المنفذ"), role),
        field(metaLine([SOCifyLocale.text("الأدلة المطلوبة، سطر لكل دليل"), node("code", { dir: "auto", text: `${SOCifyLocale.text("النص العربي")} | English` })], ""), evidence, true),
        field(SOCifyLocale.text("إجراء احتواء مرتبط"), containment),
        field(SOCifyLocale.text("إلزامية"), required), field(SOCifyLocale.text("تتطلب اعتماد المدير"), approval),
      ]);
      row.autopsyValue = () => ({
        title: title.value, title_en: titleEn.value, description: description.value, description_en: descriptionEn.value,
        phase: phase.value, role: role.value, required: required.checked, approval_required: approval.checked,
        evidence: evidence.value.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => { const [ar, ...rest] = line.split(" | "); return { ar: ar.trim(), en: rest.join(" | ").trim() }; }),
        containment: containment.value || null,
      });
      const remove = button(SOCifyLocale.text("حذف الخطوة"), () => {
        const written = [title, titleEn, description, descriptionEn, evidence].some((input) => input.value.trim());
        if (written && !window.confirm(SOCifyLocale.text("حذف هذه الخطوة وما كُتب فيها؟"))) return;
        const next = row.nextElementSibling;
        row.remove();
        renumber();
        (next?.querySelector("input") || addStep)?.focus();
      });
      remove.classList.add("procedure-step-remove");
      row.append(remove);
      steps.append(row);
      renumber();
    };
    add();
    copyTemplate = (template) => {
      if (!SOCifyDrafts.confirmDiscard(form)) return;
      name.value = template.name; nameEn.value = template.name_en || ""; templateDetails = template.details || null;
      steps.replaceChildren(); template.steps.forEach(add); name.focus(); name.scrollIntoView({ block: "center" });
    };
    const save = node("button", { type: "submit", class: "button primary", text: SOCifyLocale.text("حفظ إصدار مسودة") });
    const errors = node("p", { class: "notice", role: "alert", hidden: true });
    const form = SOCifyDrafts.track(node("form", { class: "panel-body" }, [field(SOCifyLocale.text("اسم القالب أو اسم الإصدار السابق"), name), field(SOCifyLocale.text("الاسم بالإنجليزية"), nameEn), steps, errors, node("div", { class: "action-row" }, [(addStep = button(SOCifyLocale.text("إضافة خطوة"), () => {
      if (steps.children.length < MAXIMUM_STEPS) add();
      // The step that reaches the limit disables this button: focus moves to that new step instead of being lost.
      if (addStep.disabled) steps.lastElementChild?.querySelector("input")?.focus();
    })), save]), limitHint]));
    addStep.setAttribute("aria-describedby", limitHint.id);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (save.disabled) return;
      save.disabled = true;
      save.setAttribute("aria-busy", "true");
      form.dataset.saving = "true";
      errors.hidden = true;
      try {
        const body = { name: name.value, steps: [...steps.children].map((row) => row.autopsyValue()) };
        if (nameEn.value.trim()) body.name_en = nameEn.value.trim();
        if (templateDetails) body.details = templateDetails;
        await api("/api/autopsy/procedures", { method: "POST", body });
        SOCifyDrafts.saved(form);
        await autopsyProcedureLibrary();
      } catch (error) { errors.textContent = error.message; errors.hidden = false; }
      finally { delete form.dataset.saving; save.disabled = false; save.removeAttribute("aria-busy"); }
    });
    root.append(panel(SOCifyLocale.text("إنشاء إصدار جديد"), form, true));
  }
  // One card per playbook: its newest version with its steps and actions, earlier versions folded under it, and a
  // search over names and step titles. A long library stays scannable instead of a stack of near-identical cards.
  const groups = new Map();
  for (const template of library.items) {
    if (!groups.has(template.name)) groups.set(template.name, []);
    groups.get(template.name).push(template);
  }
  for (const versions of groups.values()) versions.sort((a, b) => b.version - a.version);
  // Several playbooks and versions share these two buttons: each is named with the playbook and version it acts on.
  // The name is isolated in the buttons' names only: page messages show direction controls as visible escapes.
  const versionName = (template, isolate = true) => `${isolate ? isolated(procedureName(template)) : procedureName(template)} ${SOCifyLocale.template`الإصدار ${template.version}`}`;
  const publish = (template) => autopsyRowAction(button(SOCifyLocale.text("اعتماد ونشر هذا الإصدار"), async () => {
    if (!SOCifyDrafts.confirmDiscard(workspace, true)) return;
    try {
      await api(`/api/autopsy/procedures/${template.id}/publish`, { method: "POST", body: {} });
      await autopsyProcedureLibrary({ confirmed: true });
      showMessage(SOCifyLocale.template`نُشر ${versionName(template, false)}`, "success");
    } catch (error) { handleError(error); }
  }, "primary compact"), versionName(template));
  const copy = (template) => autopsyRowAction(button(SOCifyLocale.text("إنشاء إصدار قابل للتعديل من هذا القالب"), () => copyTemplate(template), "ghost compact"), versionName(template));
  const versionTags = (template) => [
    node("span", { class: "badge", text: SOCifyLocale.template`الإصدار ${template.version}` }),
    node("span", { class: "badge", text: autopsyLabel(template.state) }),
    template.pack_key ? node("span", { class: "badge", dir: "ltr", text: `SOCify ${template.pack_version}` }) : null,
  ].filter(Boolean);
  const cards = [];
  for (const [name, versions] of groups) {
    const [latest, ...earlier] = versions;
    const card = node("article", { class: "card procedure-card" }, [
      node("div", { class: "procedure-card-head" }, [userText(procedureName(latest), "h3"), node("div", { class: "tag-list" }, versionTags(latest))]),
    ]);
    if (latest.details?.summary && procedurePair(latest.details.summary)) card.append(userText(procedurePair(latest.details.summary), "div", { class: "procedure-summary" }));
    card.append(node("ol", { class: "procedure-outline" }, latest.steps.map((step) => node("li", {}, [
      userText(procedureTitle(step), "span", { class: "procedure-outline-title" }),
      metaLine([autopsyLabel(step.phase), autopsyLabel(step.role), step.containment ? procedureContainment[step.containment]?.() || step.containment : null]),
    ]))));
    const escalation = procedureEscalation(latest.details?.escalate);
    if (escalation) card.append(escalation);
    if (library.can_manage) card.append(node("div", { class: "action-row" }, [latest.state === "draft" ? publish(latest) : null, copy(latest)].filter(Boolean)));
    if (earlier.length) {
      card.append(node("details", { class: "procedure-history" }, [
        node("summary", { text: SOCifyLocale.template`الإصدارات السابقة (${earlier.length})` }),
        node("ul", {}, earlier.map((template) => node("li", {}, [
          node("div", { class: "tag-list" }, versionTags(template)),
          node("span", { class: "cell-meta", text: countText(template.steps.length, STEP_FORMS) }),
          library.can_manage ? node("div", { class: "action-row" }, [template.state === "draft" ? publish(template) : null, copy(template)].filter(Boolean)) : null,
        ].filter(Boolean)))),
      ]));
    }
    card.dataset.search = [name, latest.name_en || "", ...latest.steps.flatMap((step) => [step.title, step.title_en || ""])].join(" ").toLocaleLowerCase();
    cards.push(card);
  }
  if (cards.length) {
    const search = node("input", { type: "search", name: "playbook", maxlength: 120, autocomplete: "off" });
    const count = node("p", { class: "cell-meta", role: "status" });
    const list = node("div", { class: "procedure-library" }, cards);
    const empty = node("p", { class: "panel-caption", hidden: true, text: SOCifyLocale.text("لا يوجد كتيب مطابق") });
    const apply = () => {
      const query = search.value.trim().toLocaleLowerCase();
      let shown = 0;
      for (const card of cards) { card.hidden = Boolean(query) && !card.dataset.search.includes(query); shown += card.hidden ? 0 : 1; }
      count.textContent = countText(cards.length, SHOWN_PLAYBOOK_FORMS, shown);
      empty.hidden = shown > 0;
    };
    search.addEventListener("input", apply);
    apply();
    root.append(node("div", { class: "filter-row procedure-filter" }, [field(SOCifyLocale.text("بحث في الكتيبات"), search), count]), list, empty);
  }
  finish(root);
}

window.SOCifyAutopsy.procedures = async (caseId) => {
  const [library, records, suggested] = await Promise.all([
    api("/api/autopsy/procedures"),
    api(`/api/cases/${caseId}/records?kind=playbook&limit=100`),
    optional(api(`/api/cases/${caseId}/procedures/recommendations`), { items: [] }),
  ]);
  const body = node("div", { class: "panel-body" }, [linkedButton(SOCifyLocale.text("إدارة القوالب وإصداراتها"), "/playbooks")]);
  const published = library.items.filter((item) => item.state === "published");
  const open = autopsy.current.status !== "closed";
  const apply = async (templateId) => { try { await api(`/api/cases/${caseId}/procedures`, { method: "POST", body: { template_id: templateId } }); await autopsyCase(caseId); } catch (error) { handleError(error); } };
  if (suggested.items.length && open) {
    body.append(node("section", { class: "procedure-suggestions", "aria-label": SOCifyLocale.text("كتيبات مقترحة لهذه القضية") }, [
      node("h3", { text: SOCifyLocale.text("كتيبات مقترحة لهذه القضية") }),
      ...suggested.items.map((item) => node("div", { class: "procedure-suggestion" }, [
        node("div", {}, [node("strong", { text: procedureName(item) }), node("p", { class: "field-hint", text: SOCifyLocale.text("سبب الاقتراح") }), procedureReasons(item.reasons)]),
        permission("playbooks.request") ? autopsyRowAction(button(SOCifyLocale.text("اتباع هذا الكتيب"), () => apply(item.template_id)), isolated(procedureName(item))) : null,
      ])),
    ]));
  }
  if (permission("playbooks.request") && open) {
    const choice = autopsyChoice("template", published.map((item) => ({ value: item.id, label: `${procedureName(item)} | ${item.version}` })), "", true);
    body.append(field(SOCifyLocale.text("قالب منشور"), choice.control), button(SOCifyLocale.text("إضافة نسخة للقضية"), () => apply(choice.input.autopsyValue())));
  }
  const canContain = open && permission("cases.update") && window.SOCifyContainment?.focus;
  for (const record of records.items) {
    const card = node("article", { class: "card" }, node("h3", {}, metaLine([node("bdi", { dir: "auto", "data-user-content": true, text: procedureName(record.payload) }), SOCifyLocale.template`الإصدار ${record.payload.template_version}`], "")));
    if (record.payload.summary && procedurePair(record.payload.summary)) card.append(userText(procedurePair(record.payload.summary), "div", { class: "procedure-summary" }));
    const escalation = procedureEscalation(record.payload.escalate);
    if (escalation) card.append(escalation);
    record.payload.steps.forEach((step, index) => {
      // A custom playbook may be written in one language only: its titles and descriptions keep their own direction.
      const row = node("div", { class: "procedure-step" }, [node("h4", {}, [`${index + 1}. `, userText(procedureTitle(step), "bdi")]), userText(procedureDescription(step), "p"), node("p", {}, metaLine([autopsyLabel(step.status), autopsyLabel(step.role), step.required ? SOCifyLocale.text("إلزامية") : null, step.approval_required ? SOCifyLocale.text("اعتماد المدير") : null], ""))]);
      const evidenceList = procedureEvidence(step);
      if (evidenceList) row.append(evidenceList);
      const outcome = node("dl", { class: "procedure-result" });
      if (step.notes) outcome.append(node("dt", { text: autopsyLabel("notes") }), node("dd", {}, node("bdi", { text: step.notes, "data-user-content": "true" })));
      if (step.evidence_id) {
        const evidence = autopsy.current.evidence.find(item => item.id === step.evidence_id);
        const openEvidence = button(evidence?.title || SOCifyLocale.text("الدليل المرتبط"), async () => {
          try {
            const item = await api(`/api/incidents/${caseId}/evidence/${step.evidence_id}`);
            const details = node("dl", { class: "procedure-result" }, [
              node("dt", { text: SOCifyLocale.text("الدليل") }), node("dd", {}, node("bdi", { text: item.title })),
              node("dt", { text: "SHA-256" }), node("dd", {}, node("bdi", { text: item.sha256 })),
              node("dt", { text: SOCifyLocale.text("أضيف") }), node("dd", {}, timeNode(item.added_at)),
            ]);
            if (item.content_available && permission("evidence.download")) details.append(node("dt", { text: SOCifyLocale.text("الأصل", "file") }), node("dd", {}, linkedButton(SOCifyLocale.text("تنزيل الأصل"), `/api/incidents/${caseId}/evidence/${step.evidence_id}/content`)));
            autopsyModal(SOCifyLocale.text("الدليل المرتبط"), details);
          } catch (error) { handleError(error); }
        });
        outcome.append(node("dt", { text: SOCifyLocale.text("الدليل المرتبط") }), node("dd", {}, openEvidence));
      }
      if (outcome.children.length) row.append(outcome);
      const actions = node("div", { class: "action-row" });
      if (step.containment && canContain && !["completed", "not_applicable"].includes(step.status)) {
        actions.append(button(SOCifyLocale.template`طلب احتواء: ${procedureContainment[step.containment]?.() || step.containment}`, () => window.SOCifyContainment.focus(step.containment)));
      }
      const role = { analyst: "l1", l1_analyst: "l1", l2_responder: "l2", investigator: "investigator", reviewer: "reviewer" }[state.user.role];
      const editable = autopsy.current.can_manage || (["any", role].includes(step.role) && !["completed", "not_applicable"].includes(step.status));
      if (autopsy.current.can_update && open && editable) actions.append(autopsyRowAction(button(SOCifyLocale.text("تحديث الخطوة"), () => {
        let dialog;
        const form = autopsyForm({ status: { required: true, choices: ["pending", "in_progress", "completed", "failed", "not_applicable"] }, evidence_id: { evidence: true }, notes: { max: 2000 } }, async (payload) => {
          await api(`/api/cases/${caseId}/procedures/${record.id}/steps/${index + 1}`, { method: "PATCH", body: { ...payload, version: record.version } });
          dialog.close();
          await autopsyCase(caseId);
        }, step);
        dialog = autopsyModal(procedureTitle(step), form);
      }), `${index + 1}. ${isolated(procedureTitle(step))}`));
      if (actions.children.length) row.append(actions);
      card.append(row);
    });
    body.append(card);
  }
  return panel(SOCifyLocale.text("كتيب استجابة القضية"), body, true);
};

window.SOCifyAutopsy.procedureLibrary = autopsyProcedureLibrary;
