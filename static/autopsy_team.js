"use strict";

const teamPermissionLabels = {
  "alerts.read": "عرض التنبيهات", "alerts.triage": "فرز التنبيهات",
  "intake.read": "عرض التنبيهات الواردة", "intake.triage": "فرز التنبيهات الواردة",
  "audit.read": "عرض سجل التدقيق", "cases.create": "إنشاء القضايا",
  "cases.export": "تصدير القضايا", "cases.read": "عرض القضايا", "cases.update": "تعديل القضايا",
  "events.create": "استيراد السجلات", "events.read": "عرض السجلات",
  "evidence.add": "إضافة الأدلة", "evidence.download": "تنزيل الأدلة",
  "graph.read": "عرض علاقات الأدلة", "hunt.execute": "تنفيذ بحث التحقيق",
  "hunt.save": "حفظ بحث التحقيق", "hunt.share": "مشاركة بحث التحقيق",
  "notes.add": "إضافة الملاحظات", "playbooks.request": "طلب تشغيل إجراءات الاستجابة",
  "reports.approve": "اعتماد التقارير", "rules.read": "عرض قواعد الكشف", "sources.read": "عرض مصادر السجلات",
  "*": "كل الصلاحيات", "cases.assign": "إسناد القضايا", "cases.close": "إغلاق القضايا",
  "cases.override": "اعتماد القضايا وربطها", "integrations.manage": "إدارة التكاملات",
  "intel.manage": "إدارة مصادر الاستخبارات", "playbooks.manage": "إدارة إجراءات الاستجابة",
  "rules.manage": "إدارة قواعد الكشف", "samples.download": "تنزيل العينات المحجورة",
  "sources.manage": "إدارة مصادر السجلات", "users.read": "عرض المستخدمين",
  "users.manage": "إدارة المستخدمين", "team.manage": "إدارة الفريق"
};

// A permission as a person reads it, never its internal key.
function permissionLabel(name) {
  return SOCifyLocale.text(teamPermissionLabels[name] || name);
}

// Who can take a batch of records: an active member in a role that does investigation work and whose permissions, under
// the team's role policy as last saved, include reading the case and its records and updating it. The server refuses a
// member without those permissions when the batch is assigned.
function teamAssignees(team) {
  const roles = new Set(team.roles.filter((role) => ["analyst", "l1_analyst", "l2_responder", "investigator", "soc_manager"].includes(role.role) && ["cases.read", "cases.update", "events.read"].every((name) => role.permissions.includes(name))).map((role) => role.role));
  return team.members.filter((member) => member.is_active && roles.has(member.role)).map((member) => ({ value: member.id, label: `${member.name} | ${autopsyLabel(member.role)}` }));
}

async function autopsyAssignmentQueue(mine = false) {
  const params = new URLSearchParams(window.location.search);
  const body = node("div", { class: "panel-body assignment-queue" });
  const query = node("input", { type: "search", name: "task_q", maxlength: 200, value: params.get("task_q") || "" });
  const labels = { "": "كل الحالات", pending: "لم تبدأ", in_progress: "جارٍ", completed: "مكتمل", reviewed: "تمت المراجعة" };
  const status = node("select", { name: "task_status" }, Object.entries(labels).map(([value, label]) => node("option", { value, selected: value === (params.get("task_status") || ""), text: SOCifyLocale.text(label) })));
  const notice = node("p", { role: "alert", class: "notice", hidden: true });
  const results = node("div", { class: "assignment-results", "aria-live": "polite" });
  let currentPage = Number(params.get("task_page")) || 1;
  let requestId = 0;
  const load = async (page = currentPage) => {
    const request = ++requestId;
    results.setAttribute("aria-busy", "true");
    const filters = { q: query.value.trim(), status: status.value };
    const options = new URLSearchParams({ scope: mine ? "me" : "team", ...filters, page: String(page) });
    try {
      const data = await api(`/api/team/assignments?${options}`);
      if (request !== requestId) return;
      if (data.total > 0 && !data.items.length && data.page > 1) return load(Math.ceil(data.total / data.page_size));
      currentPage = data.page;
      const url = new URL(window.location.href);
      for (const [key, value] of Object.entries({ task_q: filters.q, task_status: filters.status, task_page: currentPage > 1 ? String(currentPage) : "" })) value ? url.searchParams.set(key, value) : url.searchParams.delete(key);
      window.history.replaceState(null, "", url);
      const update = async (row, target, actions) => {
        notice.hidden = true;
        // Noted before the row's buttons are disabled: the redraw then brings focus back into the list.
        const settle = holdFocus(results);
        actions.querySelectorAll("button").forEach(control => { control.disabled = true; });
        try { await api(`/api/team/assignments/${row.id}`, { method: "PATCH", body: { status: target, expected_status: row.task_status } }); await load(); }
        catch (error) { notice.textContent = error.message; notice.hidden = false; }
        finally { actions.querySelectorAll("button").forEach(control => { control.disabled = false; }); settle(); }
      };
      const columns = [
        { label: SOCifyLocale.text("القضية"), value: row => node("div", {}, [linkedButton(row.reference, `/cases/${row.case_id}`), node("p", { text: row.case_title, "data-user-content": "true" })]) },
        { label: SOCifyLocale.text("الملف"), value: row => userText(row.filename) },
        { label: SOCifyLocale.text("التعليمات"), value: row => userText(row.instructions, "p") },
        ...(!mine ? [{ label: SOCifyLocale.text("المسؤول"), value: (row) => personChip(row.assignee_name) }] : []),
        { label: SOCifyLocale.text("الحالة"), value: row => labels[row.task_status] ? SOCifyLocale.text(labels[row.task_status]) : autopsyLabel(row.task_status) },
        { label: SOCifyLocale.text("الإجراء"), value: row => {
          // Every row carries the same actions: each is named with the batch it acts on.
          const subject = `${row.reference} ${row.filename}`;
          const actions = node("div", { class: "action-row" }, autopsyRowAction(linkedButton(SOCifyLocale.text("فتح الدفعة"), `/cases/${row.case_id}?tab=logs&job_id=${row.job_id}`), subject));
          if (row.can_update) {
            if (row.task_status === "pending") actions.append(autopsyRowAction(button(SOCifyLocale.text("بدء التحليل"), () => update(row, "in_progress", actions)), subject));
            if (["pending", "in_progress"].includes(row.task_status)) actions.append(autopsyRowAction(button(SOCifyLocale.text("إكمال المهمة"), () => update(row, "completed", actions)), subject));
            else actions.append(autopsyRowAction(button(SOCifyLocale.text("إعادة فتح المهمة"), () => update(row, "in_progress", actions)), subject));
          }
          return actions;
        } },
      ];
      const previous = button(SOCifyLocale.text("السابق"), () => load(currentPage - 1));
      previous.disabled = currentPage <= 1;
      const next = button(SOCifyLocale.text("التالي"), () => load(currentPage + 1));
      next.disabled = currentPage * data.page_size >= data.total;
      let content = emptyState(SOCifyLocale.text("لا مهام مطابقة"), null);
      if (data.items.length) {
        content = stackedTable(columns, data.items);
      }
      const pages = data.total > data.page_size || currentPage > 1 ? node("div", { class: "action-row" }, [previous, node("span", { text: SOCifyLocale.template`الصفحة ${currentPage} من ${Math.max(1, Math.ceil(data.total / data.page_size))}` }), next]) : null;
      // The pager and the row actions redraw the list in place: focus stays in it rather than falling to the page top.
      const settle = holdFocus(results);
      results.replaceChildren(...[content, pages].filter(Boolean));
      settle();
    } catch (error) { if (request === requestId) { notice.textContent = error.message; notice.hidden = false; } }
    finally { if (request === requestId) results.setAttribute("aria-busy", "false"); }
  };
  const form = node("form", { class: "filter-row" }, [field(SOCifyLocale.text("بحث المهام"), query), field(SOCifyLocale.text("الحالة"), status), node("button", { type: "submit", class: "button ghost", text: SOCifyLocale.text("بحث") }), button(SOCifyLocale.text("تحديث القائمة"), () => { notice.hidden = true; return load(); })]);
  form.addEventListener("submit", event => { event.preventDefault(); notice.hidden = true; load(1); });
  body.append(form, notice, results);
  await load();
  return panel(SOCifyLocale.text(mine ? "مهامي داخل القضايا" : "دفعات الفريق"), body, true);
}

// The team's response-time policy: one budget per severity and the calendar it is counted in, applied to new cases.
async function teamSlaPanel() {
  const t = (value) => SOCifyLocale.text(value);
  const data = await api("/api/team/sla-policy");
  const severities = ["critical", "high", "medium", "low"];
  const policy = data.policy;
  // The noun agrees with the number in Arabic (3 to 10 take the plural); English keeps its short unit.
  const duration = (value) => (value % 60 === 0
    ? countText(value / 60, { one: "ساعة واحدة", two: "ساعتان", few: "{0} ساعات", other: "{0} ساعة" })
    : countText(value, { one: "دقيقة واحدة", two: "دقيقتان", few: "{0} دقائق", other: "{0} دقيقة" }));
  const calendarText = (calendar) => (calendar.mode === "business"
    ? [autopsyLabel(calendar.weekdays.includes(6) ? "sun_thu" : "mon_fri"), node("bdi", { dir: "ltr", text: `${calendar.start_hour}:00–${calendar.end_hour}:00` }), node("bdi", { dir: "ltr", text: calendar.timezone })]
    : [autopsyLabel("24x7"), node("bdi", { dir: "ltr", text: calendar.timezone })]);
  const body = node("div", { class: "panel-body" });
  if (policy) {
    body.append(
      node("ul", { class: "sla-policy-grid" }, severities.map((severity) => node("li", {}, [autopsyBadge(severity), node("strong", { text: duration(policy.minutes[severity]) })]))),
      node("p", { class: "panel-caption" }, metaLine([...calendarText(policy.calendar), SOCifyLocale.template`الإصدار ${policy.version}، للقضايا الجديدة`], "")),
    );
  } else {
    body.append(node("p", { class: "panel-caption", text: t("لا توجد سياسة؛ تُحسب المهلة بساعات ثابتة حسب الأولوية") }));
  }
  if (!data.can_manage) return panel(t("مهلة الاستجابة"), body, true);

  const current = policy || { minutes: data.suggested_minutes, calendar: { mode: "24x7", timezone: "UTC" } };
  const hours = Object.fromEntries(severities.map((severity) => [severity, node("input", { name: `hours_${severity}`, inputmode: "decimal", pattern: "[0-9]+([.][0-9]+)?", "data-numeric": "", autocomplete: "off", required: true, value: current.minutes[severity] / 60, dir: "ltr" })]));
  const mode = node("select", { name: "mode" }, ["24x7", "business"].map((value) => node("option", { value, selected: value === current.calendar.mode, text: autopsyLabel(value) })));
  const zone = autopsyChoice("timezone", autopsy.catalog.source_timezones || ["UTC"], current.calendar.timezone || "UTC", true);
  const weekdays = node("select", { name: "weekdays" }, ["sun_thu", "mon_fri"].map((value) => node("option", { value, selected: value === (current.calendar.weekdays?.includes(6) ? "sun_thu" : current.calendar.weekdays ? "mon_fri" : "sun_thu"), text: autopsyLabel(value) })));
  const start = node("input", { name: "start_hour", inputmode: "numeric", pattern: "[0-9]+", "data-numeric": "", autocomplete: "off", required: true, value: current.calendar.start_hour ?? 8, dir: "ltr" });
  const end = node("input", { name: "end_hour", inputmode: "numeric", pattern: "[0-9]+", "data-numeric": "", autocomplete: "off", required: true, value: current.calendar.end_hour ?? 16, dir: "ltr" });
  const holidays = node("input", { name: "holidays", maxlength: 1200, value: (current.calendar.holidays || []).join(", "), placeholder: "2026-12-18, 2027-02-22", dir: "ltr", autocomplete: "off" });
  const businessFields = [field(t("أيام العمل"), weekdays), field(t("ساعة بدء العمل"), start), field(t("ساعة انتهاء العمل"), end), field(t("أيام الإجازة"), holidays)];
  const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
  const submit = node("button", { type: "submit", class: "button primary", text: t("حفظ السياسة") });
  const form = SOCifyDrafts.track(node("form", { class: "form-grid", "aria-label": t("مهلة الاستجابة") }, [
    node("fieldset", { class: "span-2 sla-policy-hours" }, [node("legend", { text: t("المهلة بالساعات") }), ...severities.map((severity) => field(autopsyLabel(severity), hours[severity]))]),
    field(t("تقويم الاحتساب"), mode),
    field(t("المنطقة الزمنية"), zone.control),
    ...businessFields,
    errors,
    node("div", { class: "action-row span-2" }, submit),
  ]));
  const toggle = () => { for (const item of businessFields) { item.hidden = mode.value !== "business"; item.querySelector("input,select").required = !item.hidden && item.querySelector("[name=holidays]") === null; } };
  mode.addEventListener("change", toggle);
  toggle();
  onSubmit(form, async (event) => {
    event.preventDefault();
    errors.hidden = true;
    // Strict reads: "1,5", "8h" or an empty required field is marked on the form, never sent as NaN or a guess.
    const business = mode.value === "business";
    const readings = severities.map((severity) => [hours[severity], parseNumberField(hours[severity].value, { min: 1 / 60, max: 8760 })]);
    if (business) readings.push([start, parseNumberField(start.value, { integer: true, min: 0, max: 23 })], [end, parseNumberField(end.value, { integer: true, min: 1, max: 24 })]);
    const invalid = markInvalidNumbers(readings.map(([input, result]) => [input, result.value === null ? { invalid: true } : result]));
    if (invalid) {
      errors.textContent = t("أدخل المهلة بالساعات وساعات العمل أرقامًا صحيحة ضمن حدودها");
      errors.hidden = false;
      invalid.focus();
      return;
    }
    const value = (input) => readings.find(([candidate]) => candidate === input)[1].value;
    const calendar = { mode: mode.value, timezone: zone.input.autopsyValue() || "UTC" };
    if (business) {
      Object.assign(calendar, {
        weekdays: weekdays.value === "sun_thu" ? [6, 0, 1, 2, 3] : [0, 1, 2, 3, 4],
        start_hour: value(start),
        end_hour: value(end),
        holidays: holidays.value.split(/[\s,،]+/).map((value) => value.trim()).filter(Boolean),
      });
    }
    submit.disabled = true;
    try {
      await api("/api/team/sla-policy", { method: "PUT", body: { minutes: Object.fromEntries(severities.map((severity) => [severity, Math.round(value(hours[severity]) * 60)])), calendar } });
      SOCifyDrafts.saved(form);
      showMessage(t("حُفظت سياسة المهلة"), "success");
      await window.SOCifyAutopsy.team();
    } catch (error) { errors.textContent = error.message; errors.hidden = false; }
    finally { submit.disabled = false; }
  });
  body.append(policy ? node("details", { class: "sla-settings" }, [node("summary", { text: t("تعديل السياسة") }), form]) : form);
  return panel(t("مهلة الاستجابة"), body, true);
}

window.SOCifyAutopsy.team = async () => {
  begin("team");
  const data = await api("/api/team");
  autopsy.team = data;
  const root = node("div", {}, pageHead(SOCifyLocale.text("الفريق"), null));
  const t = (value) => SOCifyLocale.text(value);
  // Brings the batch assignment's choices up to date after a role is saved; set below when that form is shown.
  let offerAssignees = () => {};
  // A linked MSSP account: the person's name, and in place of an address the provider it acts for. Its role and access
  // come from the provider's grant, so the only action here is withdrawing it, which ends the grant too.
  const contact = (row) => (row.is_delegate ? delegateBadge(row.provider_name) : row.email || "—");
  const manage = (row) => {
    let dialog = null;
    const reload = async () => { dialog?.close(); await window.SOCifyAutopsy.team(); };
    // Promoting to manager and switching a manager off are confirmed with the manager's own password when the server asks.
    const handoff = autopsyForm({ handoff_to: { user: true }, reason: { required: true, max: 1000 } }, async (body) => { await withPasswordStepUp((extra) => api(`/api/team/members/${row.id}/deactivate`, { method: "POST", body: { ...body, ...extra } })); await reload(); }, {}, row.is_delegate ? { submitLabel: t("سحب الوصول") } : {});
    const sections = row.is_delegate
      ? [node("p", { class: "notice", text: t("دور هذا الحساب يحدده مزود الخدمة المدارة. سحب الوصول ينهي صلاحية المزود ويوقف الحساب وجلساته فورًا.") }), panel(t("سحب وصول الحساب المرتبط"), handoff, true)]
      : [panel(t("تغيير الدور وسحب الجلسات الحالية"), autopsyForm({ role: { label: t("الدور"), required: true, choices: data.roles.map((role) => role.role) } }, async (body) => {
          const result = await withPasswordStepUp((extra) => api(`/api/team/members/${row.id}`, { method: "PATCH", body: { ...body, ...extra } }));
          await reload();
          // The member already held the role (chosen again, or set by another manager meanwhile): the server changed nothing
          // and ended no session, and the page says so rather than closing as if it had.
          if (result?.updated === false) showMessage(node("span", {}, sentenceNodes(t("يحمل {0} هذا الدور مسبقًا؛ لم يتغير شيء"), [userText(row.name, "bdi")])), "success");
        }, row), true), panel(t("إيقاف الوصول وتسليم المسؤوليات"), handoff, true)];
    // The member's name is isolated inside the title: "Sara A. (L2)" keeps its bracket at its own end.
    dialog = autopsyModal(node("span", {}, sentenceNodes(t("إدارة {0}"), [userText(row.name, "bdi")])), node("div", {}, sections));
  };
  // Stacked on phones: every member is a card with its role, state and action, nothing cut off beside the screen.
  root.append(panel(t("أعضاء الفريق"), stackedTable([
    { label: t("الاسم"), value: (row) => node("span", { "data-user-content": "true", text: row.name }) },
    { label: t("البريد"), value: contact },
    { label: t("الدور"), value: (row) => roleBadge(row.role) },
    { label: t("الحالة"), value: (row) => (row.is_active ? t("نشط") : t("موقوف")) },
    // Membership belongs to the team's own managers: a linked MSSP manager sees the members but manages none of them.
    { label: t("إدارة"), value: (row) => (data.can_manage_members && row.is_active && row.role !== "admin" ? autopsyRowAction(button(t("إدارة العضو"), () => manage(row)), row.name) : "—") },
  ], data.members), true));
  if (permission("cases.read")) root.append(await teamSlaPanel());
  if (permission("cases.read") && window.SOCifyCompliance) root.append(await window.SOCifyCompliance.settingsPanel());
  if (window.SOCifyBranding) root.append(await window.SOCifyBranding.panel());
  if (data.can_manage_members) {
    const invite = autopsyForm({ email: { required: true, max: 254 }, role: { label: SOCifyLocale.text("الدور"), required: true, choices: data.roles.map((role) => role.role) } }, async (body) => {
      // An invitation as manager is confirmed with the inviting manager's password, as a promotion is. A refused address
      // or role (INVALID_INVITATION_REQUEST, its own code: the registration page's INVALID_INVITATION means an expired or
      // misdirected link) is said in the form with the keyboard back in the address, the field most often wrong.
      let invitation;
      try { invitation = await withPasswordStepUp((extra) => api("/api/team/invitations", { method: "POST", body: { ...body, ...extra } })); }
      catch (error) {
        if (error?.code === "INVALID_INVITATION_REQUEST") invite.querySelector("input[name=email]")?.focus();
        throw error;
      }
      const url = new URL("/register", window.location.origin);
      url.hash = new URLSearchParams({ invitation_token: invitation.invitation_token }).toString();
      autopsyModal(SOCifyLocale.text("رابط دعوة سري؛ سلّمه داخليًا لصاحب البريد المحدد"), node("div", {}, [node("p", {}, metaPair(SOCifyLocale.text("ينتهي"), timeNode(invitation.expires_at))), field(SOCifyLocale.text("رابط التسجيل بالدعوة"), node("input", { readonly: true, value: url.toString(), dir: "ltr" }))]));
    }, {}, { submitLabel: SOCifyLocale.text("إنشاء دعوة") });
    root.append(panel(SOCifyLocale.text("دعوة عضو جديد"), node("div", { class: "panel-body" }, invite), true));
    const policies = node("div", { class: "panel-body" });
    // Nothing is redrawn after a role is saved, so the open sections, the boxes and the keyboard stay where they are; what
    // else on the page reads the role policy (who the batch assignment offers) follows the saved boxes in place.
    for (const role of data.roles.filter((item) => item.role !== "soc_manager")) {
      const choices = node("div", { class: "check-grid" });
      const inputs = role.available.map((value) => {
        const input = node("input", { type: "checkbox", checked: role.permissions.includes(value), value });
        choices.append(field(permissionLabel(value), input));
        return input;
      });
      policies.append(node("details", { class: "team-role-policy", "data-role": role.role }, [node("summary", { text: SOCifyLocale.template`صلاحيات ${autopsyLabel(role.role)}` }), node("div", { class: "panel-body" }, [choices, button(SOCifyLocale.text("حفظ حدود الدور"), async () => {
        // The server keeps exactly the boxes sent, so the section stays as it is, open, with the save confirmed.
        const permissions = inputs.filter((input) => input.checked).map((input) => input.value);
        try {
          await api(`/api/team/roles/${role.role}`, { method: "PUT", body: { permissions } });
          role.permissions = permissions;
          showMessage(SOCifyLocale.template`حُفظت صلاحيات ${autopsyLabel(role.role)}`, "success");
          offerAssignees();
        } catch (error) { handleError(error); }
      })])]));
    }
    root.append(panel(SOCifyLocale.text("صلاحيات الأدوار"), policies, true));
  }
  if (data.can_manage) {
    const recent = await api("/api/cases?page_size=100");
    const cases = recent.items.filter((item) => !["closed", "cancelled", "false_positive"].includes(item.status) && (!window.SOCifyWorkspace?.selection.required || window.SOCifyWorkspace.selection.case_ids.includes(item.id)));
    // The chooser offers the newest 100 cases; with more in the team it says so, rather than leave an older case silently absent.
    const truncated = recent.total > recent.items.length ? node("p", { class: "field-hint span-2", role: "note", "data-case-list-truncated": "", text: countText(recent.total, { few: "يضم الفريق {0} قضايا، وتعرض القائمة أحدث {1} منها فقط.", other: "يضم الفريق {0} قضية، وتعرض القائمة أحدث {1} منها فقط." }, recent.items.length) }) : null;
    const selected = autopsyChoice("case_id", cases.map((item) => ({ value: item.id, label: `${item.reference} | ${item.title}` })), "", true);
    // Until a case is chosen, the batch field holds its place beside it, disabled.
    const batchPlaceholder = () => field(SOCifyLocale.text("دفعة من القضية المحددة"), node("select", { disabled: true, "aria-disabled": "true" }, node("option", { text: SOCifyLocale.text("اختر القضية أولًا") })));
    const batchHolder = node("div", {}, batchPlaceholder());
    let batchChoice = null;
    let selectionRequest = 0;
    selected.input.addEventListener("input", () => { ++selectionRequest; batchChoice = null; batchHolder.replaceChildren(batchPlaceholder()); });
    selected.input.addEventListener("change", async () => {
      const request = ++selectionRequest;
      batchChoice = null;
      batchHolder.replaceChildren(batchPlaceholder());
      try {
        const caseId = selected.input.autopsyValue();
        const imports = await api(`/api/cases/${caseId}/imports?page_size=100`);
        if (request !== selectionRequest) return;
        batchChoice = autopsyChoice("job_id", imports.items.filter((job) => ["completed", "completed_with_errors"].includes(job.status)).map((job) => ({ value: job.id, label: `${job.original_filename || job.filename} | ${countText(job.accepted, LOG_FORMS)}` })), "", true);
        // The chooser offers the case's newest 100 imports; with more, it says so, as the case list above does.
        const older = imports.has_more ? node("p", { class: "field-hint", role: "note", "data-batch-list-truncated": "", text: countText(imports.total, { few: "للقضية {0} دفعات استيراد، وتعرض القائمة أحدث {1} منها فقط.", other: "للقضية {0} دفعة استيراد، وتعرض القائمة أحدث {1} منها فقط." }, imports.items.length) }) : null;
        batchHolder.replaceChildren(...[field(SOCifyLocale.text("دفعة من القضية المحددة"), batchChoice.control), older].filter(Boolean));
      }
      catch (error) { if (request === selectionRequest) { batchChoice = null; batchHolder.replaceChildren(node("p", { text: error.message })); } }
    });
    let offered = teamAssignees(data);
    const form = autopsyForm({ assignee: { required: true, choices: offered }, instructions: { required: true, max: 2000 } }, async (body) => {
      if (!batchChoice) throw new Error(SOCifyLocale.text("اختر قضية ثم دفعة مكتملة منها"));
      await api("/api/team/assignments", { method: "POST", body: { ...body, case_id: selected.input.autopsyValue(), job_id: batchChoice.input.autopsyValue() } });
      await window.SOCifyAutopsy.team();
    }, {}, { submitLabel: SOCifyLocale.text("إسناد الدفعة") });
    form.prepend(...[field(SOCifyLocale.text("القضية"), selected.control), truncated, batchHolder].filter(Boolean));
    // A saved role policy changes who can take a batch: the choices follow it, keeping the person already chosen while
    // they still qualify and the keyboard where it was; the rest of the form stays as it is.
    offerAssignees = () => {
      const choices = teamAssignees(data);
      if (JSON.stringify(choices) === JSON.stringify(offered)) return;
      offered = choices;
      const settle = holdFocus(form);
      form.replaceChoice("assignee", choices, form.choiceValue("assignee") ?? "");
      settle();
    };
    root.append(panel(SOCifyLocale.text("إسناد دفعة سجلات"), node("div", { class: "panel-body" }, form), true));
  }
  if (permission("cases.read")) root.append(await autopsyAssignmentQueue());
  finish(root);
};
