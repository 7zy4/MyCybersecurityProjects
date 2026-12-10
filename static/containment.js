"use strict";

// Containment on the case's response tab: request an action on an asset or indicator, approve or reject it (managers,
// never the requester), see the dry-run result or the real one, and roll it back. The Integrations page lists the
// connectors the server declared, for the manager to switch on and take out of simulation; the case list shows a
// manager what waits for approval.
window.SOCifyContainment = (() => {
  const t = (value) => SOCifyLocale.text(value);
  const CLOSED_STATUSES = new Set(["closed", "cancelled"]);
  const actionLabels = {
    isolate_host: () => t("عزل جهاز"),
    disable_user_and_revoke_sessions: () => t("تعطيل حساب وإلغاء جلساته"),
    block_indicator: () => t("حظر مؤشر"),
    quarantine_artifact: () => t("حجر ملف"),
  };
  const stateLabels = {
    // "ملغى" also names a revoked API token; the request's own context key reads "Cancelled" in English, as its button does.
    pending_approval: () => t("بانتظار الاعتماد"), rejected: () => t("مرفوض"), cancelled: () => SOCifyLocale.text("ملغى", "containment"), approved: () => t("معتمد"),
    executing: () => t("قيد التنفيذ"), succeeded: () => t("نُفذ"), failed: () => t("فشل التنفيذ"), outcome_unknown: () => t("نتيجة غير معروفة"),
    rolling_back: () => t("قيد التراجع"), rolled_back: () => t("تم التراجع"), rollback_failed: () => t("فشل التراجع"),
  };
  // A request's state is a workflow status, never a severity: its tag uses the status tones (socify.css), so "failed" is
  // never read as "critical". A state without a tone here (rejected, cancelled, approved) keeps the neutral tag.
  const stateTone = {
    pending_approval: "tone-progress", executing: "tone-progress", rolling_back: "tone-progress",
    outcome_unknown: "tone-attention", failed: "tone-danger", rollback_failed: "tone-danger", succeeded: "tone-positive", rolled_back: "tone-positive",
  };
  const targetLabels = {
    host: () => t("جهاز"), user: () => t("حساب"), ip: () => t("عنوان IP"), domain: () => t("نطاق"), url: () => t("رابط"), sha256: () => t("بصمة SHA-256"), sha1: () => t("بصمة SHA-1"),
  };
  const kindLabels = { wazuh: "Wazuh", microsoft: "Microsoft Defender + Entra", webhook: () => t("Webhook موقّع") };
  // Words for a recorded value; one a newer server added (a new state, action or target type) reads through the shared
  // labels (auditLabel: words, never a raw snake_case key) instead of breaking the panel.
  const named = (table, value) => (Object.prototype.hasOwnProperty.call(table, value) ? table[value]() : auditLabel(value));
  const kindLabel = (kind) => (typeof kindLabels[kind] === "function" ? kindLabels[kind]() : kindLabels[kind] || kind);
  const indicatorTarget = { ip: "ip", domain: "domain", url: "url", sha256: "sha256", sha1: "sha1", hostname: "host" };
  // The rollback plan is stored as the action's key, ":manual" when the connector cannot roll it back
  // (socify.containment._rollback_plan), and read here in the interface language.
  const rollbackPlans = {
    isolate_host: () => t("أطلق الجهاز من العزل بعد التحقق من إزالة التهديد."),
    disable_user_and_revoke_sessions: () => t("أعد تفعيل الحساب بعد إعادة تعيين كلمة المرور وإعادة تسجيل المصادقة متعددة العوامل؛ تبقى الجلسات ملغاة."),
    block_indicator: () => t("أزل حظر المؤشر بعد إغلاق التهديد أو إن تسبب في تنبيهات كاذبة."),
    quarantine_artifact: () => t("أعد الملف من الحجر من منصة حماية الأجهزة إن ثبت أنه سليم."),
  };
  function rollbackPlan(stored) {
    const [action, mode] = String(stored || "").split(":");
    const text = rollbackPlans[action] ? rollbackPlans[action]() : String(stored || "—");
    return mode === "manual" ? `${text} ${t("لا يتراجع الموصل عن هذا الإجراء؛ يُنفذ التراجع يدويًا.")}` : text;
  }
  // Why an action failed or its outcome is unknown, in words: the stored code is what the egress service or SOCify
  // recorded (socify.containment.connectors). A code a newer server added still shows as itself, isolated left to right.
  const failureLabels = {
    CONTAINMENT_TEAM_NOT_BOUND: () => t("الموصل غير مربوط بهذا الفريق في إعدادات الخادم، فلم يُرسل شيء إلى المورد؛ يربطه مسؤول الخادم."),
    CONTAINMENT_AGENTS_NOT_CONFIGURED: () => t("لم يحدد مسؤول الخادم الوكلاء الذين ينفذون هذا الإجراء في إعدادات الموصل."),
    CONTAINMENT_AUTH_FAILED: () => t("رفض المورد بيانات دخول الموصل؛ يراجعها مسؤول الخادم."),
    CONTAINMENT_LOOKUP_FAILED: () => t("تعذر البحث عن الهدف لدى المورد."),
    CONTAINMENT_REMOTE_REFUSED: () => t("رفض المورد الطلب ولم ينفذه."),
    CONTAINMENT_ROLLBACK_MANUAL: () => t("لا يتراجع الموصل عن هذا الإجراء؛ يُنفذ التراجع يدويًا من منصة المورد."),
    CONTAINMENT_ACTION_UNSUPPORTED: () => t("لم يُعرّف لهذا الموصل أمر ينفذ هذا الإجراء."),
    CONTAINMENT_TARGET_INVALID: () => t("الهدف لا يناسب هذا الإجراء أو هذا الموصل."),
    CONTAINMENT_TARGET_NOT_FOUND: () => t("لم يجد المورد الهدف."),
    CONTAINMENT_TARGET_AMBIGUOUS: () => t("وجد المورد أكثر من هدف بهذا الاسم، فلم ينفذ شيئًا."),
    CONTAINMENT_OUTCOME_UNKNOWN: () => t("انقطع الاتصال بعد إرسال الطلب، فلا يُعرف إن نُفذ."),
    CONTAINMENT_RESULT_LOST: () => t("ضاعت نتيجة الطلب بعد إرساله، فلا يُعرف إن نُفذ."),
    CONTAINMENT_QUEUE_FAILED: () => t("تعذر وضع الطلب في قائمة الإرسال؛ لم يُرسل شيء."),
    CONTAINMENT_QUEUE_LOST: () => t("ضاع الطلب قبل إرساله؛ لم يُرسل شيء."),
    CONTAINMENT_FAILED: () => t("تعذر التنفيذ لدى المورد."),
  };
  const failureText = (code) => (Object.prototype.hasOwnProperty.call(failureLabels, code)
    ? node("span", { "data-error-code": code, text: failureLabels[code]() })
    : node("bdi", { dir: "ltr", "data-error-code": code, text: code }));
  // A list the panel can work without (suggestions, the approval list): a failure is logged, never silent.
  const orEmpty = (code) => (error) => {
    if (error?.name !== "AbortError") console.error(code, error?.status || "", error?.code || "", error?.message || "");
    return { items: [] };
  };

  // Values already recorded in the case, offered for each target type so the analyst rarely types one.
  async function suggestions(caseId) {
    const [assets, indicators] = await Promise.all([
      api(`/api/cases/${caseId}/records?kind=asset&limit=100`).catch(orEmpty("CONTAINMENT_SUGGESTIONS_UNAVAILABLE")),
      api(`/api/cases/${caseId}/records?kind=indicator&limit=100`).catch(orEmpty("CONTAINMENT_SUGGESTIONS_UNAVAILABLE")),
    ]);
    const byType = {};
    for (const record of assets.items) if (record.payload?.name) (byType.host ||= []).push({ value: record.payload.name, record: record.id });
    for (const record of indicators.items) {
      const type = indicatorTarget[record.payload?.type];
      if (type && record.payload?.value) (byType[type] ||= []).push({ value: record.payload.value, record: record.id });
    }
    return byType;
  }

  function requestForm(caseId, data, known, refresh) {
    const usable = data.connectors.filter((connector) => connector.enabled && connector.actions.length);
    // The order a responder thinks in, not the order the server's JSON happens to use.
    const actions = Object.keys(actionLabels).filter((action) => data.actions[action] && usable.some((connector) => connector.actions.includes(action)));
    if (!actions.length) return null;
    const action = node("select", { name: "action" }, actions.map((value) => node("option", { value, text: `${actionLabels[value]()} | ${data.actions[value].d3fend.id}` })));
    const connector = node("select", { name: "connector" });
    const targetType = node("select", { name: "target_type" });
    const choice = node("select", { name: "target_choice" });
    const custom = node("input", { name: "target_value", maxlength: 2000, autocomplete: "off", dir: "ltr" });
    const host = node("input", { name: "host", maxlength: 253, autocomplete: "off", dir: "ltr" });
    const reason = node("textarea", { name: "reason", required: true, minlength: 10, maxlength: 1000, rows: 3 });
    const hostField = field(t("الجهاز الذي يحمل الملف"), host);
    const customField = field(t("القيمة"), custom);
    const simulation = node("p", { class: "field-hint span-2", role: "note" });
    // The target types the chosen connector takes for the action (Microsoft Defender quarantines by SHA-1 only).
    const connectorTargets = () => {
      const selected = usable.find((entry) => entry.name === connector.value);
      return selected?.targets?.[action.value] || data.actions[action.value].targets;
    };
    const syncTargetTypes = () => {
      const current = targetType.value;
      const allowed = connectorTargets();
      targetType.replaceChildren(...allowed.map((value) => node("option", { value, text: named(targetLabels, value) })));
      if (allowed.includes(current)) targetType.value = current;
    };
    const sync = () => {
      const options = usable.filter((entry) => entry.actions.includes(action.value));
      connector.replaceChildren(...options.map((entry) => node("option", { value: entry.name, text: `${entry.name} | ${kindLabel(entry.kind)}` })));
      syncTargetTypes();
      hostField.hidden = action.value !== "quarantine_artifact";
      host.required = !hostField.hidden;
      syncTargets();
    };
    const syncTargets = () => {
      const values = known[targetType.value] || [];
      choice.replaceChildren(...values.map((entry) => node("option", { value: `${entry.record}`, text: entry.value })), node("option", { value: "", text: t("قيمة أخرى") }));
      customField.hidden = values.length > 0 && choice.value !== "";
      custom.required = !customField.hidden;
      const selected = usable.find((entry) => entry.name === connector.value);
      simulation.textContent = selected?.dry_run ? t("هذا الموصل في وضع المحاكاة: يُسجل ما كان سيُرسل دون تنفيذه.") : t("هذا الموصل ينفذ فعليًا بعد الاعتماد.");
    };
    action.addEventListener("change", sync);
    targetType.addEventListener("change", syncTargets);
    connector.addEventListener("change", () => { syncTargetTypes(); syncTargets(); });
    choice.addEventListener("change", () => { customField.hidden = choice.value !== ""; custom.required = !customField.hidden; });
    const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
    const submit = node("button", { type: "submit", class: "button primary", text: t("طلب الإجراء") });
    // Opened from an asset or indicator card: choose the action that fits it, its type and the record itself.
    const prefill = (recordId) => {
      const type = Object.keys(known).find((key) => (known[key] || []).some((entry) => `${entry.record}` === `${recordId}`));
      if (!type) return false;
      const wanted = { host: "isolate_host", user: "disable_user_and_revoke_sessions" }[type] || "block_indicator";
      const fitting = [wanted, ...actions].find((candidate) => actions.includes(candidate) && usable.some((entry) => entry.actions.includes(candidate) && (entry.targets?.[candidate] || data.actions[candidate].targets).includes(type)));
      if (!fitting) return false;
      action.value = fitting;
      sync();
      // A connector that takes this target type for the action, so the type can be chosen.
      const able = usable.find((entry) => entry.actions.includes(fitting) && (entry.targets?.[fitting] || data.actions[fitting].targets).includes(type));
      if (able) { connector.value = able.name; syncTargetTypes(); }
      targetType.value = type;
      syncTargets();
      choice.value = `${recordId}`;
      choice.dispatchEvent(new Event("change"));
      return true;
    };
    const form = SOCifyDrafts.track(node("form", { class: "form-grid", "aria-label": t("طلب احتواء") }, [
      field(t("الإجراء"), action), field(t("الموصل"), connector), field(t("نوع الهدف"), targetType), field(SOCifyLocale.text("الهدف", "containment"), choice),
      customField, hostField, field(t("السبب"), reason, true), simulation, errors, node("div", { class: "action-row span-2" }, submit),
    ]));
    sync();
    form.prefill = prefill;
    onSubmit(form, async () => {
      errors.hidden = true;
      const picked = (known[targetType.value] || []).find((entry) => `${entry.record}` === choice.value);
      const body = { action: action.value, connector: connector.value, target_type: targetType.value, target_value: picked ? picked.value : custom.value.trim(), reason: reason.value.trim() };
      if (picked) body.record_id = picked.record;
      if (!hostField.hidden) body.host = host.value.trim();
      let created;
      try { created = await api(`/api/cases/${caseId}/containment`, { method: "POST", body }); }
      catch (error) { errors.textContent = error.message; errors.hidden = false; return; }
      SOCifyDrafts.saved(form);
      await settled(refresh, created.action.id, t("سُجل طلب الاحتواء وينتظر الاعتماد"));
    });
    return form;
  }

  // After a request or a decision the list is drawn again: the card of the request acted on takes focus (its buttons
  // changed with its state), and the outcome is said, so a keyboard or screen-reader user is neither dropped at the
  // top of the page nor left guessing whether it was recorded.
  async function settled(refresh, id, done) {
    try { await refresh(); }
    catch (error) { handleError(error); return; }
    document.getElementById(`containment-request-${id}`)?.focus();
    showMessage(done, "success");
  }

  function decisionControls(item, data, refresh) {
    const holder = node("div", { class: "containment-decision" });
    const errors = node("p", { class: "notice", role: "alert", hidden: true });
    // The password a decision may need. The list says whether it is needed when it is drawn, and the server weighs that
    // again when the decision arrives (someone may have rated the asset meanwhile): a form drawn without the field gains
    // it when the server asks. That request, and a wrong password, are said beside the field, which is emptied and
    // focused for another try.
    const guarded = (form, label, needed) => {
      const input = node("input", { type: "password", name: "current_password", autocomplete: "current-password", required: true });
      const note = node("p", { class: "notice", role: "alert", id: uniqueId("containment-password"), hidden: true });
      input.setAttribute("aria-describedby", note.id);
      const passwordField = field(label, input);
      const show = () => { if (!form.contains(input)) form.querySelector('button[type="submit"]').before(passwordField); };
      if (needed) show();
      form.append(note);
      return {
        input,
        body: () => (form.contains(input) ? { current_password: input.value } : {}),
        clear: () => { note.hidden = true; },
        refused: (error) => {
          if (!["REAUTHENTICATION_REQUIRED", "REAUTHENTICATION_FAILED"].includes(error?.code)) return false;
          show();
          note.textContent = error.message;
          note.hidden = false;
          input.value = "";
          input.focus();
          return true;
        },
      };
    };
    const call = (path, body, done, guard = null) => async () => {
      errors.hidden = true;
      guard?.clear();
      try { await api(`/api/containment/${item.id}/${path}`, { method: "POST", body: { ...body(), ...(guard ? guard.body() : {}) } }); }
      catch (error) {
        if (!guard?.refused(error)) { errors.textContent = error.message; errors.hidden = false; }
        return;
      }
      await settled(refresh, item.id, done);
    };
    const mine = item.requested_by === state.user?.id;
    // Several requests can be open at once: each action button is named with the request it acts on ("Roll back: Isolate
    // host FIN-WS-07"), and its name still starts with its visible label.
    const subject = `${named(actionLabels, item.action)} ${item.target_value}`;
    const forItem = (control) => { control.setAttribute("aria-label", `${control.textContent.trim()}: ${subject}`); return control; };
    const buttons = [];
    const slot = node("div", { class: "intake-action-form" });
    // A closed or cancelled case is read-only: nothing is approved or rolled back from it (the server refuses it too).
    if (item.state === "pending_approval" && data.can_approve && !mine && !data.case_locked) {
      const approveSubmit = node("button", { type: "submit", class: "button primary", text: t("اعتماد وتنفيذ") });
      // A linked MSSP account has no password of its own: its owner confirms with their provider account's password.
      // The server says when the password is needed (an important target, or a host or account nobody rated).
      const passwordLabel = state.user?.is_delegate ? t("كلمة مرور حسابك في الفريق المزوّد لتأكيد الإجراء") : t("كلمة مرورك لتأكيد الإجراء");
      const approveForm = node("form", { class: "inline-action" }, [approveSubmit]);
      const approveGuard = guarded(approveForm, passwordLabel, item.step_up_required);
      onSubmit(approveForm, call("decision", () => ({ decision: "approve" }), t("اعتُمد طلب الاحتواء"), approveGuard));
      const reason = node("input", { name: "reason", required: true, minlength: 3, maxlength: 1000, autocomplete: "off" });
      const rejectSubmit = node("button", { type: "submit", class: "button", text: t("تأكيد الرفض") });
      const rejectForm = node("form", { class: "inline-action" }, [field(t("سبب الرفض"), reason), rejectSubmit]);
      onSubmit(rejectForm, call("decision", () => ({ decision: "reject", reason: reason.value.trim() }), t("رُفض طلب الاحتواء")));
      // Like reject and roll back, approve moves focus into the form it opens: the password when one is needed, else
      // the button that approves.
      buttons.push(forItem(button(t("اعتماد الطلب"), () => { slot.replaceChildren(approveForm); (approveForm.contains(approveGuard.input) ? approveGuard.input : approveSubmit).focus(); }, "primary")), forItem(button(t("رفض الطلب"), () => { slot.replaceChildren(rejectForm); reason.focus(); })));
    }
    if (item.state === "pending_approval" && (mine || data.can_approve)) {
      // Cancelling withdraws the request for good, beside approve and reject: the person confirms it, naming the action
      // and its target. The target is isolated, so an address keeps its order inside the Arabic question.
      const cancel = forItem(button(t("إلغاء الطلب"), null));
      const cancelRequest = call("cancel", () => ({}), t("أُلغي طلب الاحتواء"));
      cancel.addEventListener("click", async () => {
        const target = "⁨" + item.target_value + "⁩";
        if (cancel.getAttribute("aria-busy") === "true" || !window.confirm(SOCifyLocale.template`إلغاء طلب ${named(actionLabels, item.action)} على ${target}؟ يُسحب الطلب دون تنفيذ، ويلزم طلب جديد لتنفيذه لاحقًا.`)) return;
        // Busy rather than disabled: a disabled button drops the keyboard to the page before the list is drawn again.
        cancel.setAttribute("aria-busy", "true");
        try { await cancelRequest(); } finally { cancel.removeAttribute("aria-busy"); }
      });
      buttons.push(cancel);
    }
    // The server says whether a rollback may be asked for now: after a success, an unknown outcome (the action may have
    // run) or a rollback that failed (the action is still in place at the vendor).
    if (item.rollback_allowed && data.can_approve && !data.case_locked) {
      const reason = node("input", { name: "reason", required: true, minlength: 5, maxlength: 1000, autocomplete: "off" });
      const rollbackSubmit = node("button", { type: "submit", class: "button", text: t("تنفيذ التراجع") });
      // Rolling back a live action is weighed as approving it was: the server says when the password is needed.
      const rollbackPasswordLabel = state.user?.is_delegate ? t("كلمة مرور حسابك في الفريق المزوّد لتأكيد التراجع") : t("كلمة مرورك لتأكيد التراجع");
      const rollbackForm = node("form", { class: "inline-action" }, [field(t("سبب التراجع"), reason), rollbackSubmit]);
      const rollbackGuard = guarded(rollbackForm, rollbackPasswordLabel, item.rollback_step_up_required);
      onSubmit(rollbackForm, call("rollback", () => ({ reason: reason.value.trim() }), t("طُلب التراجع عن الإجراء"), rollbackGuard));
      buttons.push(forItem(button(t("تراجع"), () => { slot.replaceChildren(rollbackForm); reason.focus(); })));
      // A real action rolled back at the vendor's console is recorded as such: the only way to settle one no connector
      // can roll back. A simulation sent nothing, so it has nothing to undo by hand.
      if (!item.dry_run) {
        const manualReason = node("input", { name: "reason", required: true, minlength: 5, maxlength: 1000, autocomplete: "off" });
        const manualSubmit = node("button", { type: "submit", class: "button", text: t("تأكيد التراجع اليدوي") });
        const manualForm = node("form", { class: "inline-action" }, [field(t("ما الذي تراجعت عنه يدويًا ومتى"), manualReason), manualSubmit]);
        onSubmit(manualForm, call("manual-rollback", () => ({ reason: manualReason.value.trim() }), t("سُجل التراجع اليدوي")));
        buttons.push(forItem(button(t("تسجيل تراجع يدوي"), () => { slot.replaceChildren(manualForm); manualReason.focus(); })));
      }
    }
    if (!buttons.length) return null;
    holder.append(node("div", { class: "action-row" }, buttons), slot, errors);
    return holder;
  }

  // What a simulation would have asked the connector for, as one sentence per operation: the action, its target and, for
  // a file, the device holding it.
  const SIMULATED = {
    execute: ["لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب: {0} للهدف {1}", "لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب: {0} للهدف {1} في الجهاز {2}"],
    rollback: ["لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب التراجع عن: {0} للهدف {1}", "لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب التراجع عن: {0} للهدف {1} في الجهاز {2}"],
  };
  function simulated(sent) {
    const [plain, onDevice] = SIMULATED[sent.operation === "rollback" ? "rollback" : "execute"];
    return node("span", {}, sentenceNodes(t(sent.host ? onDevice : plain), [
      sent.action ? named(actionLabels, sent.action) : "—",
      node("bdi", { dir: "ltr", "data-user-content": "true", text: sent.target_value || "—" }),
      node("bdi", { dir: "ltr", "data-user-content": "true", text: sent.host || "" }),
    ]));
  }

  function actionCard(item, data, refresh) {
    const radius = item.blast_radius;
    const facts = [
      // "الهدف" is also a report's objective; the request's own context key reads "Target" in English.
      [SOCifyLocale.text("الهدف", "containment"), node("bdi", { dir: "ltr", "data-user-content": "true", text: item.target_value })],
      [t("نوع الهدف"), named(targetLabels, item.target_type)],
      [t("الموصل"), metaLine([node("bdi", { dir: "ltr", text: item.connector }), item.dry_run ? t("محاكاة") : null], "")],
      [t("أهمية الأصل"), item.criticality === "unknown" ? t("غير مسجلة") : autopsyLabel(item.criticality)],
      // This case's recorded assets the action reaches (a blocked domain reaches the hosts below it), most important first.
      ...(radius.covered_assets?.length ? [[t("أصول القضية التي يصلها الإجراء"), metaLine(radius.covered_assets.map((asset) => node("span", {}, [
        node("bdi", { dir: "ltr", "data-user-content": "true", text: asset.name }), asset.importance === "unknown" ? null : ` (${autopsyLabel(asset.importance)})`,
      ])), "")]] : []),
      [t("قضايا مفتوحة أخرى تذكره"), String(radius.other_open_cases)],
      [t("طلبه"), metaLine([node("bdi", { "data-user-content": "true", text: item.requested_by_name }), timeNode(item.requested_at)], "")],
    ];
    // The card names the device as its action does ("Isolate device", "Device holding the file"); elsewhere the same
    // Arabic word is a log's host.
    if (item.host) facts.splice(1, 0, [SOCifyLocale.text("الجهاز", "containment"), node("bdi", { dir: "ltr", text: item.host })]);
    if (item.decided_by_name) facts.push([item.state === "rejected" ? t("رفضه") : t("اعتمده"), metaLine([node("bdi", { "data-user-content": "true", text: item.decided_by_name }), timeNode(item.decided_at)], "")]);
    if (item.decision_reason) facts.push([t("السبب"), node("bdi", { "data-user-content": "true", text: item.decision_reason })]);
    // Who asked for the rollback (or recorded one made by hand at the vendor's console), when it was done, and why: the
    // reason a manager typed for a manual rollback is the only record of what was undone.
    if (item.rollback_by_name) {
      facts.push([item.state === "rolled_back" ? t("تراجع عنه") : t("طلب التراجع"), metaLine([
        node("bdi", { "data-user-content": "true", text: item.rollback_by_name }), item.rolled_back_at ? timeNode(item.rolled_back_at) : null,
      ], "")]);
    }
    if (item.rollback_reason) facts.push([t("سبب التراجع"), node("bdi", { "data-user-content": "true", text: item.rollback_reason })]);
    if (item.error_code) facts.push([t("الخطأ"), failureText(item.error_code)]);
    // What a live run would have asked the connector to do, in words; nothing left SOCify.
    if (item.reference?.simulated) facts.push([t("نتيجة المحاكاة"), simulated(item.reference.would_send || {})]);
    // The card can take focus (not by Tab): a decision redraws the list, and focus comes back to the request it acted on.
    return node("li", { class: "containment-item", id: `containment-request-${item.id}`, tabindex: "-1", "data-containment-id": item.id }, [
      node("div", { class: "containment-head" }, [
        node("strong", { text: named(actionLabels, item.action) }),
        item.d3fend ? node("span", { class: "badge", dir: "ltr", title: item.d3fend.name, text: item.d3fend.id }) : null,
        node("span", { class: `badge badge-status status-tone ${stateTone[item.state] || ""}`.trim(), "data-containment-state": item.state, text: named(stateLabels, item.state) }),
      ]),
      node("p", { class: "containment-reason", "data-user-content": "true", text: item.reason }),
      item.state === "outcome_unknown" ? node("p", { class: "notice warning", role: "note", text: t("قد يكون الإجراء نُفذ لدى المورد وقد لا يكون؛ تحقق من حالته في منصة المورد قبل أي خطوة أخرى.") }) : null,
      node("dl", { class: "containment-facts" }, facts.flatMap(([label, value]) => [node("dt", { text: label }), node("dd", {}, value)])),
      node("details", {}, [node("summary", { text: t("خطة التراجع") }), node("p", { text: rollbackPlan(item.rollback_plan) })]),
      decisionControls(item, data, refresh),
    ]);
  }

  async function panelFor(caseId, current) {
    const body = node("div", { class: "panel-body containment" });
    // ?contain=<record id> comes from "Request containment" on an asset or indicator card. It chooses the form once: it
    // leaves the address, so the redraw after the request (or any decision) neither opens the form again with the same
    // target nor scrolls the page back to it.
    const address = new URL(location.href);
    let requested = Number(address.searchParams.get("contain"));
    if (address.searchParams.has("contain")) {
      address.searchParams.delete("contain");
      history.replaceState(history.state, "", address.pathname + address.search + address.hash);
    }
    const refresh = async () => {
      const [data, known] = await Promise.all([api(`/api/cases/${caseId}/containment`), suggestions(caseId)]);
      const settle = holdFocus(body);
      data.case_locked = CLOSED_STATUSES.has(current.status);
      const parts = [];
      if (!data.connectors.length && !data.items.length) {
        parts.push(node("p", { class: "panel-caption", text: t("لا توجد موصلات احتواء معرّفة في إعدادات الخادم.") }));
      } else {
        if (data.can_request && !data.case_locked) {
          const form = requestForm(caseId, data, known, refresh);
          const prefilled = Boolean(form && Number.isSafeInteger(requested) && requested > 0 && form.prefill(requested));
          parts.push(form ? node("details", { class: "containment-request", open: !data.items.length || prefilled }, [node("summary", { text: t("طلب إجراء احتواء") }), form])
            : node("p", { class: "panel-caption", text: t("لم يفعّل مدير الأمن السيبراني موصلًا للاحتواء بعد.") }));
          if (prefilled) {
            // The panel is built before the page shows it: bring the form into view once the page is in place.
            const reveal = () => { body.closest("#containment")?.scrollIntoView({ block: "start" }); form.querySelector("textarea[name=reason]")?.focus({ preventScroll: true }); };
            if (body.isConnected) reveal(); else document.addEventListener("socify:workspace-ready", () => requestAnimationFrame(reveal), { once: true });
          }
          else if (requested > 0) parts.unshift(node("p", { class: "notice", role: "status", text: t("لا يوجد موصل مفعّل يدعم هذا الهدف؛ اختر الإجراء والهدف يدويًا أو اطلب من المدير تفعيل موصل.") }));
        }
        parts.push(data.items.length ? node("ul", { class: "containment-list" }, data.items.map((item) => actionCard(item, data, refresh))) : node("p", { class: "panel-caption", text: t("لا توجد إجراءات احتواء في هذه القضية") }));
      }
      requested = 0;
      body.replaceChildren(...parts);
      settle();
    };
    try { await refresh(); } catch (error) { body.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })); }
    const section = panel(t("الاحتواء"), body, true);
    section.id = "containment";
    return section;
  }

  // Integrations page: the connectors the operator declared, for the manager to enable and take out of simulation.
  async function connectorsPanel() {
    const data = await api("/api/containment/catalog");
    const body = node("div", { class: "panel-body" });
    if (!data.connectors.length) {
      body.append(node("p", { class: "panel-caption", text: t("لا توجد موصلات احتواء معرّفة؛ يعرّفها مسؤول الخادم في بيئة خدمة الإرسال.") }));
      return panel(t("موصلات الاحتواء"), body, true);
    }
    if (!data.egress_enabled) body.append(node("p", { class: "panel-caption", text: t("الإرسال الخارجي معطّل؛ تعمل الموصلات في المحاكاة فقط.") }));
    // "موقوف" is also a suspended member's state; a switched-off connector has its own context key ("Off" in English).
    const statusText = (item) => (item.enabled ? (item.dry_run ? t("مفعّل في المحاكاة") : t("مفعّل للتنفيذ")) : SOCifyLocale.text("موقوف", "connector"));
    // Each row's status badge, so a save shows the connector's new state at once (from the server's answer).
    const badges = new Map();
    body.append(stackedTable([
      { label: t("الموصل"), value: (item) => metaLine([node("bdi", { dir: "ltr", text: item.name }), kindLabel(item.kind)], "") },
      { label: t("الإجراءات"), value: (item) => node("div", { class: "tag-list" }, item.actions.map((action) => node("span", { class: "badge", text: named(actionLabels, action) }))) },
      { label: t("الحالة"), value: (item) => { const badge = node("span", { class: "badge", "data-connector-state": item.name, text: statusText(item) }); badges.set(item.name, badge); return badge; } },
      { label: t("إجراء"), value: (item) => {
        if (!data.can_manage) return "—";
        const enabled = node("input", { type: "checkbox", name: `enabled-${item.name}`, checked: item.enabled });
        const dryRun = node("input", { type: "checkbox", name: `dry-${item.name}`, checked: item.dry_run });
        // Whether the connector already acts on real systems: the warning is asked only for the save that takes it live,
        // never for switching it off or saving it unchanged.
        let live = item.enabled && !item.dry_run;
        const save = button(t("حفظ"), async () => {
          if (!live && enabled.checked && !dryRun.checked && !window.confirm(t("سيُنفذ هذا الموصل الإجراءات المعتمدة فعليًا على الأنظمة. هل تريد المتابعة؟"))) return;
          try {
            // Taking a connector out of simulation needs the manager's password again; the server asks for it.
            const saved = await withPasswordStepUp((extra) => api(`/api/containment/connectors/${encodeURIComponent(item.name)}`, { method: "PUT", body: { enabled: enabled.checked, dry_run: dryRun.checked, ...extra } }));
            const current = saved.connectors.find((entry) => entry.name === item.name);
            if (current) {
              badges.get(item.name).textContent = statusText(current);
              enabled.checked = current.enabled;
              dryRun.checked = current.dry_run;
              live = current.enabled && !current.dry_run;
            }
            showMessage(t("حُفظ الموصل"), "success");
          }
          catch (error) { handleError(error); }
        });
        // Every row has the same three controls: each is named with its connector.
        autopsyRowAction(enabled, item.name, t("مفعّل"));
        autopsyRowAction(dryRun, item.name, t("محاكاة"));
        return node("div", { class: "containment-toggles" }, [field(t("مفعّل"), enabled), field(t("محاكاة"), dryRun), autopsyRowAction(save, item.name)]);
      } },
    ], data.connectors));
    return panel(t("موصلات الاحتواء"), body, true);
  }

  // Case list: what waits for this manager's approval.
  async function pendingPanel() {
    if (!permission("cases.assign") || !["soc_manager", "admin"].includes(state.user?.role)) return null;
    const data = await api("/api/containment/pending").catch(orEmpty("CONTAINMENT_PENDING_UNAVAILABLE"));
    if (!data.items.length) return null;
    // One row per request: the action and its target (isolated left to right), then case, requester and time as
    // separate isolated facts, so "UTC" and the separators keep their places in Arabic.
    const list = node("ul", { class: "containment-pending" }, data.items.map((item) => node("li", {}, [
      node("a", { class: "containment-pending-link", href: `/cases/${item.case_id}?tab=response#containment` }, [
        node("span", { text: named(actionLabels, item.action) }),
        node("bdi", { class: "mono", dir: "ltr", "data-user-content": "true", text: item.target_value }),
      ]),
      metaLine([
        node("bdi", { class: "case-reference", dir: "ltr", text: item.case_reference }),
        node("bdi", { "data-user-content": "true", text: item.requested_by_name }),
        timeNode(item.requested_at),
      ]),
    ])));
    return panel(SOCifyLocale.template`احتواء بانتظار اعتمادك (${data.items.length})`, node("div", { class: "panel-body" }, list), true);
  }

  // A playbook step that names an action opens the request form with that action chosen; without the form (no enabled
  // connector, or no right to request) it brings the panel, which says why, into view.
  function focus(actionName) {
    const section = document.getElementById("containment");
    if (!section) return;
    const request = section.querySelector(".containment-request");
    const select = request?.querySelector("select[name=action]");
    if (request && select && [...select.options].some((option) => option.value === actionName)) {
      request.open = true;
      select.value = actionName;
      select.dispatchEvent(new Event("change"));
      section.scrollIntoView({ block: "start" });
      select.focus();
      return;
    }
    section.scrollIntoView({ block: "start" });
    if (request && select) showMessage(t("لا يوجد موصل مفعّل يدعم هذا الإجراء؛ اطلب من مدير الأمن السيبراني تفعيله."), "error");
  }

  // Words for a recorded containment value (the report preview shows the snapshot's actions with these).
  function label(kind, value) {
    const table = { action: actionLabels, state: stateLabels, target_type: targetLabels }[kind];
    return table && Object.prototype.hasOwnProperty.call(table, value) ? table[value]() : null;
  }

  // "Request containment" on an asset or indicator card: the response tab, its containment form chosen for that record.
  const containable = { host: true, ip: true, domain: true, url: true, sha256: true, sha1: true, hostname: true };
  function requestButton(caseId, record) {
    if (!["asset", "indicator"].includes(record.kind)) return null;
    if (record.kind === "indicator" && !containable[record.payload?.type]) return null;
    return linkedButton(t("طلب احتواء"), `/cases/${Number(caseId)}?tab=response&contain=${Number(record.id)}#containment`, "ghost compact");
  }

  return Object.freeze({ panel: panelFor, connectorsPanel, pendingPanel, focus, label, requestButton });
})();
