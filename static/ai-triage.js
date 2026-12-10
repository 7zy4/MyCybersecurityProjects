"use strict";

// AI triage panel for an incoming alert or a case, and the team settings on the Integrations page.
// The panel shows the latest run: a request button, progress, or the result with its verdict, confidence, summary,
// findings and the evidence each finding cites. Nothing is applied until a person accepts, edits or dismisses it.
window.SOCifyAI = (() => {
  const t = (value) => SOCifyLocale.text(value);
  const verdictLabels = {
    true_positive: () => t("حادثة مؤكدة"),
    benign_positive: () => t("نشاط مصرح"),
    false_positive: () => t("إيجابي كاذب"),
    needs_investigation: () => t("يحتاج تحقيقًا"),
  };
  // A verdict is an assessment, not a severity: its tag uses the status tones (socify.css), never the severity fills.
  const verdictTone = { true_positive: "tone-danger", benign_positive: "tone-positive", false_positive: "tone-positive", needs_investigation: "tone-attention" };
  const errorLabels = {
    AI_DISABLED: () => t("المزود غير مفعّل"),
    AI_ENDPOINT_NOT_LOCAL: () => t("عنوان النموذج خارج الشبكة الداخلية"),
    AI_ENDPOINT_FORBIDDEN: () => t("عنوان النموذج محجوب بسياسة الشبكة"),
    AI_ENDPOINT_NOT_HTTPS: () => t("النموذج البعيد يتطلب HTTPS"),
    AI_ENDPOINT_INVALID: () => t("عنوان النموذج غير صالح"),
    AI_ENDPOINT_UNRESOLVED: () => t("تعذر حل اسم خادم النموذج"),
    AI_ENDPOINT_UNREACHABLE: () => t("تعذر الوصول إلى النموذج"),
    AI_ENDPOINT_ERROR: () => t("رد النموذج بخطأ"),
    AI_RESPONSE_INVALID: () => t("رد النموذج غير صالح"),
    AI_RESPONSE_TOO_LARGE: () => t("رد النموذج أكبر من المسموح"),
    // Recorded by the queue rather than the provider (socify.ai_triage): a worker that stopped three times, or evidence
    // saved under a key the server no longer holds.
    AI_RUN_ATTEMPTS_EXHAUSTED: () => t("تعذر إكمال الفرز بعد عدة محاولات"),
    AI_PACK_UNREADABLE: () => t("تعذرت قراءة أدلة الفرز المحفوظة؛ أعد الفرز"),
  };
  const DROPPED_FORMS = { one: "استُبعد ادعاء واحد بلا دليل", two: "استُبعد ادعاءان بلا دليل", few: "استُبعدت {0} ادعاءات بلا دليل", other: "استُبعد {0} ادعاء بلا دليل" };
  const routes = {
    intake_alert: (id) => `/api/intake/alerts/${id}/ai-triage`,
    case: (id) => `/api/cases/${id}/ai-triage`,
  };
  const pick = (pair) => (pair ? (SOCifyLocale.language === "en" ? pair.en || pair.ar : pair.ar || pair.en) : "");
  const fieldLabels = {
    title: () => t("العنوان"), severity: () => t("الخطورة"), rule: () => t("القاعدة"), source: () => t("المصدر"),
    first_seen: () => t("أول ظهور"), last_seen: () => t("آخر ظهور"), occurrences: () => t("مرات التكرار"), description: () => t("الوصف"),
    status: () => t("الحالة"), objective: () => t("هدف التحقيق"), reason: () => t("سبب فتح القضية"),
  };
  const entityLabels = { hosts: () => t("الأجهزة"), users: () => t("المستخدمون"), ips: () => t("عناوين IP"), domains: () => t("النطاقات"), urls: () => t("الروابط"), hashes: () => t("البصمات") };
  const number = (label) => (String(label).match(/\d+/) || [""])[0];
  // What a cited item is, in the reader's language: "Severity", "Raw line 12", "Event 340", "Watchlist".
  function itemLabel(target) {
    switch (target.kind) {
      case "field": return (fieldLabels[target.label] || (() => target.label))();
      case "entity": return (entityLabels[target.label] || (() => target.label))();
      case "raw": return SOCifyLocale.template`سطر خام ${number(target.label)}`;
      case "event": return SOCifyLocale.template`سجل ${number(target.label)}`;
      case "alert": return SOCifyLocale.template`تنبيه ${number(target.label)}`;
      case "asset": return SOCifyLocale.template`أصل ${number(target.label)}`;
      case "indicator": return SOCifyLocale.template`مؤشر ${number(target.label)}`;
      case "evidence": return SOCifyLocale.template`دليل ${number(target.label)}`;
      case "intel": return String(target.label).startsWith("local intelligence") ? t("الاستخبارات المحلية") : t("قائمة المراقبة");
      // Offline knowledge: a living-off-the-land binary, a D3FEND countermeasure, a sample's static analysis.
      case "lolbas": return SOCifyLocale.template`أداة نظام يُساء استخدامها: ${String(target.label).replace(/^LOLBin /, "")}`;
      case "d3fend": return SOCifyLocale.template`دفاع D3FEND ${String(target.label).replace(/^D3FEND /, "")}`;
      case "static": return SOCifyLocale.template`تحليل ساكن ${number(target.label)}`;
      default: return target.label;
    }
  }
  const itemText = (target) => (target.text == null ? null : target.kind === "field" && target.label === "severity" ? autopsyLabel(target.text) : target.text);

  // A citation such as "E3" is a link to its entry in the cited-evidence list below the result: following it opens the
  // list and moves focus to that entry, so what the citation refers to is reachable by keyboard and touch, not by hover.
  function citationChips(citations, index, anchors) {
    return node("span", { class: "ai-citations" }, citations.map((id) => {
      const target = index[id];
      if (!target) return node("span", { class: "badge ai-citation", dir: "ltr", text: id });
      const link = node("a", { class: "badge ai-citation", dir: "ltr", href: `#${anchors.idFor(id)}`, text: id, "aria-label": `${id}: ${itemLabel(target)}` });
      link.addEventListener("click", (event) => { event.preventDefault(); anchors.show(id); });
      return link;
    }));
  }

  function result(run, index) {
    const data = run.result;
    const tone = verdictTone[data.verdict] || "";
    const head = node("div", { class: "ai-verdict" }, [
      node("span", { class: `badge status-tone ${tone}`.trim(), text: Object.prototype.hasOwnProperty.call(verdictLabels, data.verdict) ? verdictLabels[data.verdict]() : auditLabel(data.verdict) }),
      node("span", { class: "ai-confidence" }, metaPair(SOCifyLocale.text("الثقة"), node("bdi", { dir: "ltr", text: `${Math.round(data.confidence * 100)}%` }))),
    ]);
    const body = node("div", { class: "ai-result" }, [head]);
    const prefix = uniqueId("ai-cited");
    const evidence = node("details", { class: "ai-evidence" });
    const anchors = {
      idFor: (id) => `${prefix}-${String(id).replace(/[^A-Za-z0-9_-]/g, "_")}`,
      show: (id) => {
        evidence.open = true;
        const entry = document.getElementById(anchors.idFor(id));
        if (!entry) return;
        entry.scrollIntoView({ block: "nearest" });
        entry.focus();
      },
    };
    if (data.summary) body.append(node("p", { class: "ai-summary", "data-user-content": "true" }, [pick(data.summary), " ", citationChips(data.summary.citations, index, anchors)]));
    if (data.hypothesis) body.append(node("p", { class: "ai-hypothesis", "data-user-content": "true" }, [node("strong", { text: t("الفرضية") + ": " }), pick(data.hypothesis), " ", citationChips(data.hypothesis.citations, index, anchors)]));
    if (data.findings.length) {
      body.append(node("ul", { class: "ai-findings" }, data.findings.map((finding) => node("li", { "data-user-content": "true" }, [pick(finding), " ", citationChips(finding.citations, index, anchors)]))));
    }
    if (data.attack_ids.length) body.append(node("div", { class: "tag-list" }, data.attack_ids.map((id) => node("span", { class: "badge", dir: "ltr", text: id }))));
    const cited = Object.entries(index);
    if (cited.length) {
      evidence.append(
        node("summary", { text: SOCifyLocale.template`الأدلة المستشهد بها (${cited.length})` }),
        node("dl", {}, cited.flatMap(([id, target]) => [
          node("dt", { id: anchors.idFor(id), tabindex: "-1" }, [node("bdi", { dir: "ltr", text: id }), " ", itemLabel(target)]),
          node("dd", { dir: "auto", "data-user-content": "true", text: itemText(target) ?? t("محجوب؛ يتطلب صلاحية فرز التنبيهات") }),
        ])),
      );
      body.append(evidence);
    }
    // Each fact in its own isolated span, so Arabic and English parts never reorder each other.
    const meta = [
      node("span", { "data-user-content": "true", text: run.automatic ? t("تلقائي") : run.requested_by_name }),
      node("span", {}, [`${t("المزود")}: `, node("bdi", { dir: "ltr", text: run.model || run.provider })]),
      timeNode(run.completed_at),
      run.rejected_claims ? node("span", { text: countText(run.rejected_claims, DROPPED_FORMS) }) : null,
    ];
    body.append(node("p", { class: "ai-meta" }, meta));
    return body;
  }

  function decisionArea(run, canDecide, refresh, subject) {
    if (run.decision) {
      const label = run.decision === "accepted" ? (run.edited ? t("اعتُمد بعد التعديل") : t("اعتُمد")) : t("استُبعد");
      return node("p", { class: "ai-decision" }, metaLine([
        label,
        run.decided_by_name ? node("bdi", { "data-user-content": "true", text: run.decided_by_name }) : null,
        run.decided_at ? timeNode(run.decided_at) : null,
        run.decision_note ? node("bdi", { "data-user-content": "true", text: run.decision_note }) : null,
      ], ""));
    }
    if (!canDecide) return null;
    const holder = node("div", { class: "ai-decision" });
    const errors = node("p", { class: "notice", role: "alert", hidden: true });
    const slot = node("div", { class: "intake-action-form" });
    // The focused control is noted before it is disabled (a disabled button can lose focus at once), so the redraw that
    // follows the decision puts the keyboard back in the panel.
    const send = (body, control) => async (event) => {
      event?.preventDefault();
      const settle = holdFocus(control.closest(".ai-panel") || holder);
      control.disabled = true;
      errors.hidden = true;
      try { await api(`/api/ai/runs/${run.id}/decision`, { method: "POST", body: typeof body === "function" ? body() : body }); await refresh(settle); }
      catch (error) { errors.textContent = error.message; errors.hidden = false; control.disabled = false; }
    };
    // Worded for what they act on, the result, beside an incoming alert's own "Dismiss"; and named with the alert or case,
    // since several panels can be open on one page.
    const accept = autopsyRowAction(button(t("اعتماد النتيجة"), null, "primary"), subject);
    accept.addEventListener("click", send({ decision: "accepted" }, accept));
    const verdict = node("select", { name: "verdict" }, Object.keys(verdictLabels).map((value) => node("option", { value, selected: value === run.result.verdict, text: verdictLabels[value]() })));
    // Both languages of the summary are edited together: the run is then marked "accepted after edit" for every reader,
    // and each of them sees text a person reviewed. A field is sent only when its text changed, so correcting the verdict
    // of a run without a summary (or without one language) never trips the rule that an edited summary is not empty.
    const summaries = [["ar", t("الملخص بالعربية")], ["en", t("الملخص بالإنجليزية")]].map(([code, label]) => {
      const stored = run.result.summary?.[code] || "";
      return { code, label, stored: stored.trim(), input: node("textarea", { name: `summary_${code}`, maxlength: 600, rows: 3, lang: code, dir: code === "ar" ? "rtl" : "ltr" }, stored) };
    });
    const editSubmit = node("button", { type: "submit", class: "button", text: t("اعتماد بعد التعديل") });
    const editForm = node("form", { class: "form-grid" }, [field(t("الحكم"), verdict), ...summaries.map((item) => field(item.label, item.input, true)), node("div", { class: "action-row span-2" }, editSubmit)]);
    const editedBody = () => {
      const body = { decision: "accepted", verdict: verdict.value };
      for (const item of summaries) {
        const text = item.input.value.trim();
        if (text !== item.stored) body[`summary_${item.code}`] = text;
      }
      return body;
    };
    editForm.addEventListener("submit", (event) => send(editedBody, editSubmit)(event));
    const reason = node("input", { name: "note", required: true, minlength: 3, maxlength: 1000, autocomplete: "off" });
    const dismissSubmit = node("button", { type: "submit", class: "button", text: t("تأكيد الاستبعاد") });
    const dismissForm = node("form", { class: "inline-action" }, [field(t("سبب الاستبعاد"), reason), dismissSubmit]);
    dismissForm.addEventListener("submit", (event) => send({ decision: "dismissed", note: reason.value.trim() }, dismissSubmit)(event));
    holder.append(node("div", { class: "action-row" }, [
      accept,
      autopsyRowAction(button(t("تعديل النتيجة"), () => { slot.replaceChildren(editForm); verdict.focus(); }), subject),
      autopsyRowAction(button(t("استبعاد النتيجة"), () => { slot.replaceChildren(dismissForm); reason.focus(); }), subject),
    ]), slot, errors);
    return holder;
  }

  // The panel, or null when triage is off and has never run for this subject. subject is the alert's or case's title: the
  // panel and its buttons are named with it, so two open panels never read alike.
  async function panelFor(subjectType, subjectId, { canRun = false, heading = true, subject = "" } = {}) {
    // The panel's content is redrawn on each poll and decision; the status line outside it stays in the page, so a screen
    // reader hears "Analysing…" once and then the outcome, instead of nodes that appear and vanish unannounced.
    const content = node("div", { class: "ai-panel-content" });
    const status = node("p", { class: "sr-only", role: "status" });
    const box = node("section", { class: "ai-panel", "aria-label": subject ? `${t("الفرز الذكي")}: ${subject}` : t("الفرز الذكي") }, [content, status]);
    const announce = (text) => { if (status.textContent !== text) status.textContent = text; };
    let lastState = null;
    let timer = null;
    let failures = 0;
    // While a run is queued or running the status is polled. A failed poll is retried after 6 then 12 seconds; after a
    // third failure in a row (or at once when signed out or forbidden) the panel says so and offers a retry, instead of
    // showing "Analysing…" forever.
    // One poll at a time: starting one (a retry click, a scheduled retry) cancels any retry still waiting.
    const poll = () => {
      window.clearTimeout(timer);
      timer = null;
      return (box.isConnected ? draw() : Promise.resolve()).then(() => { failures = 0; }).catch((error) => {
        if (error.name === "AbortError") return;
        failures += 1;
        if (failures < 3 && ![401, 403].includes(error.status)) { timer = window.setTimeout(poll, 3000 * 2 ** failures); return; }
        console.error("AI_TRIAGE_POLL_FAILED", error.status || "", error.code || "");
        const retry = button(t("إعادة المحاولة"), () => { failures = 0; return poll(); }, "ghost compact");
        content.querySelector(".ai-progress, .ai-progress-failed")?.replaceWith(node("p", { class: "notice ai-progress-failed", role: "alert" }, [t("تعذر تحديث حالة الفرز"), " ", retry]));
      });
    };
    // settle comes from holdFocus, taken before the redraw (by the control that asked for it, or here for a poll): the
    // keyboard returns to the same control in the new content, else to the panel.
    const draw = async (settle = holdFocus(box)) => {
      window.clearTimeout(timer);
      const data = await api(routes[subjectType](subjectId), { background: true });
      const run = data.run;
      if (!run && !data.available) { content.replaceChildren(); box.hidden = true; return; }
      box.hidden = false;
      const hint = t("يقرأ الأدلة ويقترح حكمًا يستشهد بها؛ لا يُطبق شيء دون اعتمادك.");
      // Without its own heading (inside a titled panel) the head row carries the short description next to the button.
      const head = node("header", { class: "ai-head" }, heading ? [node("h4", { text: t("الفرز الذكي") })] : [node("p", { class: "cell-meta", text: run ? "" : hint })]);
      const requestRun = autopsyRowAction(button(run ? t("إعادة الفرز") : t("تشغيل الفرز الذكي"), null, run ? "ghost" : "primary"), subject);
      requestRun.addEventListener("click", async () => {
        const settleRun = holdFocus(box);
        requestRun.disabled = true;
        try { await api(routes[subjectType](subjectId), { method: "POST", body: {} }); await draw(settleRun); }
        catch (error) { requestRun.disabled = false; showMessage(error.message, "error"); }
      });
      const busy = run && ["queued", "running"].includes(run.state);
      if (canRun && data.available && !busy && (!run || run.state !== "completed" || run.decision)) head.append(requestRun);
      const parts = [head];
      if (!run) { if (heading) parts.push(node("p", { class: "cell-meta", text: hint })); }
      else if (busy) {
        parts.push(node("p", { class: "ai-progress", text: t("جارٍ التحليل…") }));
        announce(t("جارٍ التحليل…"));
        timer = window.setTimeout(poll, 3000);
      } else if (run.state === "failed") {
        // The reason in words; an unknown code is shown as data, isolated left to right, never as the sentence.
        const reason = errorLabels[run.error_code] ? errorLabels[run.error_code]() : node("bdi", { dir: "ltr", text: run.error_code || "—" });
        parts.push(node("p", { class: "notice" }, metaPair(t("تعذر الفرز"), reason)));
        if (lastState !== run.state) announce(t("تعذر الفرز"));
      } else {
        parts.push(result(run, run.citations || {}));
        const decision = decisionArea(run, canRun, draw, subject);
        if (decision) parts.push(decision);
        // The outcome is announced when a run this panel was waiting for completes, not on every later redraw.
        if (["queued", "running"].includes(lastState)) {
          announce(SOCifyLocale.template`اكتمل الفرز الذكي: ${Object.prototype.hasOwnProperty.call(verdictLabels, run.result.verdict) ? verdictLabels[run.result.verdict]() : auditLabel(run.result.verdict)}`);
        }
      }
      lastState = run?.state || null;
      content.replaceChildren(...parts);
      settle();
    };
    try { await draw(); } catch (error) { content.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })); }
    return box.hidden ? null : box;
  }

  // Team settings for managers, with the operator's provider shown read-only.
  async function settingsPanel() {
    const data = await api("/api/ai/settings");
    const provider = data.provider;
    const body = node("div", { class: "panel-body" });
    // The model name and host are operator values in Latin script: each is isolated left to right inside the sentence,
    // so an Arabic line never reorders "llama3.1:8b" or "ollama:11434" around it.
    const latin = (value) => node("bdi", { dir: "ltr", "data-user-content": "true", text: value || "" });
    // "Local" is a promise about where case evidence goes: it is made only while the operator refuses endpoints outside
    // the internal network (a run to one fails then). With them allowed the model is named without it, and everyone who
    // sees the panel, the manager deciding whether to turn triage on among them, is told evidence may leave.
    const remote = provider.provider === "local" && provider.remote_allowed === true;
    const providerText = provider.provider === "local"
      ? sentenceNodes(remote ? t("نموذج لغوي: {0} على {1}") : t("نموذج محلي: {0} على {1}"), [latin(provider.model), latin(provider.endpoint_host)])
      : [provider.provider === "offline" ? t("مساعد بالقواعد دون نموذج لغوي") : t("غير مفعّل من إعدادات الخادم")];
    body.append(node("p", { class: "panel-caption" }, providerText));
    const remoteNotice = remote ? node("p", { class: "notice warning ai-remote-endpoint", role: "note", id: uniqueId("ai-remote"), text: t("يسمح مسؤول الخادم بعنوان خارج الشبكة الداخلية؛ قد تغادر أدلة الفرز شبكتكم.") }) : null;
    if (remoteNotice) body.append(remoteNotice);
    if (!data.can_manage) return panel(t("الفرز الذكي"), body, true);
    // The notice stands directly above the switch that turns triage on for the team, and the switch is described by it.
    const enabled = node("input", { type: "checkbox", name: "enabled", checked: data.settings.enabled, "aria-describedby": remoteNotice?.id });
    const threshold = node("select", { name: "auto_intake_min_severity" }, [["", t("يدويًا فقط")], ...["critical", "high", "medium", "low"].map((value) => [value, SOCifyLocale.template`تلقائيًا من خطورة ${autopsyLabel(value)} فأعلى`])].map(([value, label]) => node("option", { value, selected: value === (data.settings.auto_intake_min_severity || ""), text: label })));
    const minutes = node("input", { name: "manual_minutes", inputmode: "numeric", pattern: "[0-9]+", "data-numeric": "", autocomplete: "off", required: true, value: data.settings.manual_minutes, dir: "ltr" });
    const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
    const submit = node("button", { type: "submit", class: "button primary", text: t("حفظ") });
    const form = SOCifyDrafts.track(node("form", { class: "form-grid" }, [
      field(t("تفعيل الفرز الذكي للفريق"), enabled, true),
      field(t("التنبيهات الواردة"), threshold),
      field(t("مدة الفرز اليدوي بالدقائق"), minutes),
      errors,
      node("div", { class: "action-row span-2" }, submit),
    ]));
    onSubmit(form, async () => {
      errors.hidden = true;
      const manual = parseNumberField(minutes.value, { integer: true, min: 1, max: 480 });
      if (markInvalidNumbers([[minutes, manual.value === null ? { invalid: true } : manual]])) {
        errors.textContent = t("مدة الفرز اليدوي عدد صحيح من 1 إلى 480 دقيقة");
        errors.hidden = false;
        minutes.focus();
        return;
      }
      try {
        await api("/api/ai/settings", { method: "PUT", body: { enabled: enabled.checked, auto_intake_min_severity: threshold.value || null, manual_minutes: manual.value } });
        SOCifyDrafts.saved(form);
        showMessage(t("حُفظت إعدادات الفرز الذكي"), "success");
      } catch (error) { errors.textContent = error.message; errors.hidden = false; }
    });
    body.append(form);
    return panel(t("الفرز الذكي"), body, true);
  }

  return Object.freeze({ panel: panelFor, settingsPanel });
})();
