"use strict";

// The Intake channel on the alerts page: alerts received from a SIEM or EDR, before they become cases. Built on the
// same surface as the other alert channels (filters, last update, rows that expand in place, pagination). An expanded
// row shows the normalised fields, the entities and (with intake.triage) the raw payload, and the triage actions:
// take the alert, create a case from it, link it to an open case, or dismiss it with a reason.
// The Integrations page (managers) lists the intake integrations next to the API tokens.
window.SOCifyIntake = (() => {
  const t = (value) => SOCifyLocale.text(value);
  const number = (value) => new Intl.NumberFormat(SOCifyLocale.locale).format(value);
  const statusLabels = {
    open: () => t("بانتظار الفرز"),
    new: () => t("جديد"),
    triaging: () => t("قيد الفرز"),
    linked: () => t("مربوط بقضية"),
    dismissed: () => t("مستبعد"),
    all: () => t("الكل"),
  };
  const entityLabels = {
    hosts: () => t("الأجهزة"),
    users: () => t("المستخدمون"),
    ips: () => t("عناوين IP"),
    domains: () => t("النطاقات"),
    urls: () => t("الروابط"),
    hashes: () => t("البصمات"),
  };
  const kindLabels = { wazuh: "Wazuh", elastic: "Elastic Security", splunk: "Splunk", sentinel: "Microsoft Sentinel", generic: () => t("صيغة SOCify العامة") };
  const kindLabel = (kind) => (typeof kindLabels[kind] === "function" ? kindLabels[kind]() : kindLabels[kind] || kind);
  // "N cases match and the newest M are shown": the noun agrees with N (3 to 10 take the plural in Arabic).
  const CASES_SHOWN_FORMS = {
    few: "تطابق {0} قضايا ويُعرض أحدث {1}؛ ابحث بالمرجع أو العنوان لتضييق القائمة.",
    other: "تطابق {0} قضية ويُعرض أحدث {1}؛ ابحث بالمرجع أو العنوان لتضييق القائمة.",
  };
  const severityLabel = (value) => (value === "info" ? t("معلوماتي") : autopsyLabel(value));
  const severityBadge = (value) => node("span", { class: `badge badge-severity ${value === "info" ? "low" : value}`, text: severityLabel(value) });
  const columns = () => [t("التفاصيل"), t("الخطورة"), t("آخر ظهور"), t("التنبيه"), t("المصدر"), t("التكرار"), t("المسؤول"), t("الحالة")];
  // The count column reads as numbers do in every table: header and values at the column's end.
  const OCCURRENCES = 5;

  function facts(alert) {
    const n = alert.normalized;
    const rows = [
      [t("التكامل"), metaLine([node("bdi", { dir: "auto", "data-user-content": "true", text: alert.integration_name }), kindLabel(alert.integration_kind)], "")],
      [t("القاعدة"), n.rule_name || n.rule_id ? metaLine([n.rule_name ? node("bdi", { dir: "auto", "data-user-content": "true", text: n.rule_name }) : null, n.rule_id ? node("bdi", { dir: "ltr", text: n.rule_id }) : null], "") : "—"],
      [t("معرف المصدر"), alert.external_id || "—"],
      [t("أول ظهور"), timeNode(alert.first_seen)],
      [t("آخر ظهور"), timeNode(alert.last_seen)],
      [t("مرات التكرار"), String(alert.occurrence_count)],
      ["MITRE ATT&CK", n.mitre.length ? metaLine(n.mitre.map((id) => node("bdi", { dir: "ltr", text: id })), "") : "—"],
      [t("بصمة الحمولة SHA-256"), alert.raw_sha256],
    ];
    const entities = Object.entries(n.entities).filter(([, values]) => values.length);
    return node("div", { class: "intake-facts" }, [
      node("table", { class: "alert-property-table" }, node("tbody", {}, rows.map(([label, value], index) => node("tr", {}, [
        node("th", { scope: "row", text: label }),
        value instanceof Node ? node("td", {}, value) : index === rows.length - 1 ? node("td", { class: "mono", dir: "ltr", text: value }) : node("td", { dir: "auto", "data-user-content": "true", text: value }),
      ])))),
      n.description ? node("p", { class: "intake-description", "data-user-content": "true", text: n.description }) : null,
      entities.length ? node("dl", { class: "intake-entities" }, entities.flatMap(([kind, values]) => [
        node("dt", { text: entityLabels[kind]() }),
        node("dd", {}, values.map((value) => node("bdi", { class: "badge", dir: "ltr", "data-user-content": "true", text: value }))),
      ])) : null,
      alert.raw !== undefined ? node("details", { class: "intake-raw" }, [node("summary", { text: t("الحمولة الأصلية") }), node("pre", { dir: "ltr", "data-user-content": "true", text: JSON.stringify(alert.raw, null, 2) })])
        : alert.raw_unreadable ? node("p", { class: "notice", text: t("تعذر قراءة الحمولة الأصلية بالمفتاح الحالي") }) : null,
    ]);
  }

  // Triage actions for an open alert. One short form shows at a time under the buttons; the list reloads after each action.
  // Published playbooks whose match rules fit the alert; they are added from the case once it exists.
  function playbooks(items) {
    const name = (item) => (SOCifyLocale.language === "en" ? item.name_en || t(item.name) : item.name);
    return node("section", { class: "intake-playbooks", "aria-label": t("كتيبات مقترحة") }, [
      node("h3", { text: t("كتيبات مقترحة") }),
      node("ul", {}, items.map((item) => node("li", {}, [
        node("strong", { text: name(item) }),
        node("div", { class: "tag-list" }, item.reasons.map((reason) => node("span", { class: "badge", dir: reason.kind === "technique" ? "ltr" : "auto", text: reason.value }))),
      ]))),
      node("p", { class: "field-hint", text: t("أضف الكتيب من تبويب الاستجابة بعد إنشاء القضية.") }),
    ]);
  }

  function triage(alert, done) {
    const holder = node("div", { class: "intake-triage" });
    const errors = node("p", { class: "notice", role: "alert", hidden: true });
    const fail = (error) => { errors.textContent = error.message; errors.hidden = false; };
    const busy = (control, action) => async (event) => {
      event?.preventDefault();
      errors.hidden = true;
      control.disabled = true;
      try { await action(); } catch (error) { fail(error); } finally { control.disabled = false; }
    };
    const mine = alert.claimed_by === state.user?.id;
    // An alert a colleague holds is theirs to case, link, dismiss or release; only a manager acts on it (the server refuses too).
    const heldByColleague = Boolean(alert.claimed_by) && !mine && !["admin", "soc_manager"].includes(state.user?.role);
    const owner = alert.claimed_by_name
      ? node("p", { class: "intake-owner" }, [node("span", { text: t("يتولاه") }), personChip(alert.claimed_by_name), timeNode(alert.claimed_at, { class: "cell-meta" })])
      : null;
    // Several alerts can be open at once: each control names the alert it acts on.
    const named = (control) => autopsyRowAction(control, alert.title);
    const take = named(button(mine ? t("إعادة إلى القائمة") : t("أتولى الفرز"), null));
    take.addEventListener("click", busy(take, async () => { await api(`/api/intake/alerts/${alert.id}/${mine ? "release" : "claim"}`, { method: "POST", body: {} }); done(); }));
    const slot = node("div", { class: "intake-action-form" });
    const reveal = (form) => { slot.replaceChildren(form); form.querySelector("input,select")?.focus(); };

    const create = named(button(t("إنشاء قضية"), null, "primary"));
    create.addEventListener("click", busy(create, async () => {
      const made = await api(`/api/intake/alerts/${alert.id}/case`, { method: "POST", body: {} });
      window.location.assign(`/cases/${made.case_id}`);
    }));

    // The chooser lists the open cases the server finds for the search (100 at most, newest first) and says when more
    // match, so an older case is found by its reference or title rather than missing from a silent partial list.
    const caseChoice = node("select", { name: "case_id", required: true }, [node("option", { value: "", text: t("اختر القضية") })]);
    const caseSearch = node("input", { name: "case_q", type: "search", maxlength: 200, autocomplete: "off", placeholder: t("مرجع القضية أو عنوانها") });
    const caseNote = node("p", { class: "field-hint", role: "status" });
    const findSubmit = node("button", { type: "button", class: "button ghost", text: t("بحث القضايا") });
    const linkSubmit = node("button", { type: "submit", class: "button", text: t("ربط التنبيه") });
    const linkForm = node("form", { class: "inline-action" }, [field(t("بحث القضايا"), caseSearch), findSubmit, field(t("القضية"), caseChoice), linkSubmit, caseNote]);
    linkForm.addEventListener("submit", busy(linkSubmit, async () => { await api(`/api/intake/alerts/${alert.id}/link`, { method: "POST", body: { case_id: Number(caseChoice.value) } }); done(); }));
    let loaded = null;
    const loadCases = async () => {
      const query = caseSearch.value.trim();
      if (loaded === query) return;
      const cases = await api(`/api/cases?page=1&page_size=100${query ? `&q=${encodeURIComponent(query)}` : ""}`);
      loaded = query;
      const open = cases.items.filter((item) => !["closed", "cancelled", "false_positive"].includes(item.status));
      caseChoice.replaceChildren(node("option", { value: "", text: t("اختر القضية") }), ...open.map((item) => node("option", { value: item.id, text: `${item.reference} | ${item.title}` })));
      // Closed cases are left out here, after the server's cut to 100: the line counts what the list holds, and an empty
      // result says so instead of leaving the chooser unchanged and silent.
      caseNote.textContent = !open.length ? t("لا توجد قضية مفتوحة تطابق البحث؛ جرّب مرجعًا أو عنوانًا آخر.")
        : cases.total > cases.items.length ? countText(cases.total, CASES_SHOWN_FORMS, open.length) : "";
    };
    findSubmit.addEventListener("click", () => loadCases().catch(fail));
    caseSearch.addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); loadCases().catch(fail); } });
    const link = named(button(t("ربط بقضية"), () => { reveal(linkForm); loadCases().catch(fail); }));

    const reason = node("input", { name: "reason", required: true, minlength: 5, maxlength: 500, autocomplete: "off" });
    const dismissSubmit = node("button", { type: "submit", class: "button", text: t("استبعاد التنبيه") });
    const dismissForm = node("form", { class: "inline-action" }, [field(t("سبب الاستبعاد"), reason), dismissSubmit]);
    dismissForm.addEventListener("submit", busy(dismissSubmit, async () => { await api(`/api/intake/alerts/${alert.id}/dismiss`, { method: "POST", body: { reason: reason.value.trim() } }); done(); }));
    const dismiss = named(button(t("استبعاد"), () => reveal(dismissForm)));

    holder.append(...[owner, heldByColleague ? null : node("div", { class: "action-row" }, [create, link, dismiss, take]), slot, errors].filter(Boolean));
    return holder;
  }

  function outcome(alert) {
    if (alert.case_id) return node("div", { class: "action-row" }, autopsyRowAction(linkedButton(t("فتح القضية"), `/cases/${alert.case_id}`), alert.title));
    // The reason is the analyst's own text, isolated inside the sentence: its closing full stop stays at its own end.
    if (alert.dismissed_reason) return node("p", { class: "notice", "data-dismissed-reason": "" }, sentenceNodes(t("سبب الاستبعاد: {0}"), [userText(alert.dismissed_reason, "bdi")]));
    return null;
  }

  async function render(head, channels) {
    const version = Symbol("intake");
    render.version = version;
    begin("monitoring");
    const params = new URLSearchParams(location.search);
    const filters = {
      q: params.get("q") || "",
      status: params.get("status") || "open",
      severity: params.get("severity") || "",
      integration_id: params.get("integration_id") || "",
      mine: params.get("mine") === "1" ? "1" : "",
      page: params.get("page") || "",
    };
    const query = new URLSearchParams(Object.entries(filters).filter(([, value]) => value));
    const [data, integrations, counts] = await Promise.all([
      api("/api/intake/alerts?" + query),
      api("/api/intake/integrations"),
      optional(api("/api/soc/monitoring?page_size=1").then((answer) => answer.counts), {}),
    ]);
    if (render.version !== version) return;
    const reload = () => render(head, channels).catch(handleError);
    const root = node("div", { class: "monitoring-view intake-view" }, pageHead(...head));
    root.append(node("nav", { class: "channel-tabs", "aria-label": t("قنوات التنبيهات") }, [
      ...channels.map(([value, label]) => node("a", { class: "channel-tab", href: `/monitoring?channel=${value}` }, [node("span", { text: label }), node("span", { class: "channel-count", text: number(counts[value] ?? 0) })])),
      node("a", { class: "channel-tab", href: "/monitoring?channel=intake", "aria-current": "page" }, [node("span", { text: t("الوارد") }), node("span", { class: "channel-count", text: number(data.open) })]),
    ]));

    const search = node("input", { name: "q", type: "search", maxlength: 200, value: filters.q, autocomplete: "off", placeholder: t("بحث") });
    const severity = node("select", { name: "severity" }, [["", t("جميع الدرجات")], ...["critical", "high", "medium", "low", "info"].map((value) => [value, severityLabel(value)])].map(([value, label]) => node("option", { value, selected: value === filters.severity, text: label })));
    const status = node("select", { name: "status" }, Object.keys(statusLabels).map((value) => node("option", { value, selected: value === filters.status, text: statusLabels[value]() })));
    const integration = node("select", { name: "integration_id" }, [node("option", { value: "", text: t("جميع التكاملات") }), ...integrations.items.map((item) => node("option", { value: item.id, selected: String(item.id) === filters.integration_id, text: item.name }))]);
    const mine = node("select", { name: "mine" }, [["", t("جميع التنبيهات")], ["1", t("التي أتولاها")]].map(([value, label]) => node("option", { value, selected: value === filters.mine, text: label })));
    const form = node("form", { class: "monitoring-toolbar", "aria-label": t("مرشحات التنبيهات") }, [field(t("بحث"), search), field(t("الخطورة"), severity), field(t("الحالة"), status), field(t("المصدر"), integration), field(t("المسؤول"), mine), node("button", { type: "submit", class: "button", text: t("تطبيق") })]);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const next = new URLSearchParams({ channel: "intake" });
      for (const [key, control] of Object.entries({ q: search, severity, status, integration_id: integration, mine })) {
        const value = control.value.trim();
        if (value && !(key === "status" && value === "open")) next.set(key, value);
      }
      location.assign("/monitoring?" + next);
    });
    const surface = node("section", { class: "monitoring-surface", "aria-label": t("نتائج التنبيهات") }, [form, node("div", { class: "monitoring-caption" }, node("p", {}, metaPair(t("آخر تحديث"), timeNode(data.fetched_at))))]);

    if (!data.items.length) {
      const manage = !integrations.items.length && permission("integrations.manage") ? [linkedButton(t("إضافة تكامل"), "/integrations")] : [];
      surface.append(emptyState(t("لا توجد تنبيهات"), null, manage));
    } else {
      const labels = columns();
      const body = node("tbody");
      for (const item of data.items) {
        const detailId = `intake-details-${item.id}`;
        const content = node("div", { class: "intake-detail" });
        const detail = node("tr", { id: detailId, hidden: true }, node("td", { colspan: labels.length, class: "alert-detail-cell" }, content));
        let loaded = false;
        const expand = node("button", { type: "button", class: "row-expand", "aria-label": t("تفاصيل التنبيه") + " " + item.title, "aria-expanded": "false", "aria-controls": detailId });
        expand.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>';
        const titleToggle = node("button", { type: "button", class: "alert-name", "data-user-content": "true", "aria-expanded": "false", "aria-controls": detailId, text: item.title });
        const toggle = async () => {
          detail.hidden = !detail.hidden;
          for (const control of [expand, titleToggle]) control.setAttribute("aria-expanded", String(!detail.hidden));
          if (detail.hidden || loaded) return;
          expand.disabled = true;
          try {
            const full = await api(`/api/intake/alerts/${item.id}`);
            const open = ["new", "triaging"].includes(full.status);
            const side = node("div", { class: "intake-side" }, [open && data.can_triage ? triage(full, reload) : outcome(full)]);
            if (full.playbooks?.length) side.append(playbooks(full.playbooks));
            content.replaceChildren(facts(full), side);
            const assistant = window.SOCifyAI ? await window.SOCifyAI.panel("intake_alert", full.id, { canRun: data.can_triage, subject: full.title }) : null;
            if (assistant) side.append(assistant);
            loaded = true;
          } catch (error) { content.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })); }
          finally { expand.disabled = false; }
        };
        expand.addEventListener("click", toggle);
        titleToggle.addEventListener("click", toggle);
        const rule = item.normalized.rule_name && item.normalized.rule_name !== item.title ? item.normalized.rule_name : item.external_id;
        const statusCell = item.case_id
          ? node("div", {}, [node("span", { class: "badge", text: statusLabels[item.status]() }), autopsyRowAction(node("a", { class: "case-link cell-meta", href: `/cases/${item.case_id}`, text: t("فتح القضية") }), item.title)])
          : node("span", { class: "badge", text: statusLabels[item.status]() });
        const cells = [
          expand,
          severityBadge(item.severity),
          timeNode(item.last_seen),
          node("div", { class: "rule-cell" }, [titleToggle, rule ? node("small", { dir: "auto", "data-user-content": "true", text: rule }) : null]),
          node("span", { "data-user-content": "true", text: item.integration_name }),
          node("span", { class: "numeric", text: number(item.occurrence_count) }),
          personChip(item.claimed_by_name),
          statusCell,
        ];
        body.append(node("tr", { "data-intake-row": item.id }, cells.map((value, index) => node("td", { "data-label": labels[index], class: index === OCCURRENCES ? "numeric-cell" : "" }, value))), detail);
      }
      const headRow = node("thead", {}, node("tr", {}, labels.map((label, index) => node("th", { scope: "col", class: index === OCCURRENCES ? "numeric-cell" : "", text: label }))));
      surface.append(scrollFrame(node("div", { class: "table-wrap" }, node("table", { class: "monitoring-table" }, [headRow, body])), t("جدول التنبيهات")));
    }
    root.append(surface);
    if (data.total > data.page_size || data.page > 1) {
      const pages = node("nav", { class: "pagination monitoring-pagination", "aria-label": t("صفحات جدول التنبيهات") }, node("p", { text: t("الصفحة") + " " + number(data.page) + " / " + number(Math.max(1, Math.ceil(data.total / data.page_size))) }));
      for (const [label, page] of [[t("السابق"), data.page - 1], [t("التالي"), data.page + 1]]) {
        if (page < 1 || (page === data.page + 1 && data.page * data.page_size >= data.total)) continue;
        const target = new URL(location.href);
        target.searchParams.set("page", String(page));
        pages.append(linkedButton(label, target.pathname + target.search));
      }
      root.append(pages);
    }
    finish(root);
  }

  function ruleLabel(rules) {
    return rules.min_severity ? SOCifyLocale.template`من خطورة ${autopsyLabel(rules.min_severity)} فأعلى` : t("يدويًا");
  }

  // The receiving address and, for a signed integration, its secret: shown once, after creation and after a new secret.
  function secretDialog(title, item, secret) {
    const endpoint = new URL(item.endpoint, window.location.origin).toString();
    autopsyModal(title, node("div", { class: "form-grid" }, [
      field(t("عنوان الاستقبال"), node("input", { readonly: true, value: endpoint, dir: "ltr" }), true),
      secret
        ? field(t("سر التوقيع"), node("input", { readonly: true, value: secret, dir: "ltr", "data-intake-secret": "" }), true)
        : node("p", { class: "field-hint span-2", text: t("أرسل رمز API بنطاق intake:write في Authorization: Bearer.") }),
      secret ? node("p", { class: "field-hint span-2", text: t("يظهر السر مرة واحدة فقط.") }) : null,
    ]));
  }

  // An integration's state: "يعمل" / "موقوف" carry their own context keys (On / Off in English), because the same Arabic
  // words name a member's suspension and a watchlist entry elsewhere. A retired one says so, with the day it ended.
  function integrationState(item) {
    if (item.retired_at) return metaLine([node("span", { class: "badge", "data-integration-state": "retired", text: t("أُنهي") }), timeNode(item.retired_at)], "");
    return node("span", { class: "badge", "data-integration-state": item.enabled ? "on" : "off", text: SOCifyLocale.text(item.enabled ? "يعمل" : "موقوف", "integration") });
  }

  // Intake integrations for managers: the list first, a dialog to add one, and the endpoint and secret shown once. Each
  // row's actions are named with the integration; after one, the list is drawn again and focus stays on that row.
  async function integrationsPanel() {
    const holder = node("div", { class: "panel-body" });
    const add = button(t("إضافة تكامل"), null, "primary");
    const actions = (item, draw) => {
      if (item.retired_at) return "—";
      const act = async (send) => { try { await send(); await draw(); } catch (error) { handleError(error); } };
      const toggle = button(item.enabled ? SOCifyLocale.text("إيقاف", "integration") : t("تشغيل"), () => act(() => api(`/api/intake/integrations/${item.id}`, { method: "PATCH", body: { enabled: !item.enabled } })));
      // The toggle's label changes with the state, so its name attribute is what brings focus back to it after the redraw.
      toggle.name = `integration-toggle-${item.id}`;
      const controls = [autopsyRowAction(toggle, item.name)];
      if (item.auth_mode === "hmac") {
        controls.push(autopsyRowAction(button(t("تجديد سر التوقيع"), async () => {
          if (!window.confirm(SOCifyLocale.template`تجديد سر التوقيع للتكامل ${isolated(item.name)}؟ يتوقف السر الحالي فورًا، ويلزم وضع السر الجديد في المصدر المرسل.`)) return;
          try {
            const rotated = await api(`/api/intake/integrations/${item.id}/rotate-secret`, { method: "POST", body: {} });
            // The list is drawn first, so the dialog hands focus back to this row's button when it closes.
            await draw().catch(handleError);
            secretDialog(t("سر توقيع جديد"), rotated.item, rotated.hmac_secret);
          } catch (error) { handleError(error); }
        }), item.name));
      }
      controls.push(autopsyRowAction(button(t("إنهاء التكامل"), () => {
        if (!window.confirm(SOCifyLocale.template`إنهاء التكامل ${isolated(item.name)} نهائيًا؟ يتوقف استقباله ويُحذف سرّه، ولا يمكن التراجع عن ذلك؛ تبقى تنبيهاته السابقة.`)) return null;
        return act(() => api(`/api/intake/integrations/${item.id}/retire`, { method: "POST", body: {} }));
      }), item.name));
      return node("div", { class: "action-row" }, controls);
    };
    const draw = async () => {
      const data = await api("/api/intake/integrations");
      // A linked MSSP account sees the integrations but manages none (the server refuses it too).
      add.hidden = !data.can_manage;
      add.onclick = () => {
        const kind = node("select", { name: "kind" }, data.kinds.map((value) => node("option", { value, text: kindLabel(value) })));
        const name = node("input", { name: "name", required: true, minlength: 3, maxlength: 120 });
        const auth = node("select", { name: "auth_mode" }, [["hmac", t("توقيع HMAC")], ["token", t("رمز API بنطاق intake:write")]].map(([value, label]) => node("option", { value, text: label })));
        const minimum = node("select", { name: "min_severity" }, [node("option", { value: "", text: t("يدويًا") }), ...["critical", "high", "medium"].map((value) => node("option", { value, text: SOCifyLocale.template`من خطورة ${autopsyLabel(value)} فأعلى` }))]);
        const errors = node("p", { class: "notice", role: "alert", hidden: true });
        const submit = node("button", { type: "submit", class: "button primary", text: t("إضافة التكامل") });
        const form = SOCifyDrafts.track(node("form", { class: "form-grid" }, [field(t("النوع"), kind), field(t("الاسم"), name), field(t("المصادقة"), auth), field(t("إنشاء القضايا"), minimum), node("div", { class: "action-row span-2" }, submit), errors]));
        const dialog = autopsyModal(t("تكامل استقبال جديد"), form);
        form.addEventListener("submit", async (event) => {
          event.preventDefault();
          errors.hidden = true;
          submit.disabled = true;
          let created;
          try {
            created = await api("/api/intake/integrations", { method: "POST", body: { kind: kind.value, name: name.value.trim(), auth_mode: auth.value, auto_case: minimum.value ? { min_severity: minimum.value } : null } });
          } catch (error) { errors.textContent = error.message; errors.hidden = false; return; }
          finally { submit.disabled = false; }
          SOCifyDrafts.saved(form);
          dialog.close();
          secretDialog(t("تكامل استقبال جديد"), created.item, created.hmac_secret);
          // The form's dialog is closed by now: a list that fails to load is said on the page, not in that form.
          await draw().catch(handleError);
        });
      };
      const settle = holdFocus(holder);
      holder.replaceChildren(data.items.length ? stackedTable([
        { label: t("الاسم"), value: (item) => node("span", { "data-user-content": "true", text: item.name }) },
        { label: t("النوع"), value: (item) => kindLabel(item.kind) },
        { label: t("المصادقة"), value: (item) => (item.auth_mode === "hmac" ? "HMAC" : t("رمز API")) },
        { label: t("عنوان الاستقبال"), value: (item) => node("bdi", { class: "mono", dir: "ltr", text: new URL(item.endpoint, window.location.origin).toString() }) },
        { label: t("إنشاء القضايا"), value: (item) => ruleLabel(item.auto_case) },
        { label: t("الحالة"), value: integrationState },
        { label: t("إجراء"), value: (item) => actions(item, draw) },
      ].filter((column) => data.can_manage || column.label !== t("إجراء")), data.items) : emptyState(t("لا توجد تكاملات استقبال"), null));
      settle();
    };
    try { await draw(); } catch (error) { holder.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })); }
    return panel(t("الاستقبال"), holder, true, add);
  }

  async function page() {
    begin("integrations");
    if (!permission("integrations.manage")) {
      finish(emptyState(t("هذا القسم غير متاح لدورك"), null));
      return;
    }
    const root = node("div", { class: "integrations-view" }, pageHead(t("التكاملات"), null));
    const [intake, tokens, assistant, containment, enrichment] = await Promise.all([
      integrationsPanel(),
      window.SOCifyApiTokens ? window.SOCifyApiTokens.panel() : Promise.resolve(null),
      window.SOCifyAI ? window.SOCifyAI.settingsPanel() : Promise.resolve(null),
      window.SOCifyContainment ? window.SOCifyContainment.connectorsPanel() : Promise.resolve(null),
      window.SOCifyEnrichment ? window.SOCifyEnrichment.settingsPanel() : Promise.resolve(null),
    ]);
    root.append(intake);
    if (tokens) root.append(tokens);
    if (assistant) root.append(assistant);
    if (containment) root.append(containment);
    if (enrichment) root.append(enrichment);
    finish(root);
  }

  return Object.freeze({ render, page });
})();
