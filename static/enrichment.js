"use strict";

// Indicator enrichment. On a case's indicators view: what each indicator would send, the cached claims of the team's
// providers, local intelligence, and the KEV catalogue for CVEs. On the Integrations page: the providers the server
// offers, the team's internal domains that never leave, and the team's copy of the CISA KEV catalogue.
window.SOCifyEnrichment = (() => {
  const t = (value) => SOCifyLocale.text(value);
  const names = { virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", threatfox: "ThreatFox", urlhaus: "URLhaus", malwarebazaar: "MalwareBazaar" };
  const typeLabels = { ip: () => t("عنوان IP"), domain: () => t("نطاق"), sha256: () => t("بصمة SHA-256"), cve: () => "CVE" };
  const skipLabels = {
    private_address: () => t("عنوان خاص أو محجوز؛ لا يُرسل"),
    internal_domain: () => t("نطاق داخلي؛ لا يُرسل"),
    invalid_value: () => t("قيمة غير صالحة؛ لا تُرسل"),
  };
  // Counts with their nouns in the right form for the number (countText): the first number picks the form.
  const ENGINE_FORMS = {
    one: "ضار لدى {1} من محرك واحد، ومشبوه لدى {2}", two: "ضار لدى {1} من محركين، ومشبوه لدى {2}", few: "ضار لدى {1} من {0} محركات، ومشبوه لدى {2}",
    many: "ضار لدى {1} من {0} محركًا، ومشبوه لدى {2}", other: "ضار لدى {1} من {0} محرك، ومشبوه لدى {2}",
  };
  const REPORT_FORMS = {
    one: "ثقة البلاغات {1}% من بلاغ واحد", two: "ثقة البلاغات {1}% من بلاغين", few: "ثقة البلاغات {1}% من {0} بلاغات",
    many: "ثقة البلاغات {1}% من {0} بلاغًا", other: "ثقة البلاغات {1}% من {0} بلاغ",
  };
  const MATCH_FORMS = { one: "مؤشر واحد مطابق", two: "مؤشران مطابقان", few: "{0} مؤشرات مطابقة", many: "{0} مؤشرًا مطابقًا", other: "{0} مؤشر مطابق" };
  const URL_FORMS = {
    one: "رابط ضار واحد على هذا المضيف (النشط: {1})", two: "رابطان ضاران على هذا المضيف (النشط: {1})", few: "{0} روابط ضارة على هذا المضيف (النشط: {1})",
    many: "{0} رابطًا ضارًا على هذا المضيف (النشط: {1})", other: "{0} رابط ضار على هذا المضيف (النشط: {1})",
  };
  const LOOKUP_FORMS = {
    one: "طُلب بحث واحد؛ تظهر نتيجته عند وصولها", two: "طُلب بحثان؛ تظهر النتائج عند وصولها", few: "طُلبت {0} عمليات بحث؛ تظهر النتائج عند وصولها",
    many: "طُلب {0} بحثًا؛ تظهر النتائج عند وصولها", other: "طُلب {0} بحث؛ تظهر النتائج عند وصولها",
  };
  const IMPORTED_FORMS = { one: "استُورد مؤشر واحد", two: "استُورد مؤشران", few: "استُوردت {0} مؤشرات", many: "استُورد {0} مؤشرًا", other: "استُورد {0} مؤشر" };
  const INACTIVE_FORMS = {
    one: "استُورد مؤشر واحد، ولم يُفعّل الموجز: {1}", two: "استُورد مؤشران، ولم يُفعّل الموجز: {1}", few: "استُوردت {0} مؤشرات، ولم يُفعّل الموجز: {1}",
    many: "استُورد {0} مؤشرًا، ولم يُفعّل الموجز: {1}", other: "استُورد {0} مؤشر، ولم يُفعّل الموجز: {1}",
  };
  const VULNERABILITY_FORMS = { one: "ثغرة واحدة", two: "ثغرتان", few: "{0} ثغرات", other: "{0} ثغرة" };

  // Lookups and KEV syncs are answered through the delivery service, and the server collects the answers each time the
  // panel is read (socify.enrichment). So while anything in a panel is pending the panel reads it again every 3 seconds,
  // one read at a time, redraws in place with the keyboard kept (holdFocus), and its status line says when results
  // arrive. A failed read is retried after 6 then 12 seconds; after a third failure in a row, or at once when signed out
  // or forbidden, the panel says so with a retry, as the AI triage panel does. Two minutes into a wait it stops and offers
  // to refresh, so a tab left open while a provider is down does not ask for ever; it also stops once the panel has left
  // the page.
  const POLL_MS = 3000;
  const POLL_LIMIT_MS = 120000;
  function watchPending({ box, status, read, place }) {
    let timer = null;
    let failures = 0;
    let since = null;
    let waiting = new Set();
    const stop = () => { window.clearTimeout(timer); timer = null; };
    const announce = (text) => {
      // Emptied first, so the same sentence is heard again when a later result arrives.
      status.textContent = "";
      window.setTimeout(() => { status.textContent = text; }, 50);
    };
    const notice = (role, sentence, label, action) => node("p", { class: "notice enrichment-refresh", role }, [sentence, " ", button(label, action, "ghost compact")]);
    const tick = () => {
      stop();
      if (!box.isConnected) return Promise.resolve();
      return read().then(settled).catch((error) => {
        if (error?.name === "AbortError") return;
        failures += 1;
        if (failures < 3 && ![401, 403].includes(error?.status)) { timer = window.setTimeout(tick, POLL_MS * 2 ** failures); return; }
        console.error("ENRICHMENT_POLL_FAILED", error?.status || "", error?.code || "");
        place(notice("alert", t("تعذر تحديث النتائج"), t("إعادة المحاولة"), () => { failures = 0; place(null); return tick(); }));
      });
    };
    // Called after every drawing of the panel, with the keys of what is still pending in it.
    function settled(pending) {
      stop();
      failures = 0;
      const now = new Set(pending);
      if ([...waiting].some((key) => !now.has(key))) announce(t("وصلت نتائج الإثراء"));
      waiting = now;
      if (!now.size) { since = null; place(null); return; }
      if (since === null) since = Date.now();
      if (Date.now() - since >= POLL_LIMIT_MS) {
        place(notice("status", t("لم تصل بعض النتائج بعد"), t("تحديث النتائج"), () => { since = null; place(null); return tick(); }));
        return;
      }
      place(null);
      timer = window.setTimeout(tick, POLL_MS);
    }
    // A new request starts a wait of its own.
    return { settled, restart: () => { since = null; } };
  }
  // What is pending in the indicators panel: each provider's lookup of a value, and the KEV sync when the case has a CVE.
  const pendingLookups = (data) => [
    ...data.items.flatMap((item) => (item.results || []).filter((result) => result.state === "pending").map((result) => `${result.provider}|${item.type}|${item.value}`)),
    ...(data.kev?.state === "pending" && data.items.some((item) => item.type === "cve") ? ["kev"] : []),
  ];

  // One provider's claim in a sentence; the numbers are the provider's, at the time shown.
  function claim(result) {
    const summary = result.summary || {};
    if (result.state === "pending") return t("قيد الطلب");
    if (result.state === "failed") return SOCifyLocale.template`تعذر الحصول على رد (${result.error_code || "ENRICHMENT_FAILED"})`;
    if (result.state === "not_found") return t("لا توجد بيانات لدى المزود عن هذه القيمة");
    if (result.provider === "virustotal") {
      const total = ["malicious", "suspicious", "harmless", "undetected"].reduce((sum, key) => sum + (summary[key] || 0), 0);
      return countText(total, ENGINE_FORMS, summary.malicious, summary.suspicious);
    }
    if (result.provider === "abuseipdb") {
      return metaLine([countText(summary.total_reports, REPORT_FORMS, summary.abuse_confidence), summary.country ? node("bdi", { dir: "ltr", text: summary.country }) : null, summary.isp ? node("bdi", { dir: "auto", text: summary.isp }) : null], "");
    }
    if (result.provider === "threatfox") return `${countText(summary.matches, MATCH_FORMS)}: ${(summary.malware || []).join(SOCifyLocale.text("، ")) || "—"}`;
    if (result.provider === "urlhaus") return countText(summary.url_count, URL_FORMS, summary.online);
    if (result.provider === "malwarebazaar") return SOCifyLocale.template`عينة معروفة: ${summary.signature || "—"} (${summary.file_type || "—"})`;
    return "";
  }

  // Local intelligence: "nothing configured" and "no match" are quiet one-liners; a match names the verdict and count.
  function local(entry) {
    if (!entry) return null;
    if (entry.status === "not_configured") return t("لا توجد حزمة استخبارات محلية مفعّلة");
    if (entry.status === "no_match") return t("لا مطابقة في الاستخبارات المحلية");
    // The server names the matched feeds (an uploaded STIX 2.1 bundle or MISP event) in ``sources``; each name is the
    // feed's own text, isolated so an English feed name keeps its order in Arabic.
    const feeds = entry.sources || [];
    return metaLine([
      autopsyLabel(entry.verdict),
      metaPair(t("مطابقات"), node("strong", { text: String(entry.matches) })),
      feeds.length ? metaPair(t("موجز محلي"), metaLine(feeds.map((name) => node("bdi", { dir: "auto", "data-user-content": "true", text: name })), "")) : null,
    ], "");
  }

  // A sync in progress or one that failed keeps the stored copy, and the server still sends each CVE's entry from it: the
  // entry shows whatever the state, and "no copy" is said only when the team has none.
  function kev(entry, status) {
    if (!entry && !status?.entry_count) return t("لا توجد نسخة من كتالوج الثغرات المستغلة؛ أضفها من صفحة التكاملات");
    if (!entry) return t("غير مدرجة في نسخة الكتالوج الحالية");
    return metaLine([
      metaPair(t("مستغلة فعليًا"), node("bdi", { dir: "ltr", text: entry.name || entry.cve })),
      entry.vendor || entry.product ? node("bdi", { dir: "ltr", text: `${entry.vendor || ""} ${entry.product || ""}`.trim() }) : null,
      metaPair(t("أُدرجت"), node("bdi", { dir: "ltr", text: entry.date_added || "—" })),
      metaPair(t("الموعد"), node("bdi", { dir: "ltr", text: entry.due_date || "—" })),
      entry.ransomware === "Known" ? t("استُخدمت في حملات فدية") : null,
    ], "");
  }

  // One row per indicator: the value and its type, a one-line state (skipped, no local match, nothing requested yet) and
  // the action at the end. Provider claims and KEV entries, when there are any, follow as a compact list under it.
  function itemCard(item, data, request) {
    const rows = [];
    let note = null;
    if (item.type === "cve") rows.push([t("كتالوج CISA KEV"), kev(item.kev, data.kev)]);
    else {
      const text = local(item.local);
      const quiet = ["not_configured", "no_match"].includes(item.local?.status);
      if (text && quiet && !item.results.length) note = text;
      else if (text) rows.push([t("الاستخبارات المحلية"), text]);
      for (const result of item.results) {
        const said = claim(result);
        rows.push([names[result.provider] || result.provider, node("span", { class: "enrichment-claim" }, [
          typeof said === "string" ? node("span", { text: said }) : said,
          result.completed_at ? timeNode(result.completed_at, { class: "cell-meta enrichment-time" }) : null,
        ].filter(Boolean))]);
      }
    }
    if (item.skip_reason) note = skipLabels[item.skip_reason] ? skipLabels[item.skip_reason]() : item.skip_reason;
    const supported = data.providers.some((provider) => provider.types.includes(item.type));
    // One button per indicator: its name says which value it looks up.
    const action = !item.skip_reason && item.type !== "cve" && supported && data.can_request && data.egress_enabled ? autopsyRowAction(button(t("إثراء"), () => request({ type: item.type, value: item.value }), "ghost compact"), item.value) : null;
    return node("li", { class: `enrichment-item${rows.length ? "" : " compact"}` }, [
      node("div", { class: "enrichment-head" }, [
        node("span", { class: "enrichment-subject" }, [
          node("bdi", { class: "mono", dir: "ltr", "data-user-content": "true", text: item.value }),
          node("span", { class: "badge", text: typeLabels[item.type] ? typeLabels[item.type]() : item.type }),
        ]),
        note ? node("span", { class: "cell-meta enrichment-note", text: note }) : null,
        action,
      ].filter(Boolean)),
      rows.length ? node("dl", { class: "enrichment-facts" }, rows.flatMap(([label, value]) => [node("dt", { text: label }), node("dd", {}, value)])) : null,
    ].filter(Boolean));
  }

  async function casePanel(caseId) {
    const body = node("div", { class: "panel-body enrichment" });
    // Outside the redrawn content, so a screen reader hears once that results arrived.
    const status = node("p", { class: "sr-only", role: "status" });
    // A waiting notice sits under the caption; a redraw drops it, and the watch puts back the one that still holds.
    const place = (notice) => {
      body.querySelector(".enrichment-refresh")?.remove();
      if (notice) body.querySelector(".panel-caption")?.after(notice);
    };
    let watch = null;
    const refresh = async ({ background = false } = {}) => {
      const data = await api(`/api/cases/${caseId}/enrichment`, { background });
      const request = async (payload) => {
        try {
          const answer = await api(`/api/cases/${caseId}/enrichment`, { method: "POST", body: payload });
          showMessage(answer.queued ? countText(answer.queued, LOOKUP_FORMS) : t("النتائج المحفوظة ما زالت صالحة"), "success");
          watch.restart();
          watch.settled(await refresh());
        } catch (error) { handleError(error); }
      };
      let status;
      if (!data.egress_enabled) status = t("الإثراء الخارجي غير متاح لأن الإرسال الخارجي معطّل في الخادم. تظهر هنا الاستخبارات المحلية وكتالوج الثغرات.");
      else if (!data.providers.length) status = t("لم يفعّل مدير الأمن السيبراني مزود إثراء خارجيًا بعد.");
      else status = metaLine([metaPair(t("المزودون"), data.providers.map((provider) => names[provider.name] || provider.name).join(SOCifyLocale.text("، "))), countText(data.ttl_hours, { one: "تبقى النتائج ساعة واحدة", two: "تبقى النتائج ساعتين", few: "تبقى النتائج {0} ساعات", other: "تبقى النتائج {0} ساعة" })], "");
      const parts = [node("p", { class: "panel-caption" }, status)];
      const any = data.items.some((item) => !item.skip_reason && item.type !== "cve");
      if (any && data.can_request && data.egress_enabled && data.providers.length) parts.push(node("div", { class: "action-row" }, button(t("إثراء كل المؤشرات"), () => request({ all: true }), "primary")));
      parts.push(data.items.length
        ? node("ul", { class: "enrichment-list" }, data.items.map((item) => itemCard(item, data, request)))
        : node("p", { class: "panel-caption", text: t("لا توجد مؤشرات قابلة للإثراء في القضية: عناوين IP أو نطاقات أو بصمات SHA-256 أو أرقام CVE.") }));
      parts.push(node("p", { class: "field-hint", text: t("ما يظهر هنا ادعاء المزود في وقته، ولا يغيّر تقييم المؤشر. لا يُرسل إلا القيمة نفسها، ولا تُرسل العناوين الخاصة والنطاقات الداخلية.") }));
      // A request or a poll redraws the list in place: focus goes back to the same indicator's button (or the panel heading).
      const settle = holdFocus(body);
      body.replaceChildren(...parts);
      settle();
      return pendingLookups(data);
    };
    watch = watchPending({ box: body, status, place, read: () => refresh({ background: true }) });
    try { watch.settled(await refresh()); } catch (error) { body.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })); }
    const section = panel(t("إثراء المؤشرات"), body, true);
    section.append(status);
    return section;
  }

  async function settingsPanel() {
    const data = await api("/api/enrichment/settings");
    const body = node("div", { class: "panel-body" });
    const status = node("p", { class: "sr-only", role: "status" });
    let kevNode = null;
    let render = null;
    const kevPending = (current) => (current.kev?.state === "pending" ? ["kev"] : []);
    // A KEV sync in progress is read again on its own: only its section is redrawn, so the providers form and the feed
    // upload above it keep whatever is being typed there.
    const watch = watchPending({
      box: body,
      status,
      place: (notice) => {
        kevNode?.querySelector(".enrichment-refresh")?.remove();
        if (notice) kevNode?.querySelector(".panel-caption")?.after(notice);
      },
      read: async () => {
        const current = await api("/api/enrichment/settings", { background: true });
        const settle = holdFocus(kevNode);
        const next = kevSection(current, render);
        kevNode.replaceWith(next);
        kevNode = next;
        settle(next);
        return kevPending(current);
      },
    });
    render = (current) => {
      const parts = [];
      if (!current.egress_enabled) parts.push(node("p", { class: "panel-caption", text: t("الإرسال الخارجي معطّل في الخادم؛ لا يُرسل شيء، ويمكنك رفع كتالوج الثغرات يدويًا.") }));
      if (!current.providers.length) parts.push(node("p", { class: "panel-caption", text: t("لم يعرّف مسؤول الخادم مزودي إثراء خارجيين.") }));
      if (current.providers.length) {
        const boxes = current.providers.map((provider) => node("input", { type: "checkbox", name: `provider-${provider.name}`, value: provider.name, checked: provider.enabled, disabled: !current.can_manage }));
        const domains = node("textarea", { name: "internal_domains", rows: 3, dir: "ltr", disabled: !current.can_manage }, current.internal_domains.join("\n"));
        const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
        const save = node("button", { type: "submit", class: "button primary", text: t("حفظ") });
        const form = node("form", { class: "form-grid" }, [
          node("fieldset", { class: "span-2 check-grid" }, [
            node("legend", { text: t("المزودون") }),
            ...current.providers.map((provider, index) => field(metaLine([node("bdi", { dir: "auto", text: names[provider.name] || provider.name }), provider.types.map((type) => typeLabels[type]()).join(SOCifyLocale.text("، "))], ""), boxes[index])),
          ]),
          field(t("النطاقات الداخلية التي لا تُرسل، نطاق في كل سطر"), domains, true),
          node("p", { class: "field-hint span-2" }, sentenceNodes(t("{0} بمفتاحك المرخص: الواجهة العامة لا تُستخدم في منتج أو خدمة تجارية. {1} و {2} و {3} تحتاج مفتاح {4}، والاستخدام التجاري قد يحتاج اشتراكًا."), ["VirusTotal", "ThreatFox", "URLhaus", "MalwareBazaar", "abuse.ch"].map((name) => node("bdi", { dir: "ltr", text: name })))),
          errors,
          current.can_manage ? node("div", { class: "action-row span-2" }, save) : null,
        ].filter(Boolean));
        onSubmit(form, async (event) => {
          event.preventDefault();
          errors.hidden = true;
          save.disabled = true;
          try {
            const providers = boxes.filter((box) => box.checked).map((box) => box.value);
            const internal = domains.value.split("\n").map((line) => line.trim()).filter(Boolean);
            render(await api("/api/enrichment/settings", { method: "PUT", body: { providers, internal_domains: internal } }));
            showMessage(t("حُفظت إعدادات الإثراء"), "success");
          } catch (error) { errors.textContent = error.message; errors.hidden = false; }
          finally { save.disabled = false; }
        });
        parts.push(form);
      }
      kevNode = kevSection(current, render);
      parts.push(kevNode);
      parts.push(feedsSection());
      // A save, a sync or a catalogue upload redraws the panel: focus goes back to the control that was used.
      const settle = holdFocus(body);
      body.replaceChildren(...parts);
      settle();
      watch.settled(kevPending(current));
    };
    render(data);
    const section = panel(t("إثراء المؤشرات"), body, true);
    section.append(status);
    return section;
  }

  // Threat-intelligence feeds the team uploads itself (STIX 2.1 bundles, MISP event exports): nothing is fetched, so
  // this works with outbound delivery off. Active feeds are matched against case logs as they are imported, against
  // case indicators on the Indicators view, and against alert and case evidence in AI triage.
  function feedsSection() {
    const section = node("section", { class: "enrichment-kev" }, [
      node("h3", { text: t("موجزات استخبارات التهديد المحلية (STIX 2.1 و MISP)") }),
      node("p", { class: "panel-caption", text: t("ارفع حزمة STIX 2.1 أو تصدير حدث MISP بصيغة JSON (حتى 2 MiB). لا يُجلب شيء من الشبكة؛ يُتحقق من كل مؤشر ويُحفظ إصدارًا ثابتًا لفريقك وحده.") }),
    ]);
    const list = node("div");
    section.append(list);
    const load = async () => {
      const data = await api("/api/autopsy/intelligence");
      const feeds = data.items;
      // An upload or an activation redraws the list: focus stays on the control used, or comes back to the panel.
      const settle = holdFocus(list);
      list.replaceChildren(feeds.length ? stackedTable([
        { label: t("الموجز"), value: (item) => node("div", { class: "cell-title" }, [node("strong", { "data-user-content": "true", text: item.name }), node("small", { dir: "ltr", text: item.version })]) },
        { label: t("المؤشرات"), value: (item) => String(item.entries) },
        { label: t("تنتهي"), value: (item) => timeNode(item.expires_at) },
        // Named with its feed, so focus never lands on another feed's button once this one is replaced by the badge.
        { label: t("الحالة"), value: (item) => (item.active ? node("span", { class: "badge low", text: t("مفعّل") }) : permission("intel.manage") ? autopsyRowAction(button(t("تفعيل"), async () => {
          try { await api(`/api/autopsy/intelligence/${item.id}/activate`, { method: "POST", body: {} }); await load(); } catch (error) { handleError(error); }
        }, "ghost compact"), item.name) : t("غير مفعّل")) },
      ], feeds) : node("p", { class: "panel-caption", text: t("لا توجد موجزات مرفوعة بعد.") }));
      settle();
    };
    if (permission("intel.manage")) {
      const file = node("input", { type: "file", name: "feed", accept: "application/json,.json", hidden: true });
      const license = node("input", { name: "license", maxlength: 500, required: true, autocomplete: "off", value: "TLP:CLEAR" });
      const days = node("input", { name: "days", inputmode: "numeric", dir: "ltr", "data-numeric": "", value: "90", maxlength: 3 });
      const activate = node("input", { type: "checkbox", name: "activate", checked: true });
      const errors = node("p", { class: "notice", role: "alert", hidden: true });
      file.addEventListener("change", async () => {
        if (!file.files.length) return;
        errors.hidden = true;
        const chosen = file.files[0];
        let created = null;
        try {
          if (chosen.size > 2 * 1024 * 1024) throw new Error(t("الملف أكبر من 2 MiB"));
          const content = JSON.parse(await chosen.text());
          // The format follows the file: a STIX bundle, or a MISP event export.
          const format = content?.type === "bundle" ? "stix21" : content?.Event ? "misp" : null;
          if (!format) throw new Error(t("الملف ليس حزمة STIX 2.1 ولا تصدير حدث MISP"));
          const parsedSpan = parseNumberField(days.value, { integer: true, min: 1, max: 365 });
          if (parsedSpan.invalid || parsedSpan.value === null) throw new Error(t("مدة الصلاحية من 1 إلى 365 يومًا"));
          const span = parsedSpan.value;
          const name = chosen.name.replace(/\.json$/i, "").slice(0, 160) || (format === "stix21" ? "STIX 2.1" : "MISP");
          const version = (format === "stix21" ? content.id : content.Event.uuid || content.Event.id) || new Date().toISOString();
          const body = {
            name, version: String(version).slice(0, 80), format, content,
            source: format === "stix21" ? t("حزمة STIX 2.1 مرفوعة") : t("تصدير حدث MISP مرفوع"),
            license: license.value.trim() || "TLP:CLEAR",
            expires_at: new Date(Date.now() + span * 86400000).toISOString().replace(/\.\d{3}Z$/, "Z"),
          };
          created = await api("/api/autopsy/intelligence", { method: "POST", body });
          if (activate.checked) {
            // The feed is saved before it is switched on: a refused activation says so, and the feed stays in the list
            // to activate later, instead of looking lost and being refused as a duplicate when uploaded again.
            try { await api(`/api/autopsy/intelligence/${created.id}/activate`, { method: "POST", body: {} }); }
            catch (error) { errors.textContent = countText(created.entries, INACTIVE_FORMS).replace("{1}", error.message); errors.hidden = false; return; }
          }
          showMessage(countText(created.entries, IMPORTED_FORMS), "success");
        } catch (error) { errors.textContent = error instanceof SyntaxError ? t("الملف ليس JSON صالحًا") : error.message; errors.hidden = false; }
        finally {
          file.value = "";
          if (created) await load().catch(handleError);
        }
      });
      section.append(node("div", { class: "form-grid" }, [
        field(t("الرخصة أو علامة المشاركة"), license),
        field(t("الصلاحية بالأيام"), days),
        field(t("فعّله بعد الاستيراد"), activate),
        node("div", { class: "action-row span-2" }, [button(t("رفع موجز STIX أو MISP"), () => file.click()), file]),
        errors,
      ]));
    }
    load().catch((error) => list.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })));
    return section;
  }

  function kevSection(current, render) {
    const status = current.kev;
    // The server's time is the stored copy's only while the catalogue is ready; a sync asked for or failed rewrites it,
    // so then it reads as the last attempt, and a failure is said beside the copy that is still in use.
    const failure = status?.state === "failed" ? sentenceNodes(t("تعذرت آخر مزامنة ({0})."), [node("bdi", { dir: "ltr", "data-error-code": status.error_code || "KEV_FAILED", text: status.error_code || "KEV_FAILED" })]) : null;
    const attempt = status && status.state !== "ready" && status.updated_at ? metaPair(t("آخر محاولة"), timeNode(status.updated_at)) : null;
    let text = t("لا توجد نسخة من الكتالوج بعد.");
    if (status?.state === "pending") text = t("تجري المزامنة عبر خدمة الإرسال.");
    else if (failure) text = metaLine([node("span", { class: "kev-failure" }, failure), attempt], "");
    if (status?.entry_count) text = metaLine([
      metaPair(t("الإصدار"), node("bdi", { dir: "ltr", text: status.catalog_version || "—" })),
      countText(status.entry_count, VULNERABILITY_FORMS),
      status.state === "ready" ? metaPair(t("حُدّث"), timeNode(status.updated_at)) : null,
      status.source === "upload" ? t("رفع يدوي") : t("مزامنة"),
      status.state === "pending" ? t("تجري المزامنة عبر خدمة الإرسال.") : null,
      failure ? node("span", { class: "kev-failure" }, failure) : null,
      attempt,
    ], "");
    const parts = [node("h3", { text: t("كتالوج الثغرات المستغلة (CISA KEV)") }), node("p", { class: "panel-caption" }, text)];
    if (current.can_manage) {
      const actions = node("div", { class: "action-row" });
      if (current.egress_enabled) actions.append(button(t("مزامنة الآن"), async () => {
        try { await api("/api/enrichment/kev/sync", { method: "POST", body: {} }); render(await api("/api/enrichment/settings")); } catch (error) { handleError(error); }
      }));
      // A hidden file input behind the button: the browser's own picker text would not follow the interface language.
      const file = node("input", { type: "file", name: "file", accept: "application/json,.json", hidden: true });
      file.addEventListener("change", async () => {
        if (!file.files.length) return;
        const form = new FormData();
        form.append("file", file.files[0]);
        try { await api("/api/enrichment/kev", { method: "POST", body: form }); render(await api("/api/enrichment/settings")); showMessage(t("حُدّث كتالوج الثغرات"), "success"); }
        catch (error) { handleError(error); }
        finally { file.value = ""; }
      });
      actions.append(button(t("رفع ملف الكتالوج"), () => file.click()), file);
      parts.push(node("p", { class: "field-hint", text: t("ارفع ملف known_exploited_vulnerabilities.json كما تنشره CISA، أو زامن عبر خدمة الإرسال إن كانت مفعّلة.") }));
      parts.push(actions);
    }
    return node("section", { class: "enrichment-kev" }, parts);
  }

  return Object.freeze({ casePanel, settingsPanel });
})();
