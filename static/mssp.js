"use strict";

// MSSP. A banner while acting in a client team with the way back; the Clients page with each granted client's counts
// that need attention and a switch button; and, for the provider's manager, the grants of provider staff per client.
window.SOCifyMssp = (() => {
  const t = (value) => SOCifyLocale.text(value);
  const roleLabel = (role) => autopsyLabel(role);
  let contextPromise = null;
  // The shell works without it (the banner falls back to the account itself), but a failure is reported, never silent.
  const context = () => (contextPromise ||= api("/api/mssp/context", { background: true }).catch((error) => {
    if (error.name !== "AbortError") console.error("MSSP_CONTEXT_UNAVAILABLE", error.status || "", error.code || "");
    return null;
  }));

  async function switchTo(workspaceId) {
    try { await api("/api/mssp/switch", { method: "POST", body: { workspace_id: workspaceId } }); window.location.assign("/cases"); }
    catch (error) { handleError(error); }
  }

  async function returnHome() {
    try { await api("/api/mssp/return", { method: "POST", body: {} }); window.location.assign("/mssp"); }
    catch (error) { handleError(error); }
  }

  const filled = sentenceNodes;
  const teamName = (value) => node("bdi", { "data-user-content": "true", text: value });

  // The banner while acting in a client team. Whether the session acts for a client comes from the signed-in account
  // itself (a linked account, /api/auth/me), never only from the context call: if that call fails, the banner still
  // shows, with the provider's name from the account and the way back.
  function banner(data) {
    const acting = data?.acting;
    const role = roleLabel(acting?.role || state.user?.role);
    const home = data?.home?.name || state.user?.provider_name || "";
    const line = acting?.name
      ? filled(t("تعمل الآن لدى {0} بدور {1}"), [teamName(acting.name), role])
      : filled(t("تعمل الآن في فريق عميل بدور {0}"), [role]);
    const back = home ? node("span", {}, filled(t("العودة إلى {0}"), [teamName(home)])) : t("العودة إلى فريقك");
    return node("div", { class: "mssp-banner", role: "status" }, [
      node("p", { class: "mssp-banner-text" }, [
        node("span", { class: "mssp-banner-kicker", text: t("وضع الخدمة المدارة") }),
        node("strong", {}, line),
      ]),
      button(back, returnHome, "secondary compact"),
    ]);
  }

  // Shell: show the Clients link to people with grants or a provider manager, and the banner while acting.
  async function decorateShell() {
    const delegate = Boolean(state.user?.is_delegate);
    const data = await context();
    if (!data && !delegate) return;
    const link = document.querySelector('#primary-nav [data-section="mssp"]');
    if (link && (delegate || data.tenants.length || data.can_manage || data.acting)) link.hidden = false;
    if (!delegate && !data.acting) return;
    // Every page render replaces the workspace, so the banner is put back each time a page is ready.
    const place = () => {
      const workspace = document.getElementById("workspace");
      if (!workspace || workspace.querySelector(".mssp-banner")) return;
      workspace.prepend(banner(data));
    };
    document.addEventListener("socify:workspace-ready", place);
    place();
  }

  function metric(label, value, tone = "") {
    return node("div", { class: `mssp-metric ${tone}`.trim() }, [node("strong", { class: "numeric", text: String(value) }), node("span", { text: label })]);
  }

  // The counts are computed as the linked account sees the client team: a role without case access shows none, and a
  // role limited to its own cases says so beside the numbers.
  function tenantCounts(item) {
    const name = (row) => (SOCifyLocale.language === "en" ? row.title_en || row.title : row.title);
    // One row per case: its reference and title on the start side, the severity tag on the end side of the same line.
    const cases = item.top_cases.length ? node("ul", { class: "mssp-cases" }, item.top_cases.map((row) => node("li", {}, [
      node("span", { class: "mssp-case" }, [node("bdi", { class: "case-reference", dir: "ltr", text: row.reference }), node("span", { "data-user-content": "true", dir: "auto", text: name(row) })]),
      autopsyBadge(row.severity),
    ]))) : node("p", { class: "panel-caption", text: t("لا توجد قضايا حرجة أو عالية مفتوحة") });
    const load = Object.entries(item.load);
    return [
      item.case_access === "member" ? node("p", { class: "panel-caption", text: t("الأرقام للقضايا التي أنت عضو فيها لدى هذا العميل") }) : null,
      node("div", { class: "mssp-metrics" }, [
        metric(t("قضايا مفتوحة"), item.open_cases),
        metric(t("حرجة"), item.critical_cases, item.critical_cases ? "critical" : ""),
        metric(t("عالية"), item.high_cases, item.high_cases ? "high" : ""),
        metric(t("تجاوزت مهلة الاستجابة"), item.response_overdue, item.response_overdue ? "critical" : ""),
        metric(t("مهل تنظيمية متأخرة"), item.regulatory.overdue, item.regulatory.overdue ? "critical" : ""),
        metric(t("مهل تنظيمية تقترب"), item.regulatory.due_soon, item.regulatory.due_soon ? "medium" : ""),
      ]),
      node("h4", { text: t("القضايا الحرجة والعالية") }), cases,
      load.length ? node("p", { class: "mssp-load" }, [node("span", { class: "mssp-load-title", text: t("الحمل") }), metaLine(load.map(([who, total]) => node("span", { class: "meta-pair" }, [node("bdi", { "data-user-content": "true", text: who }), node("strong", { text: String(total) })])))]) : null,
    ];
  }

  function tenantCard(item, acting) {
    // A manager role this account holds without the MFA the server requires of managers opens nothing in that client
    // (the switch is refused too): the card says why and where to turn it on, instead of reading as a client with no cases.
    const held = item.restriction === "mfa_enrolment";
    const counts = held
      ? [node("p", { class: "notice", "data-mssp-restriction": "mfa_enrolment", text: t("يتطلب دورك لدى هذا العميل المصادقة متعددة العوامل؛ فعّلها من صفحة ملفك الشخصي لتعمل لديه") })]
      : item.case_access === "none" ? [node("p", { class: "panel-caption", text: t("لا يشمل دورك لدى هذا العميل قراءة القضايا") })] : tenantCounts(item);
    const action = acting?.workspace_id === item.workspace_id
      ? node("p", { class: "panel-caption", text: t("أنت تعمل لدى هذا العميل الآن") })
      : held ? node("div", { class: "action-row" }, linkedButton(t("تفعيل المصادقة متعددة العوامل"), "/profile", "primary"))
        : node("div", { class: "action-row" }, autopsyRowAction(button(t("العمل لدى هذا العميل"), () => switchTo(item.workspace_id), "primary"), item.name));
    return node("article", { class: "card mssp-tenant", "data-client-name": String(item.name || "").toLocaleLowerCase() }, [
      node("div", { class: "mssp-tenant-head" }, [node("h3", { "data-user-content": "true", text: item.name }), roleBadge(item.role)]),
      ...counts,
      action,
    ].filter(Boolean));
  }

  // After a revoke: the work the linked account still holds in the client team. The client's own managers were told
  // to hand it over; the provider sees what was left so nothing is assumed finished.
  function openWorkNotice(work, client) {
    const labels = {
      open_cases: t("قضايا مفتوحة"),
      open_tasks: t("مهام مفتوحة"),
      open_assignments: t("سجلات مسندة"),
      open_corrective: t("إجراءات تصحيحية مفتوحة"),
      open_escalations: t("تصعيدات مفتوحة"),
    };
    const rows = Object.keys(labels).filter((key) => Number(work?.[key]) > 0);
    if (!rows.length) {
      showMessage(t("أُلغيت الصلاحية"), "success");
      return null;
    }
    return node("div", { class: "notice warning mssp-open-work", role: "alert" }, [
      node("strong", {}, filled(t("أُلغيت الصلاحية وبقيت لدى الحساب المرتبط أعمال مفتوحة لدى {0}"), [teamName(client)])),
      metaLine(rows.map((key) => node("span", { class: "meta-pair" }, [node("span", { text: labels[key] }), node("strong", { class: "numeric", text: String(work[key]) })]))),
      node("span", { text: t("أُبلغ مديرو فريق العميل لتسليمها.") }),
    ]);
  }

  async function grantsPanel() {
    const data = await api("/api/mssp/grants");
    const body = node("div", { class: "panel-body" });
    // notice: what the last revoke left open in the client team, kept above the form until the next change.
    const render = (current, notice = null) => {
      const tenantName = (id) => current.tenants.find((item) => item.workspace_id === id)?.name || String(id);
      const tenant = node("select", { name: "tenant" }, current.tenants.map((item) => node("option", { value: item.workspace_id, text: item.name })));
      const member = node("select", { name: "member" }, current.members.map((item) => node("option", { value: item.id, text: item.name })));
      const role = node("select", { name: "role" }, current.roles.map((value) => node("option", { value, text: roleLabel(value) })));
      const errors = node("p", { class: "notice", role: "alert", hidden: true });
      const form = node("form", { class: "inline-action" }, [field(t("العميل"), tenant), field(t("العضو"), member), field(t("الدور"), role), node("button", { type: "submit", class: "button primary", text: t("منح الصلاحية") }), errors]);
      onSubmit(form, async (event) => {
        event.preventDefault();
        errors.hidden = true;
        try {
          // A manager role in the client is confirmed with the acting manager's password when the server asks for it.
          const grant = { tenant_workspace_id: Number(tenant.value), user_id: Number(member.value), role: role.value };
          await withPasswordStepUp((extra) => api("/api/mssp/grants", { method: "POST", body: { ...grant, ...extra } }));
          render(await api("/api/mssp/grants"));
          showMessage(t("مُنحت الصلاحية"), "success");
        } catch (error) { errors.textContent = error.message; errors.hidden = false; }
      });
      // A grant or a revoke redraws the panel in place: focus goes back into it rather than to the page top.
      const settle = holdFocus(body);
      body.replaceChildren(
        ...(notice ? [notice] : []),
        node("p", { class: "panel-caption", text: t("الصلاحية تنشئ حسابًا مرتبطًا في فريق العميل يظهر في قائمة أعضائه، ولا يُستخدم إلا بالتبديل من حساب صاحبه. الإلغاء يوقفه وينهي جلساته فورًا.") }),
        current.tenants.length ? form : node("p", { class: "panel-caption", text: t("لم يربط مسؤول الخادم عملاء بفريقك بعد.") }),
        current.grants.length ? stackedTable([
          { label: t("العميل"), value: (item) => node("span", { "data-user-content": "true", text: tenantName(item.tenant_workspace_id) }) },
          { label: t("العضو"), value: (item) => node("span", { "data-user-content": "true", text: item.user_name }) },
          { label: t("الدور"), value: (item) => roleBadge(item.role) },
          { label: t("منذ"), value: (item) => timeNode(item.granted_at) },
          { label: t("إجراء"), value: (item) => autopsyRowAction(button(t("إلغاء الصلاحية"), async () => {
            if (!window.confirm(SOCifyLocale.template`إلغاء صلاحية ${isolated(item.user_name)} لدى ${isolated(tenantName(item.tenant_workspace_id))}؟ يتوقف الحساب المرتبط وتنتهي جلساته فورًا.`)) return;
            try {
              const result = await api(`/api/mssp/grants/${item.id}`, { method: "DELETE" });
              render(await api("/api/mssp/grants"), openWorkNotice(result?.open_work, tenantName(item.tenant_workspace_id)));
            } catch (error) { handleError(error); }
          }), `${item.user_name} | ${tenantName(item.tenant_workspace_id)}`) },
        ], current.grants) : node("p", { class: "panel-caption", text: t("لا توجد صلاحيات ممنوحة") }),
      );
      settle();
    };
    render(data);
    return panel(t("صلاحيات فريقك لدى العملاء"), body, true);
  }

  async function page() {
    begin("mssp");
    const data = await context();
    const root = node("div", { class: "mssp-view" }, pageHead(t("العملاء"), null));
    if (!data || (!data.tenants.length && !data.can_manage && !data.acting)) {
      finish(node("div", {}, [root, emptyState(t("لا توجد لديك صلاحية لدى عملاء"), null)]));
      return;
    }
    // Team names are user content: isolated inside the sentence, as in the banner, so a Latin name never reorders it.
    if (data.acting) root.append(
      node("p", { class: "notice" }, filled(t("تعمل الآن لدى {0}. عد إلى فريقك لترى لوحة العملاء كاملة."), [teamName(data.acting.name)])),
      node("div", { class: "action-row" }, button(node("span", {}, filled(t("العودة إلى {0}"), [teamName(data.home.name)])), returnHome, "primary")),
    );
    else {
      const overview = await api("/api/mssp/overview");
      if (overview.items.length) {
        // Filter the clients by name as you type; the count says how many are shown.
        const grid = node("div", { class: "mssp-grid" }, overview.items.map((item) => tenantCard(item, data.acting)));
        const search = node("input", { type: "search", name: "client", maxlength: 120, autocomplete: "off", placeholder: t("اسم العميل") });
        const count = node("p", { class: "cell-meta", role: "status" });
        const empty = node("p", { class: "panel-caption", hidden: true, text: t("لا يوجد عميل بهذا الاسم") });
        const apply = () => {
          const query = search.value.trim().toLocaleLowerCase();
          let shown = 0;
          for (const card of grid.children) { card.hidden = Boolean(query) && !card.dataset.clientName.includes(query); shown += card.hidden ? 0 : 1; }
          // The noun follows the total: "2 of 3 clients", "1 of 1 client".
          count.textContent = countText(overview.items.length, { one: "{1} من عميل واحد", two: "{1} من عميلين", few: "{1} من {0} عملاء", other: "{1} من {0} عميل" }, shown);
          empty.hidden = shown > 0;
        };
        search.addEventListener("input", apply);
        apply();
        root.append(node("div", { class: "filter-row mssp-filter" }, [field(t("بحث في العملاء"), search), count]), grid, empty);
      } else root.append(node("p", { class: "panel-caption", text: t("لا توجد لديك صلاحية لدى عملاء") }));
    }
    if (data.can_manage) root.append(await grantsPanel());
    finish(root);
  }

  return Object.freeze({ page, decorateShell });
})();
