"use strict";

// The bell: an unread count in the sidebar (and the mobile top bar) and a short list of what needs this person now.
// Each item says what happened and opens the place to act; opening it marks it read. The count refreshes once a
// minute as background activity, so it never keeps an idle session alive.
window.SOCifyNotifications = (() => {
  const t = (value) => SOCifyLocale.text(value);
  const POLL_MILLISECONDS = 60000;
  const bells = [];
  let panel = null;
  let anchor = null;
  let unread = 0;
  let started = false;

  const icon = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 8 3 8H3s3-1 3-8"/><path d="M10.3 20a1.9 1.9 0 0 0 3.4 0"/></svg>';

  // Placeholders the sentence is built with, replaced by left-to-right isolates once it is in the reader's language:
  // inside an Arabic sentence "CASE-2026-000001" and "NCA" then keep their own order and place.
  const REFERENCE = "\ue000";
  const REGULATOR = "\ue001";
  // A member's name is the team's own text in either script, so it keeps its own direction.
  const MEMBER = "\ue002";
  const REGULATORS = { nca: "NCA", sama: "SAMA" };

  // "Initial notification (NCA)": the step in words and the regulator's code, from the notification's fixed detail.
  function regulatoryStep(item) {
    const steps = { initial: t("الإشعار الأولي"), report: t("التقرير التفصيلي"), closure: t("تقرير الإغلاق") };
    const step = steps[item.detail?.step] || t("خطوة تنظيمية");
    return REGULATORS[item.detail?.regulator] ? `${step} (${REGULATOR})` : step;
  }

  function sentence(item) {
    const ref = REFERENCE;
    switch (item.kind) {
      case "case_assigned": return SOCifyLocale.template`أُسندت إليك القضية ${ref}`;
      case "case_member_added": return SOCifyLocale.template`أُضفت إلى القضية ${ref}`;
      case "batch_assigned": return SOCifyLocale.template`أُسندت إليك دفعة سجلات في ${ref}`;
      case "handoff": return SOCifyLocale.template`سُلّمت إليك القضية ${ref}`;
      case "review_requested": return SOCifyLocale.template`القضية ${ref} بانتظار المراجعة`;
      case "case_returned": return SOCifyLocale.template`أُعيدت القضية ${ref} للمتابعة`;
      case "report_approved": return SOCifyLocale.template`اعتُمد تقرير القضية ${ref}`;
      case "escalated": return SOCifyLocale.template`صُعّدت القضية ${ref} إلى المدير`;
      case "escalation_decided": return SOCifyLocale.template`قرر المدير في تصعيد ${ref}`;
      case "sla_warning": return SOCifyLocale.template`اقتربت مهلة القضية ${ref} من نهايتها`;
      case "sla_breached": return SOCifyLocale.template`تجاوزت القضية ${ref} مهلة الاستجابة`;
      case "intake_alert": return SOCifyLocale.template`تنبيه وارد بخطورة ${autopsyLabel(item.alert?.severity)}`;
      case "containment_requested": return SOCifyLocale.template`طلب احتواء في ${ref} بانتظار اعتمادك`;
      case "containment_decided": return SOCifyLocale.template`قُرر في طلب الاحتواء في ${ref}`;
      case "containment_completed": return SOCifyLocale.template`انتهى تنفيذ احتواء في ${ref}`;
      case "regulatory_due_soon": return SOCifyLocale.template`يقترب موعد ${regulatoryStep(item)} في ${ref}`;
      case "regulatory_overdue": return SOCifyLocale.template`تجاوز ${regulatoryStep(item)} موعده في ${ref}`;
      case "delegate_withdrawn_open_work": return SOCifyLocale.template`انتهى وصول الحساب المرتبط ${MEMBER} وبقيت لديه أعمال مفتوحة؛ سلّمها`;
      case "mfa_locked": return SOCifyLocale.template`أُوقف التحقق بالرمز لحساب ${MEMBER} بعد رموز خاطئة متتالية كثيرة؛ تحقق معه ثم أعد فتح التحقق بالرمز لحسابه، فتبقى مصادقته متعددة العوامل`;
      // A recovery code is the credential most likely to be in someone else's hands: its owner is told what it was used
      // for, and after a sign-in how many are left, so they know when to issue new ones.
      case "recovery_code_used": return item.detail?.purpose === "mfa_removal"
        ? t("استُخدم رمز استرداد لإلغاء المصادقة متعددة العوامل في حسابك")
        : SOCifyLocale.template`استُخدم رمز استرداد للدخول إلى حسابك؛ بقي ${(Number(item.detail?.remaining) || 0).toLocaleString(SOCifyLocale.locale)}`;
      default: return t("إشعار");
    }
  }

  function sentenceNode(item) {
    const values = { [REFERENCE]: item.case?.reference || "", [REGULATOR]: REGULATORS[item.detail?.regulator] || "", [MEMBER]: item.detail?.member || "" };
    const parts = sentence(item).split(/([\ue000\ue001\ue002])/u).filter(Boolean);
    return node("span", { class: "notification-text" }, parts.map((part) => (part === MEMBER ? node("bdi", { dir: "auto", "data-user-content": "true", text: values[part] }) : part in values ? node("bdi", { dir: "ltr", text: values[part] }) : part)));
  }

  function target(item) {
    if (item.kind === "intake_alert") return "/monitoring?channel=intake";
    if (item.kind === "batch_assigned") return "/my-tasks";
    if (item.kind === "delegate_withdrawn_open_work") return "/team";
    if (item.kind === "mfa_locked") return "/admin";
    // New recovery codes, MFA and the password are all on the person's own profile.
    if (item.kind === "recovery_code_used") return "/profile";
    // A case this account can no longer see (closed to it, or removed) leads to the case list rather than failing.
    if (!item.case) return "/cases";
    const base = `/cases/${item.case.id}`;
    if (["review_requested", "report_approved", "escalated", "escalation_decided"].includes(item.kind)) return `${base}?tab=reports`;
    if (["sla_warning", "sla_breached"].includes(item.kind)) return `${base}?tab=response`;
    if (item.kind.startsWith("containment_")) return `${base}?tab=response#containment`;
    if (item.kind.startsWith("regulatory_")) return `${base}?tab=compliance`;
    return base;
  }

  function paint() {
    for (const bell of bells) {
      const count = bell.querySelector(".notification-count");
      count.textContent = unread > 99 ? "99+" : new Intl.NumberFormat(SOCifyLocale.locale).format(unread);
      count.hidden = unread === 0;
      bell.setAttribute("aria-label", unread ? SOCifyLocale.template`الإشعارات، ${unread} غير مقروءة` : t("الإشعارات"));
    }
  }

  // A quiet background check: it never extends the session or redirects. When the session has ended it stops;
  // telling the person and taking them to sign in is the session monitor's work.
  let polling = true;
  async function refresh() {
    if (!polling) return;
    try {
      const response = await fetch("/api/notifications/unread", { credentials: "same-origin", headers: { Accept: "application/json", "X-SOCify-Activity": "background" } });
      if (response.status === 401) { polling = false; return; }
      if (!response.ok) return;
      unread = (await response.json()).unread;
      paint();
    } catch (_) { /* The next check tries again. */ }
  }

  // Open from the bell toward the workspace: the panel's near edge lines up with the bell, inside the window.
  function place(bell) {
    const box = bell.getBoundingClientRect();
    const width = panel.getBoundingClientRect().width;
    panel.style.top = `${Math.round(box.bottom + 8)}px`;
    const left = document.documentElement.dir === "rtl" ? box.right - width : box.left;
    panel.style.left = `${Math.round(Math.min(Math.max(8, left), window.innerWidth - width - 8))}px`;
  }

  function close() {
    if (!panel) return;
    panel.remove();
    panel = null;
    anchor = null;
    for (const bell of bells) { bell.setAttribute("aria-expanded", "false"); bell.removeAttribute("aria-controls"); }
  }

  async function open(bell) {
    if (panel) { close(); return; }
    // The top bar's bell on a narrow screen: the open navigation drawer and its shade lie above the top bar, so the list
    // would open underneath them. A tap that does not focus the bell (Safari) leaves the drawer open, so it closes here.
    if (!bell.closest(".sidebar")) window.closeNavigation?.();
    const list = node("ul", { class: "notification-list" });
    const markAll = button(t("تحديد الكل كمقروء"), async () => {
      try {
        await api("/api/notifications/read-all", { method: "POST" });
        // Shown again as read only while this panel is still open at a visible bell: one closed meanwhile stays closed.
        if (panel !== view || !bell.isConnected || !bell.getClientRects().length) return;
        close();
        await open(bell);
      } catch (error) { handleError(error); }
    });
    const view = node("section", { class: "notification-panel", id: "notification-panel", "aria-label": t("الإشعارات") }, [
      node("header", { class: "notification-head" }, [node("h2", { text: t("الإشعارات") }), markAll]),
      list,
    ]);
    panel = view;
    // Right after its bell in the page, so Tab moves from the bell into the list and on from there; it is still drawn
    // as a fixed layer at the bell (place()). Focus leaving both the bell and the list closes it.
    bell.after(panel);
    panel.addEventListener("focusout", (event) => {
      if (panel === view && event.relatedTarget && !view.contains(event.relatedTarget) && event.relatedTarget !== bell) close();
    });
    anchor = bell;
    place(bell);
    bell.setAttribute("aria-expanded", "true");
    bell.setAttribute("aria-controls", "notification-panel");
    list.append(node("li", { class: "notification-empty", text: t("جارٍ التحميل…") }));
    try {
      const data = await api("/api/notifications");
      unread = data.unread;
      paint();
      markAll.disabled = !data.unread;
      list.replaceChildren(...(data.items.length ? data.items.map((item) => {
        const link = node("a", { href: target(item), class: item.read ? "" : "unread" }, [
          // Unread is drawn as bold text and a dot; a screen reader hears it said first.
          item.read ? null : node("span", { class: "sr-only" }, [t("غير مقروء"), ": "]),
          sentenceNode(item),
          item.case?.title || item.alert?.title ? node("span", { class: "notification-subject", "data-user-content": "true", text: item.case?.title || item.alert?.title }) : null,
          node("span", { class: "notification-meta" }, [item.actor_name ? node("span", { "data-user-content": "true", text: item.actor_name }) : null, timeNode(item.created_at)]),
        ]);
        link.addEventListener("click", async (event) => {
          if (item.read) return;
          // Opened in a new tab or window (Ctrl, Cmd or Shift click): the browser follows the link as it would anyway, and
          // the mark is sent on its own (keepalive, so it outlives this page if the person leaves it).
          if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button !== 0) {
            api(`/api/notifications/${item.id}/read`, { method: "POST", keepalive: true }).catch(() => { /* Opening the place matters more than the mark. */ });
            return;
          }
          event.preventDefault();
          try { await api(`/api/notifications/${item.id}/read`, { method: "POST" }); } catch (_) { /* Opening the place matters more than the mark. */ }
          window.location.assign(link.href);
        });
        return node("li", {}, link);
      }) : [node("li", { class: "notification-empty", text: t("لا توجد إشعارات") })]));
      list.querySelector("a")?.focus();
    } catch (error) { list.replaceChildren(node("li", { class: "notification-empty", role: "alert", text: error.message })); }
  }

  function mount(holder) {
    const bell = node("button", { type: "button", class: "icon-button notification-bell", "aria-expanded": "false", "aria-haspopup": "true" });
    bell.innerHTML = icon;
    bell.append(node("span", { class: "notification-count", hidden: true, "aria-hidden": "true" }));
    bell.addEventListener("click", (event) => { event.stopPropagation(); open(bell).catch(handleError); });
    bell.addEventListener("focusout", (event) => {
      if (panel && anchor === bell && event.relatedTarget && !panel.contains(event.relatedTarget)) close();
    });
    holder.append(bell);
    bells.push(bell);
  }

  function start() {
    // A session the account policy holds reaches nothing the bell would lead to (toProfileStep in app.js).
    if (started || !state.user || state.restriction) return;
    started = true;
    document.querySelectorAll("[data-notifications]").forEach(mount);
    paint();
    refresh();
    window.setInterval(() => { if (!document.hidden) refresh(); }, POLL_MILLISECONDS);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
    document.addEventListener("socify:session-renewed", () => { polling = true; refresh(); });
    document.addEventListener("click", (event) => { if (panel && !panel.contains(event.target)) close(); });
    // A resized window moves the bell: the panel follows it, or closes when that bell is no longer shown (the layout
    // switched to the other bell at a breakpoint).
    window.addEventListener("resize", () => {
      if (!panel || !anchor) return;
      if (!anchor.isConnected || !anchor.getClientRects().length) close();
      else place(anchor);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && panel) {
        const owner = bells.find((bell) => bell.getAttribute("aria-expanded") === "true");
        close();
        owner?.focus();
      }
    });
  }

  document.addEventListener("socify:workspace-ready", start);
  return Object.freeze({ refresh });
})();
