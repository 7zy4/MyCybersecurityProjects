"use strict";

window.SOCifyWorkspace = (() => {
  const t = value => SOCifyLocale.text(value);
  autopsyLabels.related_case_id = SOCifyLocale.text("القضية المرتبطة");
  let selection = {case_ids: [], items: [], required: true};
  let chosenCases = null;
  async function initialize() {
    selection = await api("/api/investigation-selection");
    const current = Number(document.querySelector('meta[name="case-id"]')?.content || new URLSearchParams(location.search).get("case_id"));
    const active = selection.items.find(item => item.id === current) || selection.items[0];
    const header = document.querySelector("[data-investigation-context]");
    if (header) {
      header.hidden = !selection.required;
      // The sidebar group label above ("Active case") names this control; a caption here would repeat it.
      header.replaceChildren();
      if (selection.items.length) {
        const control = node("select", {"aria-label":t("القضية النشطة")}, selection.items.map(item => node("option", {value:item.id,selected:item.id === active.id,text:`${item.reference} | ${item.title}`})));
        // Choosing an option only chooses it: moving through the list with the arrow keys (or a screen reader) must not
        // leave the page. The case opens on an explicit action, the Open button or Enter on the list.
        const openChosen = () => {
          const identifier = Number(control.value);
          if (Number.isSafeInteger(identifier) && identifier > 0 && selection.items.some(item => item.id === identifier)) location.assign(`/cases/${identifier}`);
        };
        control.addEventListener("keydown", event => { if (event.key === "Enter") { event.preventDefault(); openChosen(); } });
        const open = node("button", {type:"button",class:"button ghost compact","data-open-active-case":"","aria-label":t("فتح القضية المختارة"),text:t("فتح")});
        open.addEventListener("click", openChosen);
        header.append(node("div", {class:"investigation-context-row"}, [control, open]));
        window.SOCifyWorkbench.bindCase(active);
      } else header.append(node("a", {class:"scope-empty",href:"/cases",text:t("اختر قضية")}));
    }
    const switcher = document.querySelector("[data-account-switch]");
    if (switcher && !switcher.dataset.bound) {
      switcher.dataset.bound = "true";
      switcher.addEventListener("click", async () => {
        try {
          const data = await api("/api/demo/accounts");
          if (!data.enabled) {
            const form = document.querySelector(".account-menu form");
            form.requestSubmit();
            return;
          }
          const content = node("div", {class:"panel-body account-options"}, node("p", {class:"notice"}, metaLine([t("بيئة تجربة معزولة"), t("تبديل الحساب يمسح نطاق التحقيق")], "")));
          for (const user of data.items) content.append(button(metaLine([node("bdi", { "data-user-content": "true", text: user.name }), autopsyLabel(user.role)], ""), async () => {
            try { await api("/api/demo/switch", {method:"POST",body:{user_id:user.id}}); location.assign("/cases"); }
            catch (error) { handleError(error); }
          }));
          content.append(button(t("خروج"), () => document.querySelector(".account-menu form").requestSubmit()));
          autopsyModal(t("تبديل الحساب"),content);
        } catch (error) { handleError(error); }
      });
    }
  }
  function approvalLabel(value) {
    return t({pending:"بانتظار اعتماد المدير",approved:"معتمدة",rejected:"مرفوضة"}[value] || "معتمدة");
  }
  async function select(ids) {
    await api("/api/investigation-selection", {method:"POST",body:{case_ids:ids}});
    location.assign(`/cases/${ids[0]}`);
  }
  // Before approval the case shows its request instead of its tabs. A manager decides a pending request; after a
  // refusal the case's people (or a manager) may ask again, saying what changed; and until approval cancelling is the
  // only move the case can make (socify.autopsy_reports.transition_operational), offered while its status allows it.
  function intake(current) {
    if (current.approval_enforced === false && !current.selection_required) return false;
    const review = current.approval || {state:"approved"};
    if (review.state === "approved" && !current.selection_required) return false;
    const root = node("div", {class:"intake-view"}, pageHead(current.title,approvalLabel(review.state),[],{userContent:true}));
    root.append(panel(t("طلب القضية"),node("div", {class:"panel-body"}, [node("bdi", {class:"case-reference",dir:"ltr",text:current.reference}),node("p", {text:autopsyLabel(current.context?.reason||"")}),node("p", {"data-user-content":"true",text:current.context?.objective||""}),review.reason?node("p", {"data-user-content":"true",text:review.reason}):null]),true));
    const ended = ["closed","cancelled","false_positive"].includes(current.status);
    if (review.state === "pending" && current.can_review_request) {
      // The manager's own request, with another manager in the team to approve it: the server refuses their approval,
      // so the page says who approves it and leaves only withdrawing it.
      const own = current.own_request_awaits_review === true;
      const reason = node("textarea", {name:"review_reason",required:true,minlength:3,maxlength:1000});
      const decision = node("select", {name:"decision"}, [own ? null : node("option", {value:"approved",text:t("اعتماد القضية")}),node("option", {value:"rejected",text:t("رفض الطلب")})]);
      const submit = node("button", {type:"submit",class:"button primary",text:t("حفظ قرار المدير")});
      const form = node("form", {class:"panel-body form-grid"}, [field(t("القرار"),decision),field(t("سبب القرار"),reason),submit]);
      form.addEventListener("submit", async event => {
        event.preventDefault(); submit.disabled = true;
        try { await api(`/api/cases/${current.id}/approval`, {method:"POST",body:{decision:decision.value,version:review.version,reason:reason.value}}); location.reload(); }
        catch (error) { handleError(error); submit.disabled = false; }
      });
      if (own) root.append(node("p", {class:"notice",text:t("طلبك بانتظار اعتماد مدير آخر في الفريق؛ يمكنك سحبه برفضه")}));
      root.append(panel(t("مراجعة المدير"),form,true));
    } else if (review.state === "approved") root.append(button(t("بدء التحقيق في هذه القضية"), () => select([current.id]).catch(handleError), "primary"));
    else if (current.status === "cancelled") root.append(node("p", {class:"notice","data-case-cancelled":"",text:t("أُلغيت هذه القضية قبل اعتمادها")}));
    else root.append(node("p", {class:"notice",text:t("لا يمكن بدء التحقيق قبل اعتماد المدير")}));
    // The summary of a case not yet approved says it cannot be updated (can_update is false until approval), so the
    // account's own right decides what is offered here; the server checks the case's people as well.
    if (review.state !== "approved" && !ended && permission("cases.update")) {
      if (review.state === "rejected") root.append(requestAgain(current, review));
      if (["new","open"].includes(current.status)) root.append(cancelCase(current));
    }
    finish(root); return true;
  }
  function requestAgain(current, review) {
    const reason = node("textarea", {name:"request_reason",required:true,minlength:3,maxlength:1000,rows:3});
    const submit = node("button", {type:"submit",class:"button primary",text:t("طلب الاعتماد مرة أخرى")});
    const errors = node("p", {class:"notice span-2",role:"alert",hidden:true});
    const form = node("form", {class:"panel-body form-grid","aria-label":t("إعادة طلب الاعتماد")}, [field(t("ما الذي تغير منذ الرفض"),reason,true),errors,node("div", {class:"action-row span-2"}, submit)]);
    onSubmit(form, async () => {
      errors.hidden = true;
      try { await api(`/api/cases/${current.id}/approval/request`, {method:"POST",body:{version:review.version,reason:reason.value.trim()}}); }
      catch (error) { errors.textContent = error.message; errors.hidden = false; return; }
      await autopsyCase(current.id, {refresh:true});
      showMessage(t("أُعيد طلب الاعتماد إلى المديرين"), "success");
    });
    return panel(t("إعادة طلب الاعتماد"),form,true);
  }
  function cancelCase(current) {
    const reason = node("textarea", {name:"cancel_reason",required:true,minlength:3,maxlength:2000,rows:3});
    const submit = node("button", {type:"submit",class:"button",text:t("إلغاء القضية")});
    const errors = node("p", {class:"notice span-2",role:"alert",hidden:true});
    const form = node("form", {class:"panel-body form-grid","aria-label":t("إلغاء القضية")}, [field(t("سبب الإلغاء"),reason,true),errors,node("div", {class:"action-row span-2"}, submit)]);
    onSubmit(form, async () => {
      if (!window.confirm(SOCifyLocale.template`إلغاء القضية ${isolated(current.reference)}؟ يُغلق الطلب دون تحقيق، ولا يُعمل عليها بعد ذلك إلا بإعادة فتحها.`)) return;
      errors.hidden = true;
      try { await api(`/api/cases/${current.id}/transitions`, {method:"POST",body:{status:"cancelled",reason:reason.value.trim(),version:current.version}}); }
      catch (error) { errors.textContent = error.message; errors.hidden = false; return; }
      await autopsyCase(current.id, {refresh:true});
      showMessage(t("أُلغيت القضية"), "success");
    });
    return panel(t("إلغاء القضية"),form,true);
  }
  function chooser(items) {
    // Keep the draft scope across list searches and pagination, only in this page.
    if (chosenCases === null) chosenCases = new Map(selection.items.map(item => [item.id, item]));
    const chosen = chosenCases;
    for (const item of items) {
      if (!chosen.has(item.id)) continue;
      if (item.approval?.state === "approved") chosen.set(item.id, item);
      else chosen.delete(item.id);
    }
    const body = node("div", {class:"case-selection-grid"});
    const selected = node("ul", {class:"case-selected-list", "aria-label":t("القضايا المختارة")});
    const status = node("p", {role:"status",class:"muted"});
    const submit = button(t("بدء التحقيق"), async () => {
      submit.disabled = true;
      try { await select([...chosen.keys()]); }
      catch (error) { handleError(error); submit.disabled = chosen.size === 0; }
    }, "primary");
    // The selection strip sits in the page flow above the cards and only while something is chosen: a floating bar
    // would cover whichever card scrolls beneath it.
    const bar = node("div", {class:"case-chooser-bar", hidden:true}, [status, selected, submit]);
    const update = () => {
      submit.disabled = chosen.size === 0;
      bar.hidden = chosen.size === 0;
      status.replaceChildren(t("المختارة") + " ",node("bdi", {dir:"ltr",text:`${chosen.size} / 2`}));
      selected.replaceChildren(...[...chosen.values()].map(item => {
        // The button goes with its entry: focus moves to the next entry's button, else to the case's own checkbox. A case
        // chosen before a search that no longer lists it has no checkbox here, so the page heading takes focus instead.
        const remove = button(t("إلغاء الاختيار"), () => {
          chosen.delete(item.id);
          update();
          const next = selected.querySelector("button") || body.querySelector(`input[type=checkbox][value="${item.id}"]:not(:disabled)`);
          const heading = next ? null : workspace.querySelector("h1");
          if (heading) heading.tabIndex = -1;
          (next || heading)?.focus();
        }, "ghost compact");
        remove.setAttribute("aria-label", `${t("إلغاء الاختيار")}: ${item.title}`);
        return node("li", {}, [node("span", {}, [node("bdi", {class:"case-reference",dir:"ltr",text:item.reference}),node("strong", {"data-user-content":"true",text:item.title})]),remove]);
      }));
      body.querySelectorAll("input[type=checkbox]").forEach(input => {
        const item = items.find(value => value.id === Number(input.value));
        input.checked = chosen.has(Number(input.value));
        const unrelated = chosen.size === 1 && !item?.related_case_ids?.includes([...chosen.keys()][0]);
        input.disabled = !!input.closest(".case-selection-locked") || !input.checked && (chosen.size === 2 || unrelated);
      });
    };
    for (const item of items) {
      const input = node("input", {type:"checkbox",value:item.id,checked:chosen.has(item.id),"aria-label":item.title});
      input.addEventListener("change", () => { if (input.checked) chosen.set(item.id, item); else chosen.delete(item.id); update(); });
      // Three zones: what the case is, its facts with the regulatory deadline slot, and the action pinned to the bottom,
      // so every card in a row ends on the same line whatever its title length or badges.
      const label = node("label", {class:"case-selection-label"}, [input,node("span", {}, [node("bdi", {class:"case-reference",dir:"ltr",text:item.reference}),node("strong", {"data-user-content":"true",text:item.title}),item.approval?.state && item.approval.state !== "approved" ? node("small", {text:approvalLabel(item.approval.state)}) : null])]);
      const facts = node("div", {class:"case-card-facts"},[autopsyBadge(item.status, "case"),autopsyBadge(item.severity),personChip(item.assignee_name)]);
      const deadline = node("div", {class:"case-card-sla","data-case-sla":""});
      const card = node("article", {class:"case-selection-card","data-case-id":item.id},[label,facts,deadline,node("div", {class:"case-card-foot"}, autopsyRowAction(linkedButton(t("فتح"),`/cases/${item.id}`,"ghost compact"), item.title))]);
      if (item.approval?.state !== "approved") { input.disabled = true; card.classList.add("case-selection-locked"); }
      body.append(card);
    }
    update();
    // Pending requests remain disabled even when the two-case limit changes.
    for (const input of body.querySelectorAll(".case-selection-locked input")) input.disabled = true;
    if (!items.length) body.append(emptyState(t("لا توجد نتائج"), null));
    return node("section", {class:"case-chooser","aria-label":t("مساحة التحقيق")},[bar,body]);
  }
  function relationship(current) {
    if (!current.can_review_request) return null;
    const form = autopsyForm({related_case_id:{required:true,integer:true,min:1,max:Number.MAX_SAFE_INTEGER},reason:{required:true,max:1000}}, async payload => {
      await api(`/api/cases/${current.id}/relationships`, {method:"POST",body:{...payload,related_case_id:Number(payload.related_case_id)}});
      showMessage(t("تم ربط القضيتين؛ يمكنك اختيارهما من صفحة القضايا"), "success");
    });
    return autopsyEditPanel(t("ربط قضية ذات صلة"),node("div", {class:"panel-body"},[form]));
  }
  return {initialize,intake,chooser,approvalLabel,relationship,get selection(){return selection;}};
})();
