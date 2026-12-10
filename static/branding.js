"use strict";

// The team's report identity on the Team page: the name, accent colour, header and footer lines and the PNG logo
// that every report of this team carries (an MSSP client keeps its own).
window.SOCifyBranding = (() => {
  const t = (value) => SOCifyLocale.text(value);

  async function brandingPanel() {
    const data = await api("/api/team/branding");
    const body = node("div", { class: "panel-body" });
    const render = (current) => {
      const disabled = !current.can_manage;
      const name = node("input", { name: "display_name", maxlength: 80, value: current.display_name || "", disabled });
      // The accent: a small swatch that opens the system colour picker, beside its hex code, kept in step both ways.
      const accent = node("input", { name: "accent", type: "color", class: "color-swatch", value: current.accent || "#1f3a8a", disabled, "aria-label": t("لون الهوية") });
      const hex = node("input", { name: "accent_hex", type: "text", class: "color-hex", maxlength: 7, dir: "ltr", spellcheck: "false", autocomplete: "off", value: accent.value, disabled, "aria-label": t("رمز اللون") });
      accent.addEventListener("input", () => { hex.value = accent.value; hex.setCustomValidity(""); });
      hex.addEventListener("input", () => {
        const value = hex.value.trim().startsWith("#") ? hex.value.trim() : `#${hex.value.trim()}`;
        const valid = /^#[0-9a-fA-F]{6}$/.test(value);
        hex.setCustomValidity(valid ? "" : t("اكتب اللون بصيغة ‎#RRGGBB"));
        if (valid) accent.value = value.toLowerCase();
      });
      // A code typed without "#" is accepted (the check above adds it): the box shows it as saved once the person leaves
      // it. The check is that custom validity alone; a pattern on the box would still refuse the code without "#".
      hex.addEventListener("change", () => { if (!hex.validationMessage) hex.value = accent.value; });
      const accentField = node("div", { class: "color-field" }, [node("span", { class: "color-field-label", id: "branding-accent-label", text: t("لون الهوية") }), node("div", { class: "color-control", role: "group", "aria-labelledby": "branding-accent-label" }, [accent, hex])]);
      const header = node("input", { name: "header", maxlength: 200, value: current.header || "", disabled });
      const footer = node("input", { name: "footer", maxlength: 200, value: current.footer || "", disabled });
      const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
      const form = node("form", { class: "form-grid" }, [
        field(t("الاسم على التقارير"), name), accentField, field(t("سطر الترويسة"), header), field(t("سطر التذييل"), footer), errors,
        current.can_manage ? node("div", { class: "action-row span-2" }, node("button", { type: "submit", class: "button primary", text: t("حفظ") })) : null,
      ].filter(Boolean));
      onSubmit(form, async (event) => {
        event.preventDefault();
        errors.hidden = true;
        try {
          render(await api("/api/team/branding", { method: "PUT", body: { display_name: name.value.trim(), accent: accent.value, header: header.value.trim(), footer: footer.value.trim() } }));
          showMessage(t("حُفظت هوية التقارير"), "success");
        } catch (error) { errors.textContent = error.message; errors.hidden = false; }
      });
      const parts = [node("p", { class: "panel-caption", text: t("تظهر على غلاف كل تقرير يصدره الفريق وفي تذييله. للعميل في الخدمة المدارة هويته الخاصة.") }), form];
      const preview = current.logo ? node("img", { class: "branding-logo", src: current.logo, alt: t("شعار الفريق") }) : node("p", { class: "panel-caption", text: t("لا يوجد شعار") });
      parts.push(node("div", { class: "branding-logo-row" }, [preview]));
      if (current.can_manage) {
        const file = node("input", { type: "file", accept: "image/png", hidden: true });
        file.addEventListener("change", async () => {
          if (!file.files.length) return;
          const upload = new FormData();
          upload.append("file", file.files[0]);
          try { render(await api("/api/team/branding/logo", { method: "POST", body: upload })); showMessage(t("رُفع الشعار"), "success"); } catch (error) { handleError(error); }
          finally { file.value = ""; }
        });
        const upload = button(t("رفع الشعار"), () => file.click());
        // The upload button stays put across a redraw, so it is where focus returns after the logo is removed.
        upload.name = "branding-logo-upload";
        parts.push(node("p", { class: "field-hint", text: t("الشعار PNG حتى 200 KiB، عرضه حتى 1200 بكسل وارتفاعه حتى 600 بكسل.") }), node("div", { class: "action-row" }, [
          upload, file,
          current.logo ? button(t("إزالة الشعار"), async () => {
            // The stored logo is deleted, not hidden: getting it back means uploading the file again.
            if (!window.confirm(t("إزالة الشعار من كل تقرير يصدره الفريق بعد الآن؟ تحتاج إلى رفع الملف من جديد لاستعادته."))) return;
            try {
              render(await api("/api/team/branding/logo", { method: "DELETE" }));
              body.querySelector('button[name="branding-logo-upload"]')?.focus();
              showMessage(t("أُزيل الشعار"), "success");
            } catch (error) { handleError(error); }
          }) : null,
        ].filter(Boolean)));
      }
      // A save, an upload or a removal redraws the panel in place: focus goes back to the control that did it.
      const settle = holdFocus(body);
      body.replaceChildren(...parts);
      settle();
    };
    render(data);
    return panel(t("هوية التقارير"), body, true);
  }

  return Object.freeze({ panel: brandingPanel });
})();
