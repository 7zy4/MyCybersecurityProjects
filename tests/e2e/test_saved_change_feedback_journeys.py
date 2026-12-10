"""A saved change says it was saved: the display name after the page reloads, a new password, a role's permissions
(with the section left open as it was) and the team's logo, uploaded and removed. A refused invitation address, a
colour code typed without "#" and a responsibility the case owner cannot take are answered in the form."""

import re

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import launch_browser, serve_app, shared_playwright
from tests.integration.test_branding import _png

NEW_PASSWORD = "Copper-Meadow-Signal-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential


def _signed_in(browser, base, language, email):
    page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
    page.set_default_timeout(15000)
    page.goto(base + "/login")
    page.locator("#email").fill(email)
    page.locator("#password").fill(DEMO_LOGIN_VALUE)
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/cases")
    return page


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_profile_changes_say_they_were_saved(app, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _signed_in(browser, base, language, "analyst@socify.local")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/profile")
            names = page.locator("form[data-display-name-form]")
            names.locator("input[name=name_en]").fill("Layla Analyst")
            names.get_by_role("button", name=text("حفظ الاسم", "Save name"), exact=True).click()
            # The page reloads so the sidebar shows the new name; the confirmation comes with the reloaded page.
            expect(page.locator("#global-status")).to_have_text(text("حُفظ اسم العرض", "Display name saved"))
            form = page.locator("form").filter(has=page.locator("input[name=new_password]"))
            form.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
            form.locator("input[name=new_password]").fill(NEW_PASSWORD)
            form.locator("input[name=confirmation]").fill(NEW_PASSWORD)
            form.get_by_role("button", name=text("حفظ كلمة المرور وإلغاء الجلسات الأخرى", "Save password and revoke other sessions"), exact=True).click()
            expect(page.locator("#global-status")).to_have_text(
                text("تم تغيير كلمة المرور وإلغاء الجلسات الأخرى", "Password changed and your other sessions ended")
            )
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_team_settings_say_they_were_saved_keep_their_place_and_say_why_an_invitation_or_a_colour_is_refused(app, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _signed_in(browser, base, language, "manager@socify.local")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/team")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            # A role's permissions are saved in place: the section stays open with the boxes as left, and says so.
            policy = page.locator("details.team-role-policy").first
            role = policy.get_attribute("data-role")
            policy.locator("summary").click()
            heading = policy.locator("summary").inner_text()
            box = policy.locator("input[type=checkbox]").first
            was = box.is_checked()
            box.set_checked(not was)
            policy.get_by_role("button", name=text("حفظ حدود الدور", "Save role permissions"), exact=True).click()
            label = heading.removeprefix("صلاحيات ").removeprefix("Permissions for ")
            expect(page.locator("#global-status")).to_have_text(text(f"حُفظت صلاحيات {label}", f"{label} permissions saved"))
            expect(policy).to_have_attribute("open", "")
            expect(box).to_be_checked(checked=not was)
            saved = page.evaluate("role => api('/api/team').then(team => team.roles.find(item => item.role === role).permissions)", role)
            assert (box.get_attribute("value") in saved) == (not was), saved
            # The logo: uploading and removing it each say so; after the removal the keyboard is on the upload button.
            identity = page.locator("section.panel").filter(has=page.get_by_role("heading", name=text("هوية التقارير", "Report identity"), exact=True))
            identity.locator("input[type=file]").set_input_files({"name": "logo.png", "mimeType": "image/png", "buffer": _png()})
            expect(page.locator("#global-status")).to_have_text(text("رُفع الشعار", "Logo uploaded"))
            expect(identity.locator("img.branding-logo")).to_be_visible()
            page.once("dialog", lambda dialog: dialog.accept())
            identity.get_by_role("button", name=text("إزالة الشعار", "Remove logo"), exact=True).click()
            expect(page.locator("#global-status")).to_have_text(text("أُزيل الشعار", "Logo removed"))
            expect(identity.get_by_role("button", name=text("رفع الشعار", "Upload logo"), exact=True)).to_be_focused()
            # An accent code typed without "#" is accepted, and shown with it once the box is left.
            code = identity.get_by_label(text("رمز اللون", "Color code"), exact=True)
            code.fill("1f3a8a")
            assert code.evaluate("box => box.checkValidity()")
            code.press("Tab")
            expect(code).to_have_value("#1f3a8a")
            code.fill("1f3a8")
            assert not code.evaluate("box => box.checkValidity()")
            # A refused address is said in the invite form in the reader's language, with the keyboard back in the address.
            invite = page.locator("section.panel").filter(has=page.get_by_role("heading", name=text("دعوة عضو جديد", "Invite a new member"), exact=True))
            invite.locator("input[name=email]").fill("ahmad@")
            invite.locator("input[name=role]").fill(page.evaluate("() => autopsyLabel('analyst')"))
            invite.get_by_role("button", name=text("إنشاء دعوة", "Create invitation"), exact=True).click()
            expect(invite.get_by_role("alert")).to_have_text(text("حدد البريد والدور المسموح", "Choose the email and an allowed role"))
            expect(invite.locator("input[name=email]")).to_be_focused()
            # The member's name is isolated inside the dialog's title.
            members = page.locator("section.panel").filter(has=page.get_by_role("heading", name=text("أعضاء الفريق", "Team members"), exact=True))
            manage = members.get_by_role("button", name=re.compile(rf"^{text('إدارة العضو', 'Manage member')}: "))
            name = manage.first.get_attribute("aria-label").split(": ", 1)[1]
            manage.first.click()
            dialog = page.get_by_role("dialog")
            expect(dialog.locator('h2 bdi[data-user-content="true"]')).to_have_text(name)
            expect(dialog).to_have_attribute("aria-label", f"{text('إدارة', 'Manage')} {name}")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_refused_member_responsibility_is_said_in_its_form_with_the_keyboard_back_on_its_button(app, client, login_as, user_ids, language):
    login_as("soc_manager")
    made = client.post("/api/cases", json={"title": "Owner keeps the case", "assignee": user_ids["analyst"]})
    assert made.status_code == 201, made.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _signed_in(browser, base, language, "manager@socify.local")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + f"/cases/{made.json['id']}")
            section = page.locator("section.panel").filter(
                has=page.get_by_role("heading", name=text("تحديد مسؤولية عضو", "Assign a member responsibility"), exact=True)
            )
            section.locator("summary").click()
            owner = page.evaluate(
                "() => { const member = autopsy.team.members.find((item) => item.role === 'analyst'); return `${member.name} | ${autopsyLabel(member.role)}`; }"
            )
            section.locator("input[name=user_id]").fill(owner)
            section.locator("input[name=responsibility]").fill(page.evaluate("caseResponsibilityLabel('l1')"))
            # The case owner keeps that role until the case is handed over: the refusal is said here, and the keyboard
            # is back on the button that sent it, not dropped to the page by the button's wait.
            save = section.get_by_role("button", name=text("حفظ", "Save"), exact=True)
            save.focus()
            save.press("Enter")
            expect(section.get_by_role("alert")).to_have_text(
                text(
                    "هذا العضو هو مسؤول القضية الحالي؛ أسند القضية إلى عضو آخر أولًا",
                    "This member is the current case owner; assign the case to another member first",
                )
            )
            expect(save).to_be_focused()
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
