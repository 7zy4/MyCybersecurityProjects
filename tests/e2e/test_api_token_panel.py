"""A manager creates an API token on the Integrations page, sees it once, uses it, and revokes it; a list that fails to
reload after a token is created is said on the page."""

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_manager_creates_uses_and_revokes_a_token(app, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login")
            page.locator("#email").fill("manager@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.locator("#primary-nav").get_by_role("link", name=text("التكاملات", "Integrations"), exact=True).click()
            page.wait_for_url("**/integrations")
            team = page.locator("#primary-nav").get_by_role("link", name=text("الفريق", "Team"), exact=True)
            tokens = page.locator("section.panel").filter(has=page.get_by_role("heading", name=text("رموز API", "API tokens"), exact=True))
            expect(tokens).to_contain_text(text("لا توجد رموز API", "No API tokens"))
            tokens.get_by_role("button", name=text("إنشاء رمز", "Create token"), exact=True).click()
            dialog = page.get_by_role("dialog")
            dialog.get_by_label(text("اسم الرمز", "Token name"), exact=True).fill("SIEM read access")
            scope = dialog.get_by_label(text("قراءة القضايا", "Read cases"), exact=True)
            box, caption = scope.bounding_box(), scope.locator("xpath=..").locator("span").bounding_box()
            # The box sits on the same line as its label, not above or below it.
            assert abs((box["y"] + box["height"] / 2) - (caption["y"] + caption["height"] / 2)) < 4
            scope.check()
            assert_accessible(page)
            dialog.get_by_role("button", name=text("إنشاء رمز", "Create token"), exact=True).click()
            # Issuing a token is confirmed with the manager's own password, in a dialog of its own.
            step_up = page.locator("dialog").filter(has=page.locator("input[name=current_password]"))
            step_up.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
            step_up.get_by_role("button", name=text("تأكيد", "Confirm"), exact=True).click()
            dialog = page.get_by_role("dialog")
            value = dialog.locator("[data-api-token]").input_value()
            assert value.startswith("socify_pat_")
            assert_accessible(page)
            dialog.get_by_role("button", name=text("إغلاق", "Close"), exact=True).click()
            # The dialog leaves the page on its close event; only then is the token gone from the document.
            expect(page.get_by_role("dialog")).to_have_count(0)
            expect(tokens.locator("tbody tr")).to_have_count(1)
            assert value not in page.content()
            used = page.request.get(base + "/api/cases", headers={"Authorization": f"Bearer {value}"})
            assert used.status == 200
            for width in (390, 1440):
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert_accessible(page)
            # The revoke button and its question name the token; after the list is redrawn the keyboard is still in the
            # panel (its heading, since the button left with the change), not back at the top of the page.
            asked = []
            page.once("dialog", lambda prompt: (asked.append(prompt.message), prompt.accept()))
            tokens.get_by_role("button", name=f"{text('إلغاء الرمز', 'Revoke token')}: SIEM read access", exact=True).click()
            expect(tokens.locator("tbody tr")).to_contain_text(text("ملغى", "Revoked"))
            assert asked and "SIEM read access" in asked[0], asked
            assert tokens.evaluate("panel => panel.contains(document.activeElement)")
            assert page.request.get(base + "/api/cases", headers={"Authorization": f"Bearer {value}"}).status == 401
            team.click()
            page.wait_for_url("**/team")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            expect(page.get_by_role("heading", name=text("رموز API", "API tokens"), exact=True)).to_have_count(0)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_token_list_that_fails_to_reload_after_creation_is_said_on_the_page(app, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login")
            page.locator("#email").fill("manager@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + "/integrations")
            tokens = page.locator("section.panel").filter(has=page.get_by_role("heading", name=text("رموز API", "API tokens"), exact=True))
            tokens.get_by_role("button", name=text("إنشاء رمز", "Create token"), exact=True).click()
            dialog = page.get_by_role("dialog")
            dialog.get_by_label(text("اسم الرمز", "Token name"), exact=True).fill("SIEM read access")
            dialog.get_by_label(text("قراءة القضايا", "Read cases"), exact=True).check()
            # The token is issued; the list read right after it is cut off on its way back.
            page.route("**/api/tokens", lambda route: route.abort("connectionreset") if route.request.method == "GET" else route.continue_())
            dialog.get_by_role("button", name=text("إنشاء رمز", "Create token"), exact=True).click()
            step_up = page.locator("dialog").filter(has=page.locator("input[name=current_password]"))
            step_up.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
            step_up.get_by_role("button", name=text("تأكيد", "Confirm"), exact=True).click()
            shown = page.get_by_role("dialog")
            assert shown.locator("[data-api-token]").input_value().startswith("socify_pat_")
            shown.get_by_role("button", name=text("إغلاق", "Close"), exact=True).click()
            expect(page.get_by_role("dialog")).to_have_count(0)
            # Said on the page once the token's dialog is closed, not in the form whose dialog had already gone.
            expect(page.locator("#global-alert")).to_have_text(text("تعذر الاتصال. أعد المحاولة.", "Unable to connect. Try again."))
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
