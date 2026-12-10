"""An analyst sees a new assignment under the bell, opens it to reach the case, and the count clears. A recovery code
used on the account is said by what it was used for."""

import re
from urllib.parse import urlsplit

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from socify.db import transaction
from socify.notifications import notify
from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_assignment_reaches_the_bell_and_opens_the_case(app, client, login_as, user_ids, language):
    login_as("soc_manager")
    made = client.post(
        "/api/cases", json={"title": "VPN brute force", "reason": "alert_review", "objective": "Contain and scope", "assignee": user_ids["analyst"]}
    )
    assert made.status_code == 201, made.json
    case = made.json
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
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            bell = page.locator(".sidebar .notification-bell")
            expect(bell.locator(".notification-count")).to_have_text("1")
            expect(bell).to_have_attribute("aria-label", text("الإشعارات، 1 غير مقروءة", "Notifications, 1 unread"))
            bell.click()
            panel = page.get_by_role("region", name=text("الإشعارات", "Notifications"))
            item = panel.get_by_role("link").first
            expect(item).to_contain_text(case["reference"])
            expect(item).to_contain_text("VPN brute force")
            # Unread is said, not only drawn in bold with a dot.
            expect(item).to_have_accessible_name(re.compile(rf"^{text('غير مقروء', 'Unread')}: "))
            assert_accessible(page)
            page.keyboard.press("Escape")
            expect(panel).to_have_count(0)
            expect(bell).to_be_focused()
            for width in (390, 1440):
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size({"width": 1440, "height": 1000})
            # Ctrl or Cmd click opens the case in a new tab, as for any link; this page stays, and the item is marked read.
            bell.click()
            with page.context.expect_page() as opened:
                panel.get_by_role("link").first.click(modifiers=["ControlOrMeta"])
            opened.value.close()
            assert urlsplit(page.url).path == "/cases", page.url
            wait_until(lambda: page.evaluate("api('/api/notifications')")["unread"] == 0, 10, pause=playwright_pause(page))
            page.keyboard.press("Escape")
            bell.click()
            panel.get_by_role("link").first.click()
            page.wait_for_url(f"**/cases/{case['id']}")
            expect(page.locator(".sidebar .notification-count")).to_be_hidden()
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_used_recovery_code_is_said_by_what_it_was_used_for_and_opens_the_profile(app, user_ids, language):
    with app.app_context(), transaction():
        notify([user_ids["analyst"]], "recovery_code_used", workspace=1, detail={"purpose": "sign_in", "remaining": "7"})
        notify([user_ids["analyst"]], "recovery_code_used", workspace=1, detail={"purpose": "mfa_removal"})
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
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.locator(".sidebar .notification-bell").click()
            panel = page.get_by_role("region", name=text("الإشعارات", "Notifications"))
            texts = panel.locator(".notification-text")
            expect(texts).to_have_count(2)
            expect(texts.filter(has_text=text("للدخول", "sign in"))).to_have_text(
                text("استُخدم رمز استرداد للدخول إلى حسابك؛ بقي 7", "A recovery code was used to sign in to your account; 7 left")
            )
            expect(texts.filter(has_text=text("لإلغاء", "remove MFA"))).to_have_text(
                text("استُخدم رمز استرداد لإلغاء المصادقة متعددة العوامل في حسابك", "A recovery code was used to remove MFA from your account")
            )
            panel.get_by_role("link").first.click()
            page.wait_for_url("**/profile")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
