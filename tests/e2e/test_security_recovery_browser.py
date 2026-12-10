"""Exercise the full recovery-code journey through the account interface."""

from urllib.parse import urlsplit

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from socify.security import totp_code
from tests.e2e.browser_helpers import account_menu, assert_accessible
from tests.e2e.test_review_workflow import review_session

# Issuing ten recovery codes, or finding which one was typed, runs bcrypt up to ten times (socify.recovery_codes): about
# two seconds on an idle machine and many times that while the whole suite runs in parallel. Those requests are awaited
# by their own answer, for this long, before the page is checked; the page itself is checked exactly as before.
HASHING_TIMEOUT = 120_000


def _answered(journey, path, label, within):
    """Activate the button and wait for the answer to the request it sends to ``path``; returns that answer."""
    journey.steps.append({"action": "activate", "label": label})
    with journey.page.expect_response(
        lambda response: urlsplit(response.url).path == path and response.request.method != "GET", timeout=HASHING_TIMEOUT
    ) as answer:
        within.get_by_role("button", name=journey.text(label), exact=True).click()
    journey.settle()
    return answer.value


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_new_recovery_code_works_for_login_and_account_reverification(app, language):
    with review_session(app, language, "security-recovery-code", create_case=False) as (j, _manager, result):
        j.page.goto(j.base + "/profile")
        j.settle()
        if j.page.locator("html").get_attribute("lang") != language:
            account_menu(j.page).locator("[data-language-toggle]").click()
            j.settle()
        start = j.page.get_by_role("button", name=j.text("بدء إعداد MFA"), exact=True).locator("..")
        start.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
        j.click("button", "بدء إعداد MFA", start)
        dialog = j.page.locator("dialog[open]")
        secret = dialog.get_by_role("textbox", name=j.text("مفتاح إعداد المصادقة"), exact=True).input_value()
        dialog.locator("input[name=code]").fill(totp_code(secret))
        assert _answered(j, "/api/auth/mfa/verify", "تأكيد وتفعيل المصادقة", dialog).ok
        codes = j.page.locator("dialog[open] textarea").input_value().splitlines()
        assert len(codes) == 10 and all(len(code) == 32 for code in codes)
        j.page.keyboard.press("Escape")
        j.settle()
        j.page.locator(".account-menu > summary").click()
        j.click("button", "خروج", j.page.locator(".account-menu"))
        j.page.wait_for_url("**/login*")
        j.page.locator("input[name=email]").fill("analyst@socify.local")
        j.page.locator("input[name=password]").fill(DEMO_LOGIN_VALUE)
        j.page.locator(".auth-mfa > summary").click()
        j.page.locator("input[name=mfa_code]").fill(codes[0])
        expect(j.page.locator("input[name=mfa_code]")).to_have_value(codes[0])
        j.page.locator("button[type=submit]").click()
        j.page.wait_for_url("**/cases", timeout=HASHING_TIMEOUT)
        j.page.goto(j.base + "/profile")
        j.settle()
        disable = j.page.get_by_role("button", name=j.text("إلغاء MFA بعد التحقق"), exact=True).locator("..")
        disable.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
        disable.locator("input[name=code]").fill(codes[0])
        assert not _answered(j, "/api/auth/mfa", "إلغاء MFA بعد التحقق", disable).ok
        # The refusal is an error, announced at once beside the form it belongs to.
        expect(disable.get_by_role("alert")).to_be_visible()
        expect(disable.get_by_role("alert")).not_to_be_empty()
        assert j.page.evaluate("async () => (await api('/api/auth/mfa/status')).enabled")
        disable.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
        disable.locator("input[name=code]").fill(codes[1])
        expect(disable.locator("input[name=code]")).to_have_value(codes[1])
        assert _answered(j, "/api/auth/mfa", "إلغاء MFA بعد التحقق", disable).ok
        expect(j.page.get_by_role("button", name=j.text("بدء إعداد MFA"), exact=True)).to_be_visible()
        assert not j.page.evaluate("async () => (await api('/api/auth/mfa/status')).enabled")
        for width in (390, 1440):
            j.page.set_viewport_size({"width": width, "height": 1000})
            assert j.page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert_accessible(j.page)
        result["kind"] = "security acceptance journey on isolated synthetic account"
        result["outcomes"] = [
            "enrolled through UI",
            "128-bit recovery code accepted at login",
            "used code rejected",
            "unused code accepted for account verification",
        ]
