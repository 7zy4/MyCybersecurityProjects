"""A manager switches an alert integration off and on, replaces its signing secret (shown once) and retires it after a
warning, from the Integrations page, with each control named for its integration and focus kept on its row; a list
that fails to reload after an integration is created is said on the page."""

import hashlib
import hmac
import json
import re
import time
import urllib.error
import urllib.request

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until


def _deliver(base, endpoint, secret):
    """POST one signed alert as an outside sender; return the status and, for a refusal, its error code."""
    body = json.dumps({"alerts": [{"id": f"probe-{time.time_ns()}", "title": "Probe", "severity": "low", "time": "2026-11-20T07:00:00Z"}]}).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    request = urllib.request.Request(  # noqa: S310 -- bound to the test's local HTTP server
        base + endpoint,
        data=body,
        headers={"Content-Type": "application/json", "X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
            return response.status, None
    except urllib.error.HTTPError as error:
        with error:
            return error.code, json.loads(error.read())["error"]["code"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_integration_is_switched_rotated_and_retired_from_its_row(app, client, login_as, language):
    login_as("soc_manager")
    created = client.post("/api/intake/integrations", json={"kind": "generic", "name": "Lab SIEM", "auth_mode": "hmac"}).json
    endpoint, first_secret = created["item"]["endpoint"], created["hmac_secret"]
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    def named(ar, en):
        return f"{text(ar, en)}: Lab SIEM"

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            assert _deliver(base, endpoint, first_secret) == (202, None)
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/login")
            page.locator("#email").fill("manager@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + "/integrations")
            row = page.locator("tr").filter(has_text="Lab SIEM")
            state = row.locator("[data-integration-state]")
            expect(state).to_have_text(text("يعمل", "On"))
            # Switching off reads "Turn off"; the redrawn row keeps focus on the same toggle, now "Turn on".
            row.get_by_role("button", name=named("إيقاف", "Turn off"), exact=True).click()
            expect(state).to_have_text(text("موقوف", "Off"))
            expect(row.get_by_role("button", name=named("تشغيل", "Turn on"), exact=True)).to_be_focused()
            row.get_by_role("button", name=named("تشغيل", "Turn on"), exact=True).click()
            expect(state).to_have_text(text("يعمل", "On"))
            # Replacing the secret asks first, naming the integration, then shows the new secret once.
            asked = []
            page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.accept()))
            row.get_by_role("button", name=named("تجديد سر التوقيع", "Rotate signing secret"), exact=True).click()
            dialog = page.get_by_role("dialog")
            secret_field = dialog.locator("[data-intake-secret]")
            expect(secret_field).to_be_visible()
            new_secret = secret_field.input_value()
            assert asked and "Lab SIEM" in asked[0], asked
            assert new_secret and new_secret != first_secret
            assert_accessible(page)
            dialog.get_by_role("button", name=text("إغلاق", "Close"), exact=True).click()
            assert new_secret not in page.locator("body").inner_text()
            assert _deliver(base, endpoint, first_secret) == (401, "INTAKE_AUTHENTICATION_FAILED")
            assert _deliver(base, endpoint, new_secret) == (202, None)
            # Retiring warns that it cannot be undone; declining keeps the integration.
            asked.clear()
            page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.dismiss()))
            retire = row.get_by_role("button", name=named("إنهاء التكامل", "Retire integration"), exact=True)
            retire.click()
            wait_until(lambda: asked, 15, pause=playwright_pause(page), message="retiring did not warn first")
            assert "Lab SIEM" in asked[0] and re.search(text("لا يمكن التراجع", "cannot be undone"), asked[0]), asked
            expect(state).to_have_text(text("يعمل", "On"))
            page.once("dialog", lambda dialog: dialog.accept())
            retire.click()
            expect(row).to_contain_text(text("أُنهي", "Retired"))
            expect(row.get_by_role("button")).to_have_count(0)
            # A retired integration is as unknown to an outside sender as one that never existed: the same refusal as a
            # wrong signature, nothing that says it is there.
            assert _deliver(base, endpoint, new_secret) == (401, "INTAKE_AUTHENTICATION_FAILED")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_integration_list_that_fails_to_reload_after_creation_is_said_on_the_page(app, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/login")
            page.locator("#email").fill("manager@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + "/integrations")
            page.get_by_role("button", name=text("إضافة تكامل", "Add integration"), exact=True).click()
            dialog = page.get_by_role("dialog")
            dialog.get_by_label(text("الاسم", "Name"), exact=True).fill("Lab SIEM")
            # The integration is created; the list read right after it is cut off on its way back.
            page.route(
                "**/api/intake/integrations",
                lambda route: route.abort("connectionreset") if route.request.method == "GET" else route.continue_(),
            )
            dialog.get_by_role("button", name=text("إضافة التكامل", "Add integration"), exact=True).click()
            shown = page.get_by_role("dialog")
            expect(shown.locator("[data-intake-secret]")).to_be_visible()
            shown.get_by_role("button", name=text("إغلاق", "Close"), exact=True).click()
            expect(page.get_by_role("dialog")).to_have_count(0)
            # Said on the page once the secret's dialog is closed, not in the form whose dialog had already gone.
            expect(page.locator("#global-alert")).to_have_text(text("تعذر الاتصال. أعد المحاولة.", "Unable to connect. Try again."))
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
