"""Lists that show only part of what exists say so: the alert pager is a landmark with its own name, the case
choosers say how many cases match beyond the newest hundred they list, and the batch chooser says the same of a case's
imports."""

import json

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import launch_browser, serve_app, shared_playwright
from tests.e2e.test_intake_triage import _receive


def _patched_total(total):
    """Answer with the server's own response, reporting more matches than it returned."""

    def handle(route):
        response = route.fetch()
        body = response.json()
        body["total"] = total
        route.fulfill(response=response, body=json.dumps(body))

    return handle


def _patched_more(total):
    """Answer with the server's own response, as a first page with more pages after it."""

    def handle(route):
        response = route.fetch()
        body = response.json()
        body["total"] = total
        body["has_more"] = True
        route.fulfill(response=response, body=json.dumps(body))

    return handle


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
def test_the_alert_pager_and_the_case_chooser_say_what_is_left_out(app, client, login_as, language):
    _receive(app, login_as, client)
    login_as("analyst")
    for title in ("Mail gateway review", "Endpoint review"):
        assert (
            client.post("/api/cases", json={"title": title, "reason": "alert_review", "objective": "Establish impact from retained evidence"}).status_code
            == 201
        )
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
            page.route("**/api/intake/alerts?*", _patched_total(240))
            page.route("**/api/cases?page=1&page_size=100*", _patched_total(150))
            page.goto(base + "/monitoring?channel=intake")
            # The pager's name is its own, not the table's: two landmarks never share one name.
            pager = page.get_by_role("navigation", name=text("صفحات جدول التنبيهات", "Alerts table pages"), exact=True)
            expect(pager).to_be_visible()
            expect(page.get_by_role("navigation", name=text("جدول التنبيهات", "Alerts table"), exact=True)).to_have_count(0)
            surface = page.locator(".intake-view")
            surface.get_by_role("button", name=text("تفاصيل التنبيه Brute force against VPN", "Alert details Brute force against VPN"), exact=True).click()
            detail = surface.locator(".intake-detail")
            detail.get_by_role("button", name=f"{text('ربط بقضية', 'Link to case')}: Brute force against VPN", exact=True).click()
            # Only the newest hundred cases are listed: the chooser says how many match and how to find the rest.
            note = detail.locator("form.inline-action [role=status]")
            expect(note).to_contain_text("150")
            expect(note).to_contain_text(text("ابحث بالمرجع أو العنوان", "reference or title"))
            # A search that finds no open case says so, instead of leaving the chooser unchanged and silent.
            detail.locator("input[name=case_q]").fill("no-such-reference")
            detail.locator("input[name=case_q]").press("Enter")
            expect(note).to_have_text(
                text("لا توجد قضية مفتوحة تطابق البحث؛ جرّب مرجعًا أو عنوانًا آخر.", "No open case matches the search; try another reference or title.")
            )
            expect(detail.locator("select[name=case_id] option")).to_have_count(1)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_team_case_and_batch_choosers_say_when_older_entries_are_not_listed(app, client, login_as, language):
    login_as("soc_manager")
    made = client.post("/api/cases", json={"title": "Batch source case", "reason": "alert_review", "objective": "Establish impact from retained evidence"})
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
            page.route("**/api/cases?page_size=100", _patched_total(150))
            page.route("**/api/cases/*/imports?page_size=100", _patched_more(130))
            page.goto(base + "/team")
            expect(page.locator("[data-case-list-truncated]")).to_contain_text("150")
            # The batch chooser lists the chosen case's newest hundred imports and says how many the case has.
            chooser = page.locator("input[name=case_id]")
            chooser.fill(f"{made.json['reference']} | Batch source case")
            chooser.dispatch_event("change")
            truncated = page.locator("[data-batch-list-truncated]")
            expect(truncated).to_contain_text("130")
            expect(truncated).to_contain_text(text("دفعة استيراد", "import batches"))
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
