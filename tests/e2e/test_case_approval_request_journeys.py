"""Before approval a case offers only what its state allows: after a refusal the analyst asks again with what changed,
and a case not yet approved can be cancelled, after a question that names it."""

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_refused_case_is_requested_again_and_then_cancelled(app, client, login_as, database, language):
    # Approval is required before the case is opened, so its request waits for a manager.
    app.config.update(REQUIRE_CASE_APPROVAL=True)
    login_as("analyst")
    opened = client.post(
        "/api/cases", json={"title": "Internal incident review", "reason": "alert_review", "objective": "Establish impact from retained evidence"}
    )
    assert opened.status_code == 201, opened.json
    case_id = opened.json["id"]
    login_as("soc_manager")
    refused = client.post(f"/api/cases/{case_id}/approval", json={"decision": "rejected", "version": 1, "reason": "Scope is unclear"})
    assert refused.status_code == 200, refused.json
    reference = database.execute("SELECT reference FROM incident_cases WHERE id = ?", (case_id,)).fetchone()[0]
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    def review_state():
        return database.execute("SELECT state FROM case_approvals WHERE case_id = ?", (case_id,)).fetchone()[0]

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/login")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + f"/cases/{case_id}")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            again = page.get_by_role("form", name=text("إعادة طلب الاعتماد", "Request approval again"))
            cancel = page.get_by_role("form", name=text("إلغاء القضية", "Cancel case"))
            expect(again).to_be_visible()
            expect(cancel).to_be_visible()
            assert_accessible(page)
            again.locator("textarea[name=request_reason]").fill("The affected hosts are now listed in the case")
            again.get_by_role("button", name=text("طلب الاعتماد مرة أخرى", "Request approval again"), exact=True).click()
            expect(page.locator("#global-status")).to_contain_text(text("أُعيد طلب الاعتماد إلى المديرين", "The approval request is back with the managers"))
            assert review_state() == "pending"
            # Waiting for a decision again, the case offers no second request, only cancellation.
            expect(page.get_by_role("form", name=text("إعادة طلب الاعتماد", "Request approval again"))).to_have_count(0)
            cancel = page.get_by_role("form", name=text("إلغاء القضية", "Cancel case"))
            cancel.locator("textarea[name=cancel_reason]").fill("Raised in error by the scanner")
            asked = []
            page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.dismiss()))
            cancel.get_by_role("button", name=text("إلغاء القضية", "Cancel case"), exact=True).click()
            wait_until(lambda: asked, 15, pause=playwright_pause(page), message="cancelling did not ask first")
            assert reference in asked[0], asked
            assert database.execute("SELECT status FROM incident_cases WHERE id = ?", (case_id,)).fetchone()[0] != "cancelled"
            page.once("dialog", lambda dialog: dialog.accept())
            cancel.get_by_role("button", name=text("إلغاء القضية", "Cancel case"), exact=True).click()
            expect(page.locator("[data-case-cancelled]")).to_have_text(text("أُلغيت هذه القضية قبل اعتمادها", "This case was canceled before it was approved"))
            assert database.execute("SELECT status FROM incident_cases WHERE id = ?", (case_id,)).fetchone()[0] == "cancelled"
            expect(page.get_by_role("form", name=text("إلغاء القضية", "Cancel case"))).to_have_count(0)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
