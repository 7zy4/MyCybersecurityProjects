"""The reports tab reads its versions together, names each version's actions with that version, and a status change
redrawn by the poll keeps the next report's type, language and the keyboard where the person left them. A retry the
server holds back is said beside its button, and the manager decides a quick report only once it is escalated."""

import json

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import STATE_TIMEOUT, launch_browser, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_report_versions_load_together_and_a_status_change_keeps_the_next_choices(app, autopsy_case, client, login_as, database, language):
    # Two versions waiting for the report service, asked for by two people (each has their own queue limit).
    for person in ("analyst", "soc_manager"):
        login_as(person)
        version = client.get(f"/api/cases/{autopsy_case}").json["version"]
        requested = client.post(f"/api/cases/{autopsy_case}/reports", json={"version": version, "profile": "metadata_only_v1"})
        assert requested.status_code == 202, requested.json
    first_job = database.execute("SELECT id FROM autopsy_jobs WHERE case_id = ? AND kind = 'report' ORDER BY id LIMIT 1", (autopsy_case,)).fetchone()[0]
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    held, gate = [], {"open": False}

    def hold(route):
        # The first reads are held until both are in flight: a tab that asked for one report after another would ask for
        # the second only after the first answered, so the second never arrives while the first is held.
        if gate["open"] or route.request.method != "GET":
            route.continue_()
        else:
            held.append(route)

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
            page.route(f"**/api/cases/{autopsy_case}/reports/*", hold)
            page.goto(base + f"/cases/{autopsy_case}?tab=reports")
            wait_until(lambda: len(held) >= 2, STATE_TIMEOUT / 1000, pause=playwright_pause(page), message="the two report reads did not start together")
            assert len(held) == 2, f"report reads in flight together: {len(held)}"
            gate["open"] = True
            for route in held:
                route.continue_()
            # Each version's actions say which version they act on.
            cancel = text("إلغاء المعالجة", "Cancel processing")
            for revision in (1, 2):
                expect(page.get_by_role("button", name=f"{cancel}: {text('تقرير', 'Report')} {revision}", exact=True)).to_be_visible()
            # The person picks the next report's type and language; a status change redraws the tab under them.
            template = page.locator("select[name=template]")
            report_language = page.locator("select[name=language]")
            template.select_option("executive_brief")
            report_language.select_option("en" if language == "ar" else "ar")
            report_language.focus()
            login_as("soc_manager")
            assert client.post(f"/api/cases/{autopsy_case}/jobs/{first_job}/cancel", json={}).status_code == 200
            retry = page.get_by_role("button", name=f"{text('إعادة المحاولة', 'Retry')}: {text('تقرير', 'Report')} 1", exact=True)
            expect(retry).to_be_visible(timeout=20000)
            expect(page.locator("select[name=template]")).to_have_value("executive_brief")
            expect(page.locator("select[name=language]")).to_have_value("en" if language == "ar" else "ar")
            expect(page.locator("select[name=language]")).to_be_focused()
            # The author already has as many reports being prepared as allowed: the manager's retry is held back, and
            # the reason is said beside the button, which keeps the keyboard.
            held = "لدى صاحب التقرير تقارير قيد الإعداد بالحد المسموح؛ انتظر انتهاء أحدها ثم أعد المحاولة"
            page.route(
                f"**/api/cases/{autopsy_case}/jobs/{first_job}/retry",
                lambda route: route.fulfill(
                    status=429, content_type="application/json", body=json.dumps({"error": {"code": "REPORT_JOBS_PER_PERSON", "message": held}})
                ),
            )
            retry.focus()
            retry.press("Enter")
            beside = retry.locator("xpath=following-sibling::p[@role='alert']")
            expect(beside).to_have_text(
                text(held, "The report's author already has as many reports being prepared as allowed; wait for one to finish, then try again")
            )
            expect(retry).to_be_focused()
            expect(page.locator("#global-alert")).to_be_empty()
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_manager_decides_only_an_escalated_quick_report_and_a_refusal_is_said_in_the_decision_form(app, autopsy_case, client, login_as, language):
    from socify.quick_reports import QUICK_REPORT_QUESTIONS

    answers = {question["id"]: question["options"][0]["value"] for question in QUICK_REPORT_QUESTIONS}
    # The analyst saved the quick report without escalating it: a draft takes no manager decision.
    assert client.put(f"/api/cases/{autopsy_case}/quick-report", json={"answers": answers}).status_code == 200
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
            page.goto(base + f"/cases/{autopsy_case}?tab=reports")
            decisions = page.locator("section.panel").filter(
                has=page.get_by_role("heading", name=text("قرارات التحقيق", "Investigation decisions"), exact=True)
            )
            expect(decisions).to_be_visible()
            expect(decisions.locator("select[name=decision]")).to_have_count(0)
            # Escalated, the report takes the decision; one refused all the same is said in the decision form, beside its
            # button, which keeps the keyboard.
            # The test client sends no CSRF token: the check is off for its one request and back on for the browser.
            login_as("analyst")
            app.config.update(WTF_CSRF_ENABLED=False)
            assert client.post(f"/api/cases/{autopsy_case}/quick-report/escalate", json={"answers": answers}).status_code == 200
            app.config.update(WTF_CSRF_ENABLED=True)
            page.reload()
            submit = decisions.get_by_role("button", name=text("اعتماد قرار المدير", "Submit manager decision"), exact=True)
            expect(submit).to_be_visible()
            refusal = {"error": {"code": "QUICK_REPORT_NOT_ESCALATED", "message": "لم يُصعَّد التقرير السريع بعد"}}
            page.route(
                f"**/api/cases/{autopsy_case}/quick-report/acknowledge",
                lambda route: route.fulfill(status=409, content_type="application/json", body=json.dumps(refusal, ensure_ascii=False)),
            )
            submit.focus()
            submit.press("Enter")
            form = decisions.locator("form").filter(has=page.locator("select[name=decision]"))
            expect(form.get_by_role("alert")).to_have_text(text("لم يُصعَّد التقرير السريع بعد", "The quick report has not been escalated yet"))
            expect(submit).to_be_focused()
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
