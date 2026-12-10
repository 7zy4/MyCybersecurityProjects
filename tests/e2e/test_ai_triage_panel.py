"""An analyst runs AI triage on an incoming alert, reads the cited result, accepts it, and the manager sees it counted."""

import hashlib
import hmac
import json
import time

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from socify import ai_triage
from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until


def _deliver(login_as, client):
    login_as("soc_manager")
    created = client.post("/api/intake/integrations", json={"kind": "generic", "name": "Lab SIEM", "auth_mode": "hmac"}).json
    body = json.dumps(
        {
            "alerts": [
                {
                    "id": "ui-1",
                    "title": "Brute force against VPN",
                    "severity": "high",
                    "time": "2026-11-20T07:00:00Z",
                    "entities": {"ips": ["198.51.100.8"]},
                    "mitre": ["T1110"],
                }
            ]
        }
    ).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(created["hmac_secret"].encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert (
        client.post(created["item"]["endpoint"], data=body, headers={"X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}"}).status_code
        == 202
    )


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_analyst_runs_reads_and_accepts_ai_triage(app, client, login_as, language):
    _deliver(login_as, client)
    app.config.update(WTF_CSRF_ENABLED=True, AI_PROVIDER="offline")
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
            page.goto(base + "/monitoring?channel=intake")
            page.locator("tbody tr[data-intake-row] .alert-name").first.click()
            # The panel and its buttons are named with the alert they act on.
            assistant = page.get_by_role("region", name=f"{text('الفرز الذكي', 'AI triage')}: Brute force against VPN", exact=True)
            expect(assistant).to_have_class("ai-panel")
            assistant.get_by_role("button", name=f"{text('تشغيل الفرز الذكي', 'Run AI triage')}: Brute force against VPN", exact=True).click()
            # One status line stays in the panel: it says the run is under way, then that it finished, with the verdict.
            status = assistant.get_by_role("status")
            expect(status).to_have_text(text("جارٍ التحليل…", "Analyzing…"))
            # The button that started the run is gone: the keyboard stays in the panel instead of falling to the page.
            assert assistant.evaluate("panel => panel.contains(document.activeElement)")
            with app.app_context():
                wait_until(lambda: ai_triage.run_once("e2e-worker") is not None, 10, pause=playwright_pause(page), message="the triage run was not queued")
            expect(assistant.locator(".ai-verdict")).to_be_visible(timeout=20000)
            expect(status).to_contain_text(text("اكتمل الفرز الذكي: ", "AI triage complete: "))
            # A citation is a link to its entry in the cited evidence: following it opens the list and focuses the entry.
            citation = assistant.locator("a.ai-citation").first
            expect(citation).to_be_visible()
            cited = citation.inner_text()
            citation.click()
            expect(assistant.locator(".ai-evidence")).to_have_attribute("open", "")
            expect(assistant.locator(".ai-evidence dt:focus")).to_contain_text(cited)
            expect(assistant.locator(".ai-evidence dd").first).not_to_be_empty()
            for width in (390, 1440):
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert_accessible(page)
            page.set_viewport_size({"width": 1440, "height": 1000})
            # The result's own buttons say they act on the result, beside the alert's own "Dismiss".
            for label in (text("تعديل النتيجة", "Edit result"), text("استبعاد النتيجة", "Dismiss result")):
                expect(assistant.get_by_role("button", name=f"{label}: Brute force against VPN", exact=True)).to_be_visible()
            assert assistant.get_by_role("button", name=text("استبعاد", "Dismiss"), exact=True).count() == 0
            assistant.get_by_role("button", name=f"{text('اعتماد النتيجة', 'Accept result')}: Brute force against VPN", exact=True).click()
            expect(assistant.locator("p.ai-decision")).to_contain_text(text("اعتُمد", "Accepted"))
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_result_without_a_summary_is_corrected_in_both_languages(app, client, login_as, database, language):
    """Correcting only the verdict of a run without a summary is accepted, both languages are edited together, and only
    the text that changed is sent."""
    _deliver(login_as, client)
    app.config.update(AI_PROVIDER="offline")
    login_as("analyst")
    alert_id = client.get("/api/intake/alerts").json["items"][0]["id"]
    assert client.post(f"/api/intake/alerts/{alert_id}/ai-triage").status_code == 202
    with app.app_context():
        assert ai_triage.run_once("e2e-worker") is not None
    database.execute("UPDATE ai_triage_runs SET result = json_set(result, '$.summary', json('null'))")
    database.commit()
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
            page.goto(base + "/monitoring?channel=intake")
            page.locator("tbody tr[data-intake-row] .alert-name").first.click()
            assistant = page.locator(".intake-detail .ai-panel")
            assistant.get_by_role("button", name=f"{text('تعديل النتيجة', 'Edit result')}: Brute force against VPN", exact=True).click()
            verdict = assistant.locator("select[name=verdict]")
            expect(verdict).to_be_focused()
            arabic, english = assistant.locator("textarea[name=summary_ar]"), assistant.locator("textarea[name=summary_en]")
            expect(arabic).to_have_value("")
            expect(english).to_have_value("")
            expect(arabic).to_have_attribute("dir", "rtl")
            expect(english).to_have_attribute("dir", "ltr")
            assert_accessible(page)
            verdict.select_option("false_positive")
            english.fill("Scheduled scanner traffic")
            with page.expect_request(lambda request: request.url.endswith("/decision") and request.method == "POST") as sent:
                assistant.get_by_role("button", name=text("اعتماد بعد التعديل", "Accept with edits"), exact=True).click()
            body = sent.value.post_data_json
            assert body["verdict"] == "false_positive" and body["summary_en"] == "Scheduled scanner traffic" and "summary_ar" not in body, body
            expect(assistant.locator("p.ai-decision")).to_contain_text(text("اعتُمد بعد التعديل", "Accepted with edits"))
            assert assistant.evaluate("panel => panel.contains(document.activeElement)")
            stored = json.loads(database.execute("SELECT result FROM ai_triage_runs").fetchone()[0])
            assert stored["verdict"] == "false_positive" and stored["summary"]["en"] == "Scheduled scanner traffic" and stored["summary"]["ar"] == ""
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_run_the_queue_gave_up_on_reads_as_a_sentence(app, client, login_as, database, language):
    """The failures the queue records itself (not the provider) read as sentences, never as their codes."""
    _deliver(login_as, client)
    app.config.update(AI_PROVIDER="offline")
    login_as("analyst")
    alert_id = client.get("/api/intake/alerts").json["items"][0]["id"]
    assert client.post(f"/api/intake/alerts/{alert_id}/ai-triage").status_code == 202
    database.execute("UPDATE ai_triage_runs SET state = 'failed', error_code = 'AI_RUN_ATTEMPTS_EXHAUSTED', completed_at = '2026-11-02T09:00:00Z'")
    database.commit()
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
            page.goto(base + "/monitoring?channel=intake")
            page.locator("tbody tr[data-intake-row] .alert-name").first.click()
            assistant = page.locator(".intake-detail .ai-panel")
            expect(assistant.locator("p.notice")).to_contain_text(
                text("تعذر إكمال الفرز بعد عدة محاولات", "Triage could not be completed after several attempts")
            )
            expect(assistant).not_to_contain_text("AI_RUN_ATTEMPTS_EXHAUSTED")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
