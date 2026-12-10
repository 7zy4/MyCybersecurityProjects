"""The team's own text keeps its own direction inside the other language's layout: an English case title in the Arabic
case list and an Arabic one in the English list, and likewise a playbook written in one language only, an imported
file's name, and the titles and sources of its logs."""

import json

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import launch_browser, serve_app, shared_playwright


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_titles_and_names_keep_their_own_direction(app, client, login_as, language):
    login_as("analyst")
    english_title, arabic_title = "Phishing at HQ?", "تصيد في المقر؟"
    for title in (english_title, arabic_title):
        assert (
            client.post("/api/cases", json={"title": title, "reason": "alert_review", "objective": "Establish impact from retained evidence"}).status_code
            == 201
        )
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/login")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            # Each title takes the direction of its first letter, so the question mark stays at its own end.
            for title, direction in ((english_title, "ltr"), (arabic_title, "rtl")):
                link = page.locator("a.case-link").filter(has_text=title).first
                expect(link).to_have_attribute("dir", "auto")
                assert link.evaluate("(element, direction) => element.matches(`:dir(${direction})`)", direction)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_playbook_written_in_one_language_keeps_its_direction(app, client, login_as, language):
    login_as("soc_manager")
    # A playbook written only in Arabic is shown as written in the English interface, and an English one in the Arabic.
    arabic, english = ("احتواء البريد؟", "سحب الرسالة؟"), ("Mail containment?", "Pull the message?")
    for name, step in (arabic, english):
        assert client.post("/api/autopsy/procedures", json={"name": name, "steps": [{"title": step, "phase": "containment"}]}).status_code == 201
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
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
            page.goto(base + "/playbooks")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            # The name and the step title each take the direction of their first letter.
            for (name, step), direction in ((arabic, "rtl"), (english, "ltr")):
                for element in (page.locator(".procedure-card-head h3").filter(has_text=name), page.locator(".procedure-outline-title").filter(has_text=step)):
                    expect(element.first).to_have_attribute("dir", "auto")
                    assert element.first.evaluate("(element, direction) => element.matches(`:dir(${direction})`)", direction)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_import_file_name_and_its_log_titles_keep_their_own_direction(app, client, login_as, language):
    login_as("analyst")
    case_id = client.post(
        "/api/cases", json={"title": "Remote access review", "reason": "alert_review", "objective": "Establish impact from retained evidence"}
    ).json["id"]
    english_title, arabic_title, english_source, arabic_source = "(VPN) login failed?", "«دخول» فاشل؟", "VPN gateway (EU)", "بوابة الشبكة (الرياض)"
    # A batch's label is the source every one of its logs shows, so each language gets its own batch.
    for filename, title, source in (("export (1).json", english_title, english_source), ("export (2).json", arabic_title, arabic_source)):
        logs = json.dumps([{"title": title}], ensure_ascii=False)
        imported = client.post(f"/api/cases/{case_id}/imports", json={"filename": filename, "content": logs, "source_label": source})
        assert imported.status_code == 201, imported.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/login")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + f"/cases/{case_id}?tab=logs")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            # The batch's file name, each log title and each source sit in their own isolate in their table cell, so the
            # brackets and the question mark stay at their own end in either interface language.
            cells = (("export (1).json", "ltr"), (english_title, "ltr"), (english_source, "ltr"), (arabic_title, "rtl"), (arabic_source, "rtl"))
            for value, direction in cells:
                isolate = page.locator("td [data-user-content]").filter(has_text=value).first
                expect(isolate).to_have_text(value)
                expect(isolate).to_have_attribute("dir", "auto")
                assert isolate.evaluate("(element, direction) => element.matches(`:dir(${direction})`)", direction), value
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
