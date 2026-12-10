"""Searching a case's devices from inside the case keeps the person on the case's tab: the search is written into the
case's own address, never sent to another page."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import launch_browser, serve_app, shared_playwright


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_device_search_inside_a_case_stays_on_the_case_tab_says_what_it_found_and_pages_like_the_others(app, client, login_as, language):
    login_as("analyst")
    case_id = client.post(
        "/api/cases", json={"title": "Endpoint review", "reason": "alert_review", "objective": "Establish impact from retained evidence"}
    ).json["id"]
    # Thirty devices beyond the two searched for: more than one page of 25.
    entries = [{"title": "Process execution", "hostname": "workstation-23", "process_name": "powershell.exe"}, {"title": "Logon", "hostname": "server-07"}]
    entries += [{"title": "Logon", "hostname": f"kiosk-{index:02d}"} for index in range(30)]
    assert client.post(f"/api/cases/{case_id}/imports", json={"filename": "endpoint.json", "content": json.dumps(entries)}).status_code == 201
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
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + f"/cases/{case_id}?tab=analysis&analysis=endpoints")
            search = page.get_by_role("form", name=text("بحث أجهزة القضية", "Search case devices"))
            expect(search).to_be_visible()
            # The pager is a named landmark that says the page, as the others do.
            pages = page.get_by_role("navigation", name=text("صفحات أجهزة القضية", "Case device pages"), exact=True)
            expect(pages.locator("[data-page-indicator]")).to_have_text(text("الصفحة 1 / 2", "Page 1 / 2"))
            expect(pages.get_by_role("link", name=text("التالي", "Next"), exact=True)).to_be_visible()
            search.get_by_label(text("اسم الجهاز", "Hostname"), exact=True).fill("workstation")
            search.get_by_role("button", name=text("بحث", "Search"), exact=True).click()
            expect(page.get_by_role("link", name="workstation-23", exact=True)).to_be_visible()
            expect(page.get_by_role("link", name="server-07", exact=True)).to_have_count(0)
            address = urlsplit(page.url)
            query = parse_qs(address.query)
            assert address.path == f"/cases/{case_id}", page.url
            assert query.get("tab") == ["analysis"] and query.get("analysis") == ["endpoints"] and query.get("host_q") == ["workstation"], page.url
            # The redrawn panel keeps the keyboard on the search button that was pressed, not at the top of the page.
            expect(page.locator("input[name=host_q]")).to_have_value("workstation")
            expect(search.get_by_role("button", name=text("بحث", "Search"), exact=True)).to_be_focused()
            # What the search found is announced; a single page has no pager at all, not an empty one.
            expect(page.locator("#result-status")).to_have_text(text("جهاز واحد، الصفحة 1", "1 device, page 1"))
            expect(page.locator("section.panel").filter(has=search).locator(".pagination")).to_have_count(0)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
