"""Paging through a case's network connections says which page is shown, keeps the keyboard on the pager, and names
each destination button with its whole row, since one address can sit on several rows."""

import json

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import launch_browser, serve_app, shared_playwright

ROWS = [
    {"key": f"pair-{index}", "source_ip": source, "destination_ip": "203.0.113.5", "destination_port": 443, "connection_count": 4, "periodic": False}
    for index, source in enumerate(("10.0.0.11", "10.0.0.12"))
]


def _sixty_connections(route):
    """Answer with the server's own response, holding two rows that share a destination, out of sixty."""
    response = route.fetch()
    body = response.json()
    body.update(items=ROWS, total=60)
    route.fulfill(response=response, body=json.dumps(body))


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_network_pager_says_the_page_and_keeps_the_keyboard(app, client, login_as, language):
    login_as("analyst")
    case = {"title": "Beacon review", "reason": "alert_review", "objective": "Establish impact from retained evidence"}
    case_id = client.post("/api/cases", json=case).json["id"]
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
            page.route("**/network-insights?*", _sixty_connections)
            page.goto(base + "/login")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + f"/cases/{case_id}?tab=analysis&analysis=network")
            # Both rows lead to one address: each button says which row it opens.
            for source in ("10.0.0.11", "10.0.0.12"):
                name = f"203.0.113.5: {text('من', 'from')} {source} {text('المنفذ', 'port')} 443"
                expect(page.get_by_role("button", name=name, exact=True)).to_be_visible()
            pager = page.get_by_role("navigation", name=text("صفحات النتائج", "Result pages"), exact=True)
            expect(pager.locator("[data-page-indicator]")).to_have_text(f"{text('الصفحة', 'Page')} 1 / 3")
            pager.get_by_role("button", name=text("التالي", "Next"), exact=True).click()
            expect(pager.locator("[data-page-indicator]")).to_have_text(f"{text('الصفحة', 'Page')} 2 / 3")
            # The list is drawn again under the pressed button: the keyboard stays on the pager, not at the top of the page.
            expect(pager.get_by_role("button", name=text("التالي", "Next"), exact=True)).to_be_focused()
            expect(pager.get_by_role("button", name=text("السابق", "Previous"), exact=True)).to_be_visible()
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
