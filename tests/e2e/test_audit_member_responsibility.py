"""The audit log names a case member's responsibility in words, never by its internal key."""

import json

import pytest
from conftest import DEMO_LOGIN_VALUE

from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright

RESPONSIBILITIES = ("monitoring", "l1", "l2", "investigator", "reviewer", "owner")


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_member_responsibilities_in_the_audit_log_read_as_words(app, client, login_as, user_ids, language):
    login_as("soc_manager")
    for responsibility in RESPONSIBILITIES:
        created = client.post(
            "/api/cases", json={"title": f"Membership {responsibility}", "reason": "alert_review", "objective": "Record who reviews the case"}
        )
        assert created.status_code == 201, created.json
        assigned = client.post(f"/api/cases/{created.json['id']}/members", json={"user_id": user_ids["analyst"], "responsibility": responsibility})
        assert assigned.status_code == 200, assigned.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    errors: list[str] = []
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 900})
            context.add_init_script(f"try{{localStorage.setItem('socify-interface-language','{language}')}}catch(e){{}}")
            page = context.new_page()
            page.set_default_timeout(20000)
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            page.on("pageerror", lambda error: errors.append(str(error)))
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                page.goto(base + "/login")
                page.locator("#email").fill("manager@socify.local")
                page.locator("#password").fill(DEMO_LOGIN_VALUE)
                page.locator("button[type=submit]").click()
                page.wait_for_url("**/cases")
                page.goto(base + "/audit")
                page.locator('#workspace[aria-busy="false"]').wait_for()
                page.wait_for_load_state("networkidle")
                found = page.evaluate(
                    """keys => {
                      const values = [...document.querySelectorAll('#workspace dd')].map((cell) => cell.textContent.trim());
                      return {
                        raw: [...document.querySelectorAll('#workspace bdi')].map((cell) => cell.textContent.trim()).filter((text) => keys.includes(text)),
                        words: keys.map((key) => caseResponsibilityLabel(key)),
                        values,
                      };
                    }""",
                    list(RESPONSIBILITIES),
                )
                assert not found["raw"], found["raw"]
                for word in found["words"]:
                    assert word not in RESPONSIBILITIES, found["words"]
                    assert word in found["values"], json.dumps({"missing": word, "values": found["values"][:40]}, ensure_ascii=False)
                # Every entry's details control says which entry it opens (its operation and time), not only "details".
                details = page.evaluate("() => SOCifyLocale.text('تفاصيل العملية')")
                names = page.locator("details.audit-entry-details > summary").evaluate_all(
                    "items => items.map((item) => item.getAttribute('aria-label') || '')"
                )
                assert names and all(name.startswith(f"{details}: ") and len(name) > len(details) + 2 for name in names), names
                assert_accessible(page)
                assert not errors, errors
            finally:
                context.close()
                browser.close()
    finally:
        server.shutdown()
