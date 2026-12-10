"""Interface failures and limits are shown, never hidden: a failed deadline read marks the case header, a provider revoke
that leaves open client work says so, a delegate role without case access reads as such on the Clients page, and Latin
operator values (team names, model, host) sit in their own isolates inside Arabic sentences."""

import json
import re
import sqlite3

import bcrypt
import pytest
from conftest import DEMO_LOGIN_VALUE, create_team
from playwright.sync_api import expect

from socify import mssp
from socify.db import get_db
from tests.e2e.browser_helpers import launch_browser, row_action, serve_app, shared_playwright

PASSWORD = "A-long-unique-pass-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential


def _serve(app):
    app.config.update(WTF_CSRF_ENABLED=True)
    return serve_app(app)


def _page(browser, language):
    context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
    page = context.new_page()
    page.set_default_timeout(15000)
    return page


def _sign_in(page, base, email, password):
    page.goto(base + "/login")
    page.locator("#email").fill(email)
    page.locator("#password").fill(password)
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/cases")


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_failed_deadline_read_marks_the_case_header(app, autopsy_case, database, language):
    server = _serve(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _page(browser, language)
            logged = []
            page.on("console", lambda message: logged.append(message.text) if message.type == "error" else None)
            page.route(
                f"**/api/cases/{autopsy_case}/compliance",
                lambda route: route.fulfill(status=500, content_type="application/json", body='{"error": {"code": "INTERNAL_ERROR", "message": "x"}}'),
            )
            _sign_in(page, base, "analyst@socify.local", DEMO_LOGIN_VALUE)
            page.goto(base + f"/cases/{autopsy_case}")
            badge = page.locator(".case-context-bar .compliance-badges .compliance-badge")
            expect(badge).to_have_text("المهل غير متاحة" if language == "ar" else "Deadlines unavailable")
            assert any("COMPLIANCE_BADGES_UNAVAILABLE" in line for line in logged), logged
            browser.close()
    finally:
        server.shutdown()


def _provider(app, role="l2_responder"):
    manager = create_team(app, "lead@mssp.test", "MSSP Lead", "Riyadh MSSP", PASSWORD)
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    provider = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (manager,)).fetchone()[0]
    analyst = connection.execute(
        "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) "
        "VALUES (?, ?, 'MSSP Analyst', 'l2_responder', 'Riyadh MSSP', ?, '2026-11-30T00:00:00Z', '2026-11-30T00:00:00Z', 1)",
        ("analyst@mssp.test", bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode(), provider),
    ).lastrowid
    connection.commit()
    connection.close()
    with app.app_context():
        mssp.link(get_db(), provider, 1)
        delegate = mssp._delegate(get_db().execute("SELECT * FROM users WHERE id = ?", (analyst,)).fetchone(), 1, role)
        grant = (
            get_db()
            .execute(
                "INSERT INTO tenant_grants(provider_workspace_id, tenant_workspace_id, user_id, delegate_user_id, role, granted_by, granted_at) VALUES (?, 1, ?, ?, ?, ?, '2026-11-30T00:00:00Z')",
                (provider, analyst, delegate, role, manager),
            )
            .lastrowid
        )
        get_db().commit()
    return {"manager": manager, "analyst": analyst, "delegate": delegate, "grant": grant}


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_revoke_that_leaves_open_client_work_says_so(app, autopsy_case, database, language):
    setup = _provider(app)
    database.execute("UPDATE incident_cases SET assignee = ? WHERE id = ?", (setup["delegate"], autopsy_case))
    server = _serve(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _page(browser, language)
            asked = []
            page.on("dialog", lambda dialog: (asked.append(dialog.message), dialog.accept()))
            _sign_in(page, base, "lead@mssp.test", PASSWORD)
            page.goto(base + "/mssp")
            # The one grant in the provider's table: its button names the person and the client, and its question names
            # the person whose access ends.
            revoke = "إلغاء الصلاحية" if language == "ar" else "Revoke access"
            page.get_by_role("button", name=re.compile(rf"^{re.escape(revoke)}: MSSP Analyst \| \S.*$")).click()
            notice = page.locator(".mssp-open-work[role=alert]")
            expect(notice).to_be_visible()
            expect(notice).to_contain_text("قضايا مفتوحة" if language == "ar" else "Open cases")
            # The client's name is user content, isolated inside the sentence.
            expect(notice.locator("bdi[data-user-content='true']")).to_have_count(1)
            assert database.execute("SELECT revoked_at IS NOT NULL FROM tenant_grants WHERE id = ?", (setup["grant"],)).fetchone()[0] == 1
            assert any("MSSP Analyst" in message for message in asked), asked
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
def test_a_delegate_role_without_case_access_reads_as_such_and_team_names_are_isolated(app, autopsy_case, database):
    _provider(app, role="l1_analyst")
    database.execute(
        "INSERT INTO team_role_permissions(workspace_id, role, permissions) VALUES (1, 'l1_analyst', ?) ON CONFLICT(workspace_id, role) DO UPDATE SET permissions = excluded.permissions",
        (json.dumps(["intake.read"]),),
    )
    server = _serve(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _page(browser, "ar")
            _sign_in(page, base, "analyst@mssp.test", PASSWORD)
            page.goto(base + "/mssp")
            card = page.locator(".mssp-tenant").first
            expect(card).to_contain_text("لا يشمل دورك لدى هذا العميل قراءة القضايا")
            expect(card.locator(".mssp-metrics")).to_have_count(0)
            # Acting for the client (its policy back to the default): the Clients page names both teams inside isolates,
            # as the banner does.
            database.execute("DELETE FROM team_role_permissions WHERE workspace_id = 1 AND role = 'l1_analyst'")
            card.get_by_role("button", name=row_action("العمل لدى هذا العميل")).click()
            page.wait_for_url("**/cases")
            page.goto(base + "/mssp")
            notice = page.locator(".mssp-view > .notice")
            expect(notice.locator("bdi[data-user-content='true']")).to_have_count(1)
            expect(page.locator(".mssp-view .action-row .button bdi[data-user-content='true']")).to_have_text("Riyadh MSSP")
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
def test_the_model_and_host_are_isolated_in_the_ai_provider_line(app, client, login_as):
    app.config.update(AI_PROVIDER="local", AI_MODEL="llama3.1:8b", AI_ENDPOINT="http://ollama:11434")
    server = _serve(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _page(browser, "ar")
            _sign_in(page, base, "manager@socify.local", DEMO_LOGIN_VALUE)
            page.goto(base + "/integrations")
            line = page.locator("p.panel-caption").filter(has_text="نموذج محلي")
            expect(line.locator("bdi[dir=ltr]")).to_have_count(2)
            expect(line.locator("bdi[dir=ltr]").first).to_have_text("llama3.1:8b")
            expect(page.locator(".ai-remote-endpoint")).to_have_count(0)
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_model_the_operator_lets_reach_outside_the_network_is_never_called_local(app, client, login_as, language):
    app.config.update(AI_PROVIDER="local", AI_MODEL="llama3.1:70b", AI_ENDPOINT="https://models.example.net", AI_ALLOW_REMOTE=True)
    server = _serve(app)

    def text(ar, en):
        return ar if language == "ar" else en

    warning = text(
        "يسمح مسؤول الخادم بعنوان خارج الشبكة الداخلية؛ قد تغادر أدلة الفرز شبكتكم.",
        "The server administrator allows an endpoint outside the internal network; triage evidence may leave your network.",
    )
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _page(browser, language)
            _sign_in(page, base, "manager@socify.local", DEMO_LOGIN_VALUE)
            page.goto(base + "/integrations")
            assistant = page.locator("section.panel").filter(has=page.locator("input[name=manual_minutes]"))
            caption = assistant.locator("p.panel-caption").first
            expect(caption).to_contain_text(text("نموذج لغوي:", "Language model:"))
            expect(caption).not_to_contain_text(text("محلي", "Local"))
            expect(caption.locator("bdi[dir=ltr]").nth(1)).to_have_text("models.example.net")
            notice = assistant.locator("p.notice.warning.ai-remote-endpoint")
            expect(notice).to_have_text(warning)
            # The manager deciding whether to turn triage on reads the notice beside the switch, and so does a screen reader.
            switch = assistant.locator("input[name=enabled]")
            expect(switch).to_have_attribute("aria-describedby", notice.get_attribute("id"))
            assert notice.evaluate("(element, other) => element.compareDocumentPosition(other) & Node.DOCUMENT_POSITION_FOLLOWING", switch.element_handle())

            # A reader who may not change the settings sees the caption and the notice, without the form.
            def read_only(route):
                answer = route.fetch()
                route.fulfill(response=answer, json={**answer.json(), "can_manage": False})

            page.route("**/api/ai/settings", read_only)
            page.reload()
            assistant = page.locator("section.panel").filter(has=page.locator(".ai-remote-endpoint"))
            expect(assistant.locator(".ai-remote-endpoint")).to_have_text(warning)
            expect(assistant.locator("input[name=enabled]")).to_have_count(0)
            browser.close()
    finally:
        server.shutdown()
