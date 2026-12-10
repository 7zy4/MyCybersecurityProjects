"""An analyst requests isolation of a case asset, a manager approves it from the case list, sees the simulation and rolls it back."""

import json
import re

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from socify.containment import connectors
from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until


def _login(browser, base, email, language):
    context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
    page = context.new_page()
    page.set_default_timeout(15000)
    page.add_init_script(path="node_modules/axe-core/axe.min.js")
    page.goto(base + "/login")
    page.locator("#email").fill(email)
    page.locator("#password").fill(DEMO_LOGIN_VALUE)
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/cases")
    return context, page


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_request_approve_and_roll_back_a_simulated_isolation(app, client, login_as, autopsy_case, database, language):
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}})
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    # Rated by someone who neither asks nor approves: a low or medium rating by the analyst who asks, or by the manager who
    # approves, would need the password.
    login_as("admin")
    created = client.post(f"/api/cases/{autopsy_case}/records/asset", json={"name": "web-01", "type": "web_server", "role": "affected", "importance": "medium"})
    assert created.status_code == 201, created.json
    login_as("analyst")
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            errors = []
            context, page = _login(browser, base, "analyst@socify.local", language)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + f"/cases/{autopsy_case}?tab=response")
            panel = page.locator("#containment")
            request = panel.locator("details.containment-request")
            # With nothing requested yet the request form starts open.
            expect(request).to_have_attribute("open", "true")
            expect(request.locator("select[name=target_choice]")).to_contain_text("web-01")
            # The field holding the host, account or indicator is the target, never a report's "Objective".
            expect(request.get_by_label(text("الهدف", "Target"), exact=True)).to_have_attribute("name", "target_choice")
            request.get_by_label(text("السبب", "Reason"), exact=True).fill("Ransomware spreading from web-01")
            assert_accessible(page)
            request.get_by_role("button", name=text("طلب الإجراء", "Request action"), exact=True).click()
            card = panel.locator(".containment-item").first
            expect(card).to_contain_text(text("بانتظار الاعتماد", "Awaiting approval"))
            expect(card.get_by_role("button", name=text("اعتماد الطلب", "Approve request"), exact=True)).to_have_count(0)
            context.close()
            context, page = _login(browser, base, "manager@socify.local", language)
            page.on("pageerror", lambda error: errors.append(str(error)))
            pending = page.locator("section.panel").filter(has_text=text("احتواء بانتظار اعتمادك", "Containment awaiting your approval"))
            pending.get_by_role("link").first.click()
            page.wait_for_url(f"**/cases/{autopsy_case}?tab=response#containment")
            card = page.locator("#containment .containment-item").first
            # Each request's buttons are named with the request they act on.
            subject = text("عزل جهاز web-01", "Isolate device web-01")
            expect(card.locator(".status-tone")).to_have_class(re.compile(r"\btone-progress\b"))
            card.get_by_role("button", name=f"{text('اعتماد الطلب', 'Approve request')}: {subject}", exact=True).click()
            card.get_by_role("button", name=text("اعتماد وتنفيذ", "Approve and run"), exact=True).click()
            card = page.locator("#containment .containment-item").first
            expect(card).to_contain_text(text("نُفذ", "Executed"))
            # A workflow state is a status tone, never a severity fill.
            expect(card.locator(".status-tone")).to_have_class(re.compile(r"\btone-positive\b"))
            assert card.locator(".status-tone").evaluate(r"tag => !/\b(critical|high|medium|low)\b/.test(tag.className)")
            expect(card).to_contain_text(text("نتيجة المحاكاة", "Simulation result"))
            facts = card.locator("dl.containment-facts")

            def fact(label):
                return facts.locator("dt", has_text=re.compile(f"^{re.escape(label)}$")).locator("xpath=following-sibling::dd[1]")

            expect(fact(text("الهدف", "Target"))).to_have_text("web-01")
            # What a live run would have asked for reads as one sentence.
            expect(fact(text("نتيجة المحاكاة", "Simulation result"))).to_have_text(
                text(
                    "لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب: عزل جهاز للهدف web-01",
                    "Nothing was sent; a live run would have requested: Isolate device for web-01",
                )
            )
            card.locator("details summary").filter(has_text=text("خطة التراجع", "Rollback plan")).click()
            expect(card.locator("details").filter(has_text=text("خطة التراجع", "Rollback plan"))).to_contain_text(
                text("أطلق الجهاز من العزل", "Release the device from isolation")
            )
            for width in (390, 1440):
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert_accessible(page)
            card.get_by_role("button", name=f"{text('تراجع', 'Roll back')}: {subject}", exact=True).click()
            card.get_by_label(text("سبب التراجع", "Reason for rollback"), exact=True).fill("Contained after patching")
            card.get_by_role("button", name=text("تنفيذ التراجع", "Run rollback"), exact=True).click()
            expect(page.locator("#containment .containment-item").first).to_contain_text(text("تم التراجع", "Rolled back"))
            # Who rolled it back, when, and why stay on the card.
            card = page.locator("#containment .containment-item").first
            facts = card.locator("dl.containment-facts")
            # The manager who approved it rolled it back: the same name, as the interface names members in its language.
            manager = fact(text("اعتمده", "Approved by")).locator("bdi").first.inner_text()
            rolled_back = fact(text("تراجع عنه", "Rolled back by"))
            expect(rolled_back.locator("bdi").first).to_have_text(manager)
            expect(rolled_back.locator("time")).to_have_count(1)
            expect(fact(text("سبب التراجع", "Reason for rollback"))).to_have_text("Contained after patching")
            # A file on a device: the device is named as the action names it, and a simulated rollback in one sentence.
            database.execute(
                "UPDATE containment_actions SET host = 'FIN-WS-07', reference = ? WHERE case_id = ?",
                (
                    json.dumps(
                        {
                            "simulated": True,
                            "would_send": {
                                "operation": "rollback",
                                "action": "quarantine_artifact",
                                "target_type": "sha1",
                                "target_value": "a" * 40,
                                "host": "FIN-WS-07",
                            },
                        }
                    ),
                    autopsy_case,
                ),
            )
            database.commit()
            page.reload()
            card = page.locator("#containment .containment-item").first
            facts = card.locator("dl.containment-facts")
            expect(fact(text("الجهاز", "Device"))).to_have_text("FIN-WS-07")
            expect(fact(text("نتيجة المحاكاة", "Simulation result"))).to_have_text(
                text(
                    f"لم يُرسل شيء؛ كان التنفيذ الفعلي سيطلب التراجع عن: حجر ملف للهدف {'a' * 40} في الجهاز FIN-WS-07",
                    f"Nothing was sent; a live run would have requested the rollback of: Quarantine file for {'a' * 40} on device FIN-WS-07",
                )
            )
            # A state a newer server added still draws the panel, in words rather than as a raw key.
            database.execute("UPDATE containment_actions SET state = 'vendor_hold' WHERE case_id = ?", (autopsy_case,))
            database.commit()
            page.reload()
            card = page.locator("#containment .containment-item").first
            expect(card.locator(".status-tone")).to_have_text("vendor hold")
            # Why an action failed reads as a sentence; a code a newer server added shows as itself, left to right.
            database.execute("UPDATE containment_actions SET state = 'failed', error_code = 'CONTAINMENT_TEAM_NOT_BOUND' WHERE case_id = ?", (autopsy_case,))
            database.commit()
            page.reload()
            card = page.locator("#containment .containment-item").first
            expect(card.locator('[data-error-code="CONTAINMENT_TEAM_NOT_BOUND"]')).to_have_text(
                text(
                    "الموصل غير مربوط بهذا الفريق في إعدادات الخادم، فلم يُرسل شيء إلى المورد؛ يربطه مسؤول الخادم.",
                    "The connector is not bound to this team in the server settings, so nothing was sent to the vendor; the server administrator binds it.",
                )
            )
            database.execute("UPDATE containment_actions SET error_code = 'VENDOR_THROTTLED' WHERE case_id = ?", (autopsy_case,))
            database.commit()
            page.reload()
            expect(page.locator('#containment .containment-item bdi[dir="ltr"][data-error-code="VENDOR_THROTTLED"]')).to_have_text("VENDOR_THROTTLED")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_cancelling_is_confirmed_and_a_decision_asks_for_the_password_at_its_field_and_returns_to_its_request(
    app, client, login_as, autopsy_case, database, language
):
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}})
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    # web-01 and app-01 are rated by someone who neither asks nor approves (no password to approve); db-01 only by the
    # analyst who asks (the password is needed).
    login_as("admin")
    rated = client.post(f"/api/cases/{autopsy_case}/records/asset", json={"name": "web-01", "type": "web_server", "role": "affected", "importance": "medium"})
    assert rated.status_code == 201, rated.json
    later = client.post(f"/api/cases/{autopsy_case}/records/asset", json={"name": "app-01", "type": "web_server", "role": "affected", "importance": "medium"})
    assert later.status_code == 201, later.json
    login_as("analyst")
    unrated = client.post(f"/api/cases/{autopsy_case}/records/asset", json={"name": "db-01", "type": "database", "role": "affected", "importance": "low"})
    assert unrated.status_code == 201, unrated.json
    ids = {}
    for name, record in (("web-01", rated.json["id"]), ("db-01", unrated.json["id"]), ("app-01", later.json["id"])):
        asked = client.post(
            f"/api/cases/{autopsy_case}/containment",
            json={
                "action": "isolate_host",
                "connector": "edge-fw",
                "target_type": "host",
                "target_value": name,
                "record_id": record,
                "reason": f"Ransomware spreading from {name}",
            },
        )
        assert asked.status_code == 201, asked.json
        ids[name] = asked.json["action"]["id"]
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    def state(identifier):
        return database.execute("SELECT state FROM containment_actions WHERE id = ?", (identifier,)).fetchone()[0]

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            errors = []
            context, page = _login(browser, base, "manager@socify.local", language)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + f"/cases/{autopsy_case}?tab=response")
            page.locator('#workspace[aria-busy="false"]').wait_for()

            def card(name):
                return page.locator("#containment .containment-item").filter(has_text=name)

            approve = text("اعتماد الطلب", "Approve request")
            # Approving moves focus into the form it opens: the password where one is needed, else the approve button.
            card("db-01").get_by_role("button", name=f"{approve}: {text('عزل جهاز db-01', 'Isolate device db-01')}", exact=True).click()
            expect(card("db-01").locator("input[name=current_password]")).to_be_focused()
            card("web-01").get_by_role("button", name=f"{approve}: {text('عزل جهاز web-01', 'Isolate device web-01')}", exact=True).click()
            expect(card("web-01").get_by_role("button", name=text("اعتماد وتنفيذ", "Approve and run"), exact=True)).to_be_focused()
            # Cancelling asks first, naming the action and its target; declining keeps the request waiting.
            cancel = card("web-01").get_by_role(
                "button", name=f"{text('إلغاء الطلب', 'Cancel request')}: {text('عزل جهاز web-01', 'Isolate device web-01')}", exact=True
            )
            asked = []
            page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.dismiss()))
            cancel.click()
            wait_until(lambda: asked, 15, pause=playwright_pause(page), message="cancelling did not ask first")
            assert "web-01" in asked[0] and text("عزل جهاز", "Isolate device") in asked[0], asked
            assert state(ids["web-01"]) == "pending_approval"
            expect(card("web-01").locator(".status-tone")).to_have_text(text("بانتظار الاعتماد", "Awaiting approval"))
            page.once("dialog", lambda dialog: dialog.accept())
            cancel.click()
            # A canceled request reads "Canceled", not the "Revoked" of a token or a grant. The redrawn list gives focus
            # back to the request acted on, and the outcome is said.
            expect(card("web-01").locator(".status-tone")).to_have_text(text("ملغى", "Canceled"))
            assert state(ids["web-01"]) == "cancelled" and state(ids["db-01"]) == "pending_approval"
            expect(page.locator(f"#containment-request-{ids['web-01']}")).to_be_focused()
            expect(page.locator("#global-status")).to_have_text(text("أُلغي طلب الاحتواء", "The containment request was canceled"))
            # A wrong password is said beside the field, which is emptied and focused for another try.
            card("db-01").get_by_role("button", name=f"{approve}: {text('عزل جهاز db-01', 'Isolate device db-01')}", exact=True).click()
            password = card("db-01").locator("input[name=current_password]")
            password.fill("Not-the-password-42")
            card("db-01").get_by_role("button", name=text("اعتماد وتنفيذ", "Approve and run"), exact=True).click()
            refused = card("db-01").locator("form p.notice[role=alert]")
            expect(refused).to_have_text(text("كلمة المرور الحالية غير صحيحة", "The current password is incorrect."))
            expect(password).to_be_focused()
            expect(password).to_have_value("")
            assert password.get_attribute("aria-describedby") == refused.get_attribute("id")
            assert state(ids["db-01"]) == "pending_approval"
            password.fill(DEMO_LOGIN_VALUE)
            card("db-01").get_by_role("button", name=text("اعتماد وتنفيذ", "Approve and run"), exact=True).click()
            expect(card("db-01").locator(".status-tone")).to_have_text(text("نُفذ", "Executed"))
            expect(page.locator(f"#containment-request-{ids['db-01']}")).to_be_focused()
            expect(page.locator("#global-status")).to_have_text(text("اعتُمد طلب الاحتواء", "The containment request was approved"))
            # app-01 needed no password when the list was drawn; its record changed since, so the server asks for it when
            # the decision arrives, and the form gains the field instead of leaving a dead end.
            database.execute("UPDATE autopsy_records SET updated_at = '9999-01-01T00:00:00Z' WHERE id = ?", (later.json["id"],))
            database.commit()
            card("app-01").get_by_role("button", name=f"{approve}: {text('عزل جهاز app-01', 'Isolate device app-01')}", exact=True).click()
            expect(card("app-01").locator("input[name=current_password]")).to_have_count(0)
            card("app-01").get_by_role("button", name=text("اعتماد وتنفيذ", "Approve and run"), exact=True).click()
            password = card("app-01").get_by_label(text("كلمة مرورك لتأكيد الإجراء", "Your password, to confirm the action"), exact=True)
            expect(password).to_be_focused()
            expect(card("app-01").locator("form p.notice[role=alert]")).to_have_text(
                text("هدف مهم أو غير مصنف: أدخل كلمة مرورك لاعتماد الإجراء", "Important or unrated target: enter your password to approve the action.")
            )
            password.fill(DEMO_LOGIN_VALUE)
            card("app-01").get_by_role("button", name=text("اعتماد وتنفيذ", "Approve and run"), exact=True).click()
            expect(card("app-01").locator(".status-tone")).to_have_text(text("نُفذ", "Executed"))
            assert_accessible(page)
            assert not errors, errors
            context.close()
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_request_containment_from_an_indicator_and_an_asset_card(app, client, login_as, autopsy_case, database, language):
    """ "Request containment" on an indicator or asset card opens the response tab with the form chosen for that record."""
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}})
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    login_as("analyst")
    indicator = client.post(
        f"/api/cases/{autopsy_case}/records/indicator",
        json={"value": "198.51.100.40", "type": "ip", "classification": "observable", "confidence": 70, "source": "Mail gateway"},
    )
    asset = client.post(f"/api/cases/{autopsy_case}/records/asset", json={"name": "web-01", "type": "web_server", "role": "affected", "importance": "medium"})
    assert indicator.status_code == 201 and asset.status_code == 201
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            context, page = _login(browser, base, "analyst@socify.local", language)
            for path, record, action, kind in (
                (f"/threat-intel?case_id={autopsy_case}", indicator.json["id"], "block_indicator", "ip"),
                (f"/cases/{autopsy_case}?tab=analysis&analysis=endpoints", asset.json["id"], "isolate_host", "host"),
            ):
                page.goto(base + path)
                page.locator('#workspace[aria-busy="false"]').wait_for()
                card = page.locator(".record-card").filter(has=page.locator(f'a[href*="contain={record}"]'))
                card.get_by_role("link", name=text("طلب احتواء", "Request containment"), exact=True).click()
                page.wait_for_url(f"**/cases/{autopsy_case}?tab=response*")
                request = page.locator("#containment details.containment-request")
                expect(request).to_have_attribute("open", "true")
                expect(request.locator("select[name=action]")).to_have_value(action)
                expect(request.locator("select[name=target_type]")).to_have_value(kind)
                expect(request.locator("select[name=target_choice]")).to_have_value(str(record))
                expect(request.locator("textarea[name=reason]")).to_be_focused()
                assert_accessible(page)
                # The record chooses the form once: it leaves the address, so the redraw after the request neither opens
                # the form again with the same target nor takes focus back into it.
                assert "contain=" not in page.url, page.url
                request.locator("textarea[name=reason]").fill(f"Contain {kind} seen in the phishing wave")
                request.get_by_role("button", name=text("طلب الإجراء", "Request action"), exact=True).click()
                expect(page.locator("#global-status")).to_have_text(
                    text("سُجل طلب الاحتواء وينتظر الاعتماد", "The containment request was recorded and awaits approval")
                )
                created = database.execute("SELECT MAX(id) FROM containment_actions WHERE case_id = ?", (autopsy_case,)).fetchone()[0]
                expect(page.locator(f"#containment-request-{created}")).to_be_focused()
                expect(request).not_to_have_attribute("open", "true")
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_order_whose_outcome_is_unknown_is_shown_with_the_assets_it_reaches_and_can_be_rolled_back(
    app, client, login_as, autopsy_case, database, tmp_path, language
):
    from socify.outbox import connect_outbox

    app.config.update(
        CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}},
        EGRESS_ENABLED=True,
        OUTBOX_DATABASE=str(tmp_path / "outbox.db"),
    )
    login_as("soc_manager")
    live = {"enabled": True, "dry_run": False, "current_password": DEMO_LOGIN_VALUE}
    assert client.put("/api/containment/connectors/edge-fw", json=live).status_code == 200
    login_as("analyst")
    created = client.post(f"/api/cases/{autopsy_case}/records/asset", json={"name": "web-01", "type": "web_server", "role": "affected", "importance": "medium"})
    assert created.status_code == 201, created.json
    asked = client.post(
        f"/api/cases/{autopsy_case}/containment",
        json={"action": "isolate_host", "connector": "edge-fw", "target_type": "host", "target_value": "web-01", "reason": "Ransomware spreading from web-01"},
    )
    assert asked.status_code == 201, asked.json
    login_as("soc_manager")
    approved = client.post(f"/api/containment/{asked.json['action']['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
    assert approved.json["action"]["state"] == "executing", approved.json
    # The egress worker lost the answer to the isolation: whether it ran is unknown.
    outbox = connect_outbox(app.config["OUTBOX_DATABASE"])
    outbox.execute(
        "UPDATE outbox_messages SET status = 'failed', last_error = 'CONTAINMENT_OUTCOME_UNKNOWN' WHERE id = ?", (approved.json["action"]["outbox_id"],)
    )
    outbox.close()
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            errors = []
            context, page = _login(browser, base, "manager@socify.local", language)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + f"/cases/{autopsy_case}?tab=response")
            card = page.locator("#containment .containment-item").first
            expect(card.locator(".status-tone")).to_have_text(text("نتيجة غير معروفة", "Outcome unknown"))
            expect(card.locator(".status-tone")).to_have_class(re.compile(r"\btone-attention\b"))
            expect(card).to_contain_text(text("تحقق من حالته في منصة المورد", "check it on the vendor's console"))
            # The instruction is a warning, not a muted note.
            expect(card.locator("p.notice.warning[role=note]")).to_contain_text(text("تحقق من حالته في منصة المورد", "check it on the vendor's console"))
            facts = card.locator("dl.containment-facts")
            expect(facts).to_contain_text(text("أصول القضية التي يصلها الإجراء", "Case assets the action reaches"))
            expect(facts).to_contain_text("web-01")
            expect(facts).to_contain_text(text("متوسطة", "Medium"))
            rollback = card.get_by_role("button", name=f"{text('تراجع', 'Roll back')}: {text('عزل جهاز web-01', 'Isolate device web-01')}", exact=True)
            expect(rollback).to_be_visible()
            for width in (390, 1440):
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert_accessible(page)
            # Rolling back a live isolation of an asset nobody else rated asks for the password in the form itself.
            rollback.click()
            card.get_by_label(text("سبب التراجع", "Reason for rollback"), exact=True).fill("Contained after patching")
            password = card.get_by_label(text("كلمة مرورك لتأكيد التراجع", "Your password, to confirm the rollback"), exact=True)
            expect(password).to_have_attribute("type", "password")
            password.fill(DEMO_LOGIN_VALUE)
            card.get_by_role("button", name=text("تنفيذ التراجع", "Run rollback"), exact=True).click()
            expect(page.locator("#containment .containment-item").first.locator(".status-tone")).to_have_text(text("قيد التراجع", "Rolling back"))
            assert database.execute("SELECT state FROM containment_actions WHERE id = ?", (asked.json["action"]["id"],)).fetchone()[0] == "rolling_back"
            assert not errors, errors
            context.close()
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_taking_a_connector_out_of_simulation_asks_for_the_password_until_it_is_right_and_switching_off_is_not_warned(
    app, client, login_as, database, language
):
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}})
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            errors = []
            context, page = _login(browser, base, "manager@socify.local", language)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/integrations")
            panel = page.locator("section.panel").filter(has_text=text("موصلات الاحتواء", "Containment connectors"))
            # The row's controls are named with the connector they change.
            simulation = panel.get_by_role("checkbox", name=f"{text('محاكاة', 'Simulation')}: edge-fw", exact=True)
            expect(simulation).to_be_checked()
            simulation.uncheck()
            page.once("dialog", lambda dialog: dialog.accept())
            panel.get_by_role("button", name=f"{text('حفظ', 'Save')}: edge-fw", exact=True).click()
            asked = page.get_by_role("dialog")
            expect(asked).to_contain_text(
                text(
                    "تشغيل الموصل فعليًا يرسل الإجراءات المعتمدة إلى المورد: أدخل كلمة مرورك للمتابعة",
                    "Running the connector live sends approved actions to the vendor: enter your password to continue.",
                )
            )
            assert database.execute("SELECT dry_run FROM containment_settings WHERE connector = 'edge-fw'").fetchone()[0] == 1
            # A wrong password keeps the dialog open, says so inside it and puts focus back in the field.
            typed = asked.locator("input[name=current_password]")
            typed.fill("Not-the-password-42")
            asked.get_by_role("button", name=text("تأكيد", "Confirm"), exact=True).click()
            expect(asked.locator("p.notice[role=alert]")).to_have_text(text("كلمة المرور الحالية غير صحيحة", "The current password is incorrect."))
            expect(typed).to_be_focused()
            assert database.execute("SELECT dry_run FROM containment_settings WHERE connector = 'edge-fw'").fetchone()[0] == 1
            typed.fill(DEMO_LOGIN_VALUE)
            asked.get_by_role("button", name=text("تأكيد", "Confirm"), exact=True).click()
            expect(panel.locator('[data-connector-state="edge-fw"]')).to_have_text(text("مفعّل للتنفيذ", "On, live"))
            assert database.execute("SELECT dry_run FROM containment_settings WHERE connector = 'edge-fw'").fetchone()[0] == 0
            assert_accessible(page)
            # Switching a live connector off is not warned that it will act on real systems.
            warned = []
            page.on("dialog", lambda dialog: (warned.append(dialog.message), dialog.dismiss()))
            panel.get_by_role("checkbox", name=f"{text('مفعّل', 'Enabled')}: edge-fw", exact=True).uncheck()
            panel.get_by_role("button", name=f"{text('حفظ', 'Save')}: edge-fw", exact=True).click()
            expect(panel.locator('[data-connector-state="edge-fw"]')).to_have_text(text("موقوف", "Off"))
            assert not warned, warned
            assert database.execute("SELECT enabled FROM containment_settings WHERE connector = 'edge-fw'").fetchone()[0] == 0
            assert not errors, errors
            context.close()
            browser.close()
    finally:
        server.shutdown()
