"""An analyst follows a suggested pack playbook, opens its containment step, and reads the enrichment of the case indicators."""

import json
import re
from datetime import UTC, datetime

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from socify.containment import connectors
from tests.e2e.browser_helpers import STATE_TIMEOUT, assert_accessible, launch_browser, row_action, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until

SHA = "c" * 64


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_follow_a_suggested_playbook_and_read_indicator_enrichment(app, client, login_as, autopsy_case, database, tmp_path, language):
    app.config.update(
        CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}},
        ENRICHMENT_PROVIDERS=["virustotal"],
        EGRESS_ENABLED=True,
        OUTBOX_DATABASE=str(tmp_path / "outbox.db"),
    )
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    assert client.post("/api/autopsy/procedures/seed").json["added"] == 8
    assert client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []}).status_code == 200
    workspace = database.execute("SELECT workspace_id FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0]
    database.execute(
        "UPDATE incident_cases SET title = ?, mitre_ids = ? WHERE id = ?", ("Phishing invoice reported by finance", json.dumps(["T1566.002"]), autopsy_case)
    )
    database.execute(
        "INSERT INTO enrichment_results(workspace_id, provider, indicator_type, indicator_value, state, summary, requested_at, completed_at, expires_at) "
        "VALUES (?, 'virustotal', 'sha256', ?, 'found', ?, '2026-11-27T12:00:00Z', '2026-11-27T12:00:00Z', '2099-01-01T00:00:00Z')",
        (workspace, SHA, json.dumps({"malicious": 41, "suspicious": 2, "harmless": 0, "undetected": 29})),
    )
    database.commit()
    login_as("analyst")
    for kind, value in (("sha256", SHA), ("ip", "10.0.0.5")):
        created = client.post(
            f"/api/cases/{autopsy_case}/records/indicator", json={"type": kind, "value": value, "classification": "observable", "source": "Proxy log"}
        )
        assert created.status_code == 201, created.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page = context.new_page()
            page.set_default_timeout(15000)
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/login")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + f"/cases/{autopsy_case}?tab=response")
            suggestions = page.locator(".procedure-suggestions")
            expect(suggestions).to_contain_text(
                text("التصيد الاحتيالي واختراق البريد التجاري", "Phishing and business email compromise"), timeout=STATE_TIMEOUT
            )
            expect(suggestions).to_contain_text("T1566.002")
            assert_accessible(page)
            # Following the playbook is a request and a redraw of the case: wait for the answer, then for the steps.
            with page.expect_response(
                lambda response: response.url.endswith(f"/api/cases/{autopsy_case}/procedures") and response.request.method == "POST",
                timeout=STATE_TIMEOUT,
            ) as followed:
                suggestions.get_by_role("button", name=row_action(text("اتباع هذا الكتيب", "Follow this playbook"))).first.click()
            assert followed.value.ok, followed.value.status
            expect(page.locator(".procedure-suggestions")).to_have_count(0, timeout=STATE_TIMEOUT)
            step = page.locator(".procedure-step").filter(has_text=text("حظر نطاق المرسل والروابط", "Block the sender domain and the links"))
            expect(step).to_contain_text(text("الأدلة المطلوبة", "Evidence to collect"), timeout=STATE_TIMEOUT)
            step.get_by_role("button", name=text("طلب احتواء: حظر مؤشر", "Request containment: Block indicator"), exact=True).click()
            request = page.locator("#containment details.containment-request")
            expect(request).to_have_attribute("open", "", timeout=STATE_TIMEOUT)
            expect(request.locator("select[name=action]")).to_have_value("block_indicator", timeout=STATE_TIMEOUT)
            page.set_viewport_size({"width": 390, "height": 900})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size({"width": 1440, "height": 1000})
            page.evaluate(
                "(id) => fetch('/api/investigation-selection', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRFToken': document.querySelector('meta[name=csrf-token]').content}, body: JSON.stringify({case_ids: [id]})})",
                autopsy_case,
            )
            page.goto(base + "/threat-intel")
            enrichment = page.locator("section.panel").filter(has=page.locator(".enrichment-list"))
            private = enrichment.locator(".enrichment-item").filter(has_text="10.0.0.5")
            expect(private).to_contain_text(text("عنوان خاص أو محجوز؛ لا يُرسل", "Private or reserved address; not sent"), timeout=STATE_TIMEOUT)
            expect(private.get_by_role("button", name=row_action(text("إثراء", "Enrich")))).to_have_count(0)
            hashed = enrichment.locator(".enrichment-item").filter(has_text=SHA)
            # The count of engines takes its noun's form for the number (72: the eleven-to-ninety-nine form in Arabic).
            expect(hashed).to_contain_text(
                text("ضار لدى 41 من 72 محركًا، ومشبوه لدى 2", "Malicious for 41 of 72 engines, suspicious for 2"), timeout=STATE_TIMEOUT
            )
            # Each indicator's button names the value it looks up. A request draws the list again; the keyboard is then on
            # the same indicator's new button, not at the top of the page.
            enrich = hashed.get_by_role("button", name=f"{text('إثراء', 'Enrich')}: {SHA}", exact=True)
            enrich.evaluate("element => { element.dataset.before = 'yes'; }")
            with page.expect_response(
                lambda response: response.url.endswith(f"/api/cases/{autopsy_case}/enrichment") and response.request.method == "GET", timeout=STATE_TIMEOUT
            ):
                enrich.click()
            expect(enrichment.locator("button[data-before]")).to_have_count(0)
            expect(enrich).to_be_focused()
            assert_accessible(page)
            page.set_viewport_size({"width": 390, "height": 900})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


KEV = {
    "catalogVersion": "2026.11.01",
    "dateReleased": "2026-11-01T12:00:00.000Z",
    "count": 1,
    "vulnerabilities": [{"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks", "product": "PAN-OS", "vulnerabilityName": "Command injection"}],
}
FEED = {
    "type": "bundle",
    "id": "bundle--5d0c9c2e-1b7a-4f6e-9a51-3c2d8e7f6a10",
    "objects": [
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--0a7e3c1d-5b2f-4e6a-8c9d-1f2e3a4b5c6d",
            "pattern": "[ipv4-addr:value = '198.51.100.41']",
            "pattern_type": "stix",
            "valid_from": "2026-01-01T00:00:00Z",
        }
    ],
}


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_enrichment_settings_keep_the_keyboard_through_uploads(app, language):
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
            page.goto(base + "/integrations")
            panel = page.locator("section.panel").filter(has=page.locator(".enrichment-kev"))
            # The catalogue upload redraws the whole panel; the keyboard comes back to the upload button, not the page top.
            upload = panel.get_by_role("button", name=text("رفع ملف الكتالوج", "Upload the catalog file"), exact=True)
            upload.evaluate("element => { element.dataset.before = 'yes'; }")
            with page.expect_file_chooser() as chooser:
                upload.click()
            with page.expect_response(
                lambda response: response.url.endswith("/api/enrichment/settings") and response.request.method == "GET", timeout=STATE_TIMEOUT
            ):
                chooser.value.set_files({"name": "known_exploited_vulnerabilities.json", "mimeType": "application/json", "buffer": json.dumps(KEV).encode()})
            expect(panel.locator("button[data-before]")).to_have_count(0)
            expect(panel).to_contain_text("2026.11.01", timeout=STATE_TIMEOUT)
            expect(upload).to_be_focused()
            # A feed upload keeps the keyboard on its button while the list below it is drawn again.
            feeds = panel.locator("section.enrichment-kev").filter(has_text=text("موجزات استخبارات التهديد المحلية", "Local threat-intelligence feeds"))
            feeds.get_by_label(text("فعّله بعد الاستيراد", "Activate after import")).uncheck()
            send = feeds.get_by_role("button", name=text("رفع موجز STIX أو MISP", "Upload a STIX or MISP feed"), exact=True)
            with page.expect_file_chooser() as chooser:
                send.click()
            with page.expect_response(
                lambda response: response.url.endswith("/api/autopsy/intelligence") and response.request.method == "GET", timeout=STATE_TIMEOUT
            ):
                chooser.value.set_files({"name": "partner-feed.json", "mimeType": "application/json", "buffer": json.dumps(FEED).encode()})
            activate = feeds.get_by_role("button", name=f"{text('تفعيل', 'Activate')}: partner-feed", exact=True)
            expect(activate).to_be_visible(timeout=STATE_TIMEOUT)
            expect(send).to_be_focused()
            # Activating a feed replaces its button with the state; the keyboard lands in the feeds section, not the page top.
            with page.expect_response(
                lambda response: response.url.endswith("/api/autopsy/intelligence") and response.request.method == "GET", timeout=STATE_TIMEOUT
            ):
                activate.click()
            expect(activate).to_have_count(0)
            expect(feeds.get_by_role("heading", level=3)).to_be_focused()
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_failed_kev_sync_is_said_beside_the_copy_in_use_a_case_still_reads_it_and_a_refused_activation_keeps_the_feed(
    app, client, login_as, autopsy_case, database, language
):
    import io

    login_as("soc_manager")
    stored = client.post(
        "/api/enrichment/kev",
        data={"file": (io.BytesIO(json.dumps(KEV).encode()), "known_exploited_vulnerabilities.json")},
        content_type="multipart/form-data",
    )
    assert stored.status_code == 201, stored.json
    created = client.post(
        f"/api/cases/{autopsy_case}/records/indicator", json={"type": "cve", "value": "CVE-2024-3400", "classification": "observable", "source": "Scanner"}
    )
    assert created.status_code == 201, created.json
    # The next sync was lost on its way: the copy stays, the state and the time are the failed attempt's.
    database.execute("UPDATE kev_catalogs SET state = 'failed', error_code = 'KEV_SYNC_LOST', updated_at = '2026-11-02T09:30:00Z'")
    database.commit()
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
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/login")
            page.locator("#email").fill("manager@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + "/integrations")
            panel = page.locator("section.panel").filter(has=page.locator(".enrichment-kev"))
            line = panel.locator("section.enrichment-kev").first.locator("p.panel-caption")
            expect(line).to_contain_text("2026.11.01", timeout=STATE_TIMEOUT)
            expect(line).to_contain_text(text("ثغرة واحدة", "1 vulnerability"))
            # The failure is said beside the old copy, and the time reads as the last attempt, never as an update.
            expect(line.locator('[data-error-code="KEV_SYNC_LOST"]')).to_have_text("KEV_SYNC_LOST")
            expect(line).to_contain_text(text("تعذرت آخر مزامنة", "The last sync failed"))
            expect(line).to_contain_text(text("آخر محاولة", "Last attempt"))
            expect(line).not_to_contain_text(text("حُدّث", "Updated"))
            assert_accessible(page)
            # A feed whose activation is refused is still listed, inactive, and the form says so.
            feeds = panel.locator("section.enrichment-kev").filter(has_text=text("موجزات استخبارات التهديد المحلية", "Local threat-intelligence feeds"))
            page.route(
                "**/api/autopsy/intelligence/*/activate",
                lambda route: route.fulfill(
                    status=429,
                    content_type="application/json",
                    body=json.dumps({"error": {"code": "RATE_LIMITED", "message": "طلبات كثيرة؛ أعد المحاولة لاحقًا"}}),
                ),
            )
            with page.expect_file_chooser() as chooser:
                feeds.get_by_role("button", name=text("رفع موجز STIX أو MISP", "Upload a STIX or MISP feed"), exact=True).click()
            chooser.value.set_files({"name": "partner-feed.json", "mimeType": "application/json", "buffer": json.dumps(FEED).encode()})
            refusal = feeds.locator("p.notice[role=alert]")
            expect(refusal).to_contain_text(
                text("استُورد مؤشر واحد، ولم يُفعّل الموجز", "Imported 1 indicator, but the feed was not activated"), timeout=STATE_TIMEOUT
            )
            expect(feeds.get_by_role("button", name=f"{text('تفعيل', 'Activate')}: partner-feed", exact=True)).to_be_visible(timeout=STATE_TIMEOUT)
            # On the case, the CVE's entry still shows from the copy in use, not "no copy of the catalogue".
            page.goto(base + f"/threat-intel?case_id={autopsy_case}")
            cve = page.locator(".enrichment-item").filter(has_text="CVE-2024-3400")
            expect(cve).to_contain_text(text("مستغلة فعليًا", "Known exploited"), timeout=STATE_TIMEOUT)
            expect(cve).not_to_contain_text(text("لا توجد نسخة من كتالوج الثغرات المستغلة", "There is no copy of the known exploited vulnerabilities catalog"))
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


def _now():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _advance(page, reads, count):
    """Move the page's fake clock a second at a time until the panel has read its data `count` times."""

    def moved():
        if len(reads) >= count:
            return True
        page.clock.fast_forward(1000)
        return False

    wait_until(moved, STATE_TIMEOUT / 1000, pause=playwright_pause(page), message=f"the panel read its data {len(reads)} of {count} times")


def _quiet(page, reads, seconds):
    """Nothing more is read while the clock moves on."""
    before = len(reads)
    page.clock.fast_forward(seconds * 1000)
    page.wait_for_timeout(500)
    assert len(reads) == before, reads[before:]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_pending_lookup_is_read_again_until_it_arrives_and_a_long_or_failing_wait_stops_with_a_way_to_refresh(
    app, client, login_as, autopsy_case, database, tmp_path, language
):
    app.config.update(ENRICHMENT_PROVIDERS=["virustotal"], EGRESS_ENABLED=True, OUTBOX_DATABASE=str(tmp_path / "outbox.db"))
    login_as("soc_manager")
    assert client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []}).status_code == 200
    workspace = database.execute("SELECT workspace_id FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0]
    login_as("analyst")
    created = client.post(
        f"/api/cases/{autopsy_case}/records/indicator", json={"type": "sha256", "value": SHA, "classification": "observable", "source": "Proxy log"}
    )
    assert created.status_code == 201, created.json
    # Asked for a moment ago and still with the delivery service.
    database.execute(
        "INSERT INTO enrichment_results(workspace_id, provider, indicator_type, indicator_value, state, requested_at) VALUES (?, 'virustotal', 'sha256', ?, 'pending', ?)",
        (workspace, SHA, _now()),
    )
    database.commit()
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    route = f"/api/cases/{autopsy_case}/enrichment"

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            errors, reads = [], []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("request", lambda request: reads.append(request.url) if request.method == "GET" and request.url.endswith(route) else None)
            page.clock.install()
            page.goto(base + "/login")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            # The selection lives in the session cookie: post it once the list page has stopped asking for anything, so
            # no answer to an earlier request brings back the cookie without it.
            page.wait_for_load_state("networkidle")
            page.evaluate(
                "(id) => fetch('/api/investigation-selection', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRFToken': document.querySelector('meta[name=csrf-token]').content}, body: JSON.stringify({case_ids: [id]})})",
                autopsy_case,
            )
            page.goto(base + "/threat-intel")
            enrichment = page.locator("section.panel").filter(has=page.locator(".enrichment-list"))
            hashed = enrichment.locator(".enrichment-item").filter(has_text=SHA)
            expect(hashed).to_contain_text(text("قيد الطلب", "Requested"), timeout=STATE_TIMEOUT)
            status = enrichment.locator("p.sr-only[role=status]")
            expect(status).to_have_text("")
            # The answer comes back while the panel is open: a later read draws it in place and the status line says so.
            database.execute(
                "UPDATE enrichment_results SET state = 'found', summary = ?, completed_at = ?, expires_at = '2099-01-01T00:00:00Z' WHERE indicator_value = ?",
                (json.dumps({"malicious": 41, "suspicious": 2, "harmless": 0, "undetected": 29}), _now(), SHA),
            )
            database.commit()
            _advance(page, reads, len(reads) + 1)
            expect(hashed).to_contain_text(
                text("ضار لدى 41 من 72 محركًا، ومشبوه لدى 2", "Malicious for 41 of 72 engines, suspicious for 2"), timeout=STATE_TIMEOUT
            )
            expect(status).to_have_text(text("وصلت نتائج الإثراء", "Enrichment results arrived"))
            # With nothing pending the panel stops reading.
            _quiet(page, reads, 30)
            # A lookup still out two minutes on: the panel stops reading and offers to refresh.
            database.execute(
                "UPDATE enrichment_results SET state = 'pending', summary = NULL, completed_at = NULL, expires_at = NULL, requested_at = ? WHERE indicator_value = ?",
                (_now(), SHA),
            )
            database.commit()
            page.reload()
            expect(hashed).to_contain_text(text("قيد الطلب", "Requested"), timeout=STATE_TIMEOUT)
            _advance(page, reads, len(reads) + 1)
            page.clock.fast_forward(120_000)
            waiting = enrichment.locator("p.enrichment-refresh")
            expect(waiting).to_have_text(re.compile(text("^لم تصل بعض النتائج بعد", "^Some results have not arrived yet")), timeout=STATE_TIMEOUT)
            expect(waiting).to_have_attribute("role", "status")
            _quiet(page, reads, 30)
            with page.expect_response(lambda response: response.url.endswith(route) and response.request.method == "GET", timeout=STATE_TIMEOUT):
                waiting.get_by_role("button", name=text("تحديث النتائج", "Refresh results"), exact=True).click()
            expect(waiting).to_have_count(0)
            # A failed read is tried again after 6 then 12 seconds; after the third failure the panel says so with a retry.
            page.route(
                f"**{route}",
                lambda request: (
                    request.fulfill(status=500, json={"error": {"code": "INTERNAL_ERROR", "message": "-"}})
                    if request.request.method == "GET"
                    else request.continue_()
                ),
            )
            _advance(page, reads, len(reads) + 3)
            failed = enrichment.locator("p.enrichment-refresh[role=alert]")
            expect(failed).to_have_text(re.compile(text("^تعذر تحديث النتائج", "^The results could not be refreshed")), timeout=STATE_TIMEOUT)
            _quiet(page, reads, 60)
            page.unroute(f"**{route}")
            with page.expect_response(lambda response: response.url.endswith(route) and response.request.method == "GET", timeout=STATE_TIMEOUT):
                failed.get_by_role("button", name=text("إعادة المحاولة", "Retry"), exact=True).click()
            expect(failed).to_have_count(0)
            # Signed out or forbidden: no retries.
            page.route(f"**{route}", lambda request: request.fulfill(status=403, json={"error": {"code": "FORBIDDEN", "message": "-"}}))
            _advance(page, reads, len(reads) + 1)
            expect(failed).to_be_visible(timeout=STATE_TIMEOUT)
            _quiet(page, reads, 60)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_kev_sync_in_progress_is_read_again_and_redrawn_alone_so_typed_settings_stay(app, client, login_as, autopsy_case, database, tmp_path, language):
    app.config.update(ENRICHMENT_PROVIDERS=["virustotal"], EGRESS_ENABLED=True, OUTBOX_DATABASE=str(tmp_path / "outbox.db"))
    login_as("soc_manager")
    assert client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []}).status_code == 200
    workspace = database.execute("SELECT workspace_id FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0]
    database.execute("INSERT INTO kev_catalogs(workspace_id, state, updated_at) VALUES (?, 'pending', ?)", (workspace, _now()))
    database.commit()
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
            errors, reads = [], []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on(
                "request", lambda request: reads.append(request.url) if request.method == "GET" and request.url.endswith("/api/enrichment/settings") else None
            )
            page.clock.install()
            page.goto(base + "/login")
            page.locator("#email").fill("manager@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + "/integrations")
            panel = page.locator("section.panel").filter(has=page.locator(".enrichment-kev"))
            line = panel.locator("section.enrichment-kev").first.locator("p.panel-caption")
            expect(line).to_have_text(text("تجري المزامنة عبر خدمة الإرسال.", "A sync is running through the delivery service."), timeout=STATE_TIMEOUT)
            domains = panel.locator("textarea[name=internal_domains]")
            domains.fill("corp.example")
            database.execute(
                "UPDATE kev_catalogs SET state = 'ready', source = 'egress', catalog_version = '2026.11.01', entry_count = 1, updated_at = ? WHERE workspace_id = ?",
                (_now(), workspace),
            )
            database.commit()
            _advance(page, reads, len(reads) + 1)
            expect(line).to_contain_text("2026.11.01", timeout=STATE_TIMEOUT)
            expect(panel.locator("p.sr-only[role=status]")).to_have_text(text("وصلت نتائج الإثراء", "Enrichment results arrived"))
            # Only the catalogue's section was drawn again: the unsaved domain and the keyboard are where they were.
            expect(domains).to_have_value("corp.example")
            expect(domains).to_be_focused()
            _quiet(page, reads, 30)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
