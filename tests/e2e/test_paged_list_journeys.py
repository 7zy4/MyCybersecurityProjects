"""Lists the server sends a page at a time say that more exist and load them on request: the watchlist, a case's
samples, the manager's escalated-reports inbox, and the retroactive watchlist scan of a case's logs."""

import json

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from socify.timeutils import iso_now
from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright


def _signed_in(browser, base, language, email="analyst@socify.local"):
    page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
    page.set_default_timeout(20000)
    page.add_init_script(path="node_modules/axe-core/axe.min.js")
    page.goto(base + "/login")
    page.locator("#email").fill(email)
    page.locator("#password").fill(DEMO_LOGIN_VALUE)
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/cases")
    return page


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_watchlist_says_how_many_it_shows_and_loads_the_rest(app, database, user_ids, language):
    now = iso_now()
    database.executemany(
        "INSERT INTO watchlist_entries (workspace_id, indicator_type, value, created_by, created_at, updated_at) VALUES (1, 'ip', ?, ?, ?, ?)",
        [(f"10.{index // 250}.{index % 250}.1", user_ids["analyst"], now, now) for index in range(501)],
    )
    database.commit()
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _signed_in(browser, base, language)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/threat-intel")
            watchlist = page.locator("section.panel").filter(has=page.get_by_role("heading", name=text("قائمة المراقبة", "Watchlist"), exact=True))
            rows = watchlist.locator(".paged-list tbody tr")
            expect(rows).to_have_count(500)
            expect(watchlist.locator(".paged-more [role=status]")).to_have_text(text("يُعرض 500 من 501", "Showing 500 of 501"))
            watchlist.get_by_role("button", name=text("عرض المزيد من قائمة المراقبة", "Show more of the watchlist"), exact=True).click()
            expect(rows).to_have_count(501)
            expect(watchlist.get_by_role("button", name=text("عرض المزيد من قائمة المراقبة", "Show more of the watchlist"), exact=True)).to_have_count(0)
            # The keyboard lands on the first entry that was added.
            expect(rows.nth(500)).to_be_focused()
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_retroactive_scan_carries_on_until_every_log_was_scanned(app, client, login_as, store_event, event_payload, monkeypatch, language):
    import socify.watchlist as watchlist

    login_as("analyst")
    # The first address is watched before its log reaches the team queue, which raises the alert then: the scan attaches
    # that alert and counts it apart from the one it raises for the second address.
    assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.71"}).status_code == 201
    events = [
        store_event({**event_payload, "source_type": "firewall", "source_ip": address, "title": f"Team event {address}"})
        for address in ("192.0.2.71", "192.0.2.72")
    ]
    created = client.post("/api/cases", json={"title": "Case built from the team queue", "event_ids": events})
    assert created.status_code == 201, created.json
    case_id = created.json["id"]
    assert client.post("/api/watchlist", json={"indicator_type": "ip", "value": "192.0.2.72"}).status_code == 201
    # One log per request, so the case's two logs take two presses.
    monkeypatch.setattr(watchlist, "SCAN_PAGE", 1)
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _signed_in(browser, base, language)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + f"/threat-intel?case_id={case_id}")
            start = text("فحص سجلات القضية مقابل قائمة المراقبة الآن", "Scan case logs against watchlist now")
            carry_on = text("متابعة فحص بقية السجلات", "Continue scanning the remaining logs")
            page.get_by_role("button", name=start, exact=True).click()
            expect(page.locator("[data-scan-remaining]")).to_have_text(text("بقيت سجلات لم تُفحص بعد", "Some logs are not scanned yet"))
            scan = page.get_by_role("button", name=carry_on, exact=True)
            expect(scan).to_be_visible()
            assert_accessible(page)
            scan.click()
            expect(page.get_by_role("button", name=start, exact=True)).to_be_visible()
            expect(page.locator("[data-scan-remaining]")).to_have_count(0)
            notice = page.get_by_role("button", name=start, exact=True).locator("xpath=following-sibling::*[1]")
            expect(notice).to_contain_text("2")
            expect(notice.locator(".meta-pair").filter(has_text=text("تنبيهات جديدة", "New alerts")).locator("strong")).to_have_text("1")
            attached = notice.locator("[data-scan-attached]")
            expect(attached).to_contain_text(text("تنبيهات سابقة أُرفقت بالقضية", "Earlier alerts attached to the case"))
            expect(attached.locator("strong")).to_have_text("1")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_escalated_inbox_says_how_many_it_shows_loads_the_rest_and_lists_closed_cases_on_request(app, client, login_as, database, language):
    from socify.quick_reports import QUICK_REPORT_QUESTIONS

    answers = {question["id"]: question["options"][0]["value"] for question in QUICK_REPORT_QUESTIONS}
    login_as("analyst")
    cases = []
    for index in range(27):
        made = client.post("/api/cases", json={"title": f"Escalated case {index}", "reason": "alert_review", "objective": "Establish impact"})
        assert made.status_code == 201, made.json
        assert client.post(f"/api/cases/{made.json['id']}/quick-report/escalate", json={"answers": answers}).status_code == 200
        cases.append(made.json["id"])
    database.execute("UPDATE incident_cases SET status = 'closed' WHERE id = ?", (cases[0],))
    database.commit()
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _signed_in(browser, base, language, "manager@socify.local")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/reports")
            heading = text("صندوق التقارير المصعّدة لمدير الأمن السيبراني", "Cybersecurity Manager escalated reports inbox")
            inbox = page.locator("section.panel").filter(has=page.get_by_role("heading", name=heading, exact=True))
            rows = inbox.locator(".paged-list tbody tr")
            more = inbox.get_by_role("button", name=text("عرض المزيد من التقارير المصعّدة", "Show more escalated reports"), exact=True)
            # The closed case's report waits for no decision, so the inbox leaves it out: 26 open reports, 25 a page.
            expect(rows).to_have_count(25)
            expect(inbox.locator(".paged-more [role=status]")).to_have_text(text("يُعرض 25 من 26", "Showing 25 of 26"))
            expect(inbox.get_by_text("Escalated case 0", exact=True)).to_have_count(0)
            # A plain text cell (the investigator's name) is isolated with its own direction, so a Latin name ending in
            # punctuation keeps its order in the Arabic table.
            expect(rows.first.locator("td").nth(1).locator("bdi[dir=auto]")).to_have_count(1)
            assert_accessible(page)
            more.click()
            expect(rows).to_have_count(26)
            expect(more).to_have_count(0)
            expect(rows.nth(25)).to_be_focused()
            # Asked for, the closed case's report is listed too; the count is said, and the box keeps the keyboard.
            closed = inbox.get_by_role("checkbox", name=text("إظهار تقارير القضايا المغلقة", "Show reports of closed cases"), exact=True)
            with page.expect_request(lambda request: "/api/reports/escalated?" in request.url and "include_closed=1" in request.url):
                closed.check()
            expect(inbox.locator(".paged-more [role=status]")).to_have_text(text("يُعرض 25 من 27", "Showing 25 of 27"))
            expect(page.locator("#result-status")).to_have_text(text("27 تقريرًا مصعّدًا", "27 escalated reports"))
            expect(closed).to_be_focused()
            more.click()
            expect(rows).to_have_count(27)
            expect(inbox.get_by_text("Escalated case 0", exact=True)).to_have_count(1)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_older_samples_load_under_the_newest(app, autopsy_case, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    def sample(identifier, name):
        return {
            "id": identifier,
            "evidence_id": identifier,
            "filename": name,
            "sha256": "ab" * 32,
            "size": 128,
            "created_by": 1,
            "created_at": iso_now(),
            "last_job": None,
        }

    pages = {
        None: {"items": [sample(9, "newest.bin")], "has_more": True, "next_before": 9, "policy": "quarantined; never executed"},
        "9": {"items": [sample(4, "older.bin")], "has_more": False, "next_before": None, "policy": "quarantined; never executed"},
    }

    def answer(route):
        before = route.request.url.partition("before=")[2].split("&")[0] or None
        route.fulfill(status=200, headers={"Content-Type": "application/json"}, body=json.dumps(pages[before]))

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _signed_in(browser, base, language)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route(f"**/api/cases/{autopsy_case}/samples*", answer)
            page.goto(base + f"/cases/{autopsy_case}?tab=analysis&analysis=files")
            older = page.get_by_role("button", name=text("عرض عينات أقدم", "Show older samples"), exact=True)
            expect(older).to_be_visible()
            expect(page.get_by_text("newest.bin", exact=True)).to_be_visible()
            older.click()
            expect(page.get_by_text("older.bin", exact=True)).to_be_visible()
            expect(older).to_have_count(0)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_older_imports_load_under_the_newest_page(app, autopsy_case, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    def job(identifier, name):
        return {
            "id": identifier,
            "filename": name,
            "original_filename": name,
            "status": "completed",
            "progress": 100,
            "accepted": 3,
            "rejected": 0,
            "skipped": 0,
            "active_version": True,
            "restricted": False,
            "batch_members": [],
        }

    pages = {
        "1": {"items": [job(9, "newest.json")], "total": 2, "page": 1, "page_size": 100, "has_more": True},
        "2": {"items": [job(4, "older.json")], "total": 2, "page": 2, "page_size": 100, "has_more": False},
    }

    def answer(route):
        number = route.request.url.partition("page=")[2].split("&")[0] or "1"
        route.fulfill(status=200, headers={"Content-Type": "application/json"}, body=json.dumps(pages[number]))

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _signed_in(browser, base, language)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route(f"**/api/cases/{autopsy_case}/imports*", answer)
            page.goto(base + f"/cases/{autopsy_case}?tab=logs")
            imports = page.locator("section.panel").filter(
                has=page.get_by_role("heading", name=text("أصول الاستيراد والمعالجة", "Imported originals and processing"), exact=True)
            )
            rows = imports.locator(".import-jobs tbody tr")
            expect(rows).to_have_count(1)
            expect(imports.locator(".paged-more [role=status]")).to_have_text(text("يُعرض 1 من 2", "Showing 1 of 2"))
            imports.get_by_role("button", name=text("عرض استيرادات أقدم", "Show older imports"), exact=True).click()
            expect(rows).to_have_count(2)
            expect(rows.nth(1)).to_contain_text("older.json")
            expect(rows.nth(1)).to_be_focused()
            expect(imports.locator(".paged-more")).to_have_count(0)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
