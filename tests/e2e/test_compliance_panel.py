"""An analyst records the NCA notification for a high-severity case; the countdown, the step and the controls show."""

import json
import re
from datetime import UTC, datetime, timedelta

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import assert_accessible, launch_browser, row_action, serve_app, shared_playwright


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_record_a_regulatory_step_and_read_the_deadlines(app, client, login_as, autopsy_case, database, language):
    login_as("soc_manager")
    settings = {"regulators": ["nca"], "cloud_role": "none", "deadlines": {"nca": {"initial": 60, "report": 4320, "closure": None}, "sama": {}}}
    assert client.put("/api/compliance/settings", json=settings).status_code == 200
    database.execute("UPDATE incident_cases SET severity = 'high' WHERE id = ?", (autopsy_case,))
    database.commit()
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            # A browser three hours ahead of UTC: a field read in the browser's own zone would store another time.
            context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000}, timezone_id="Asia/Riyadh")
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
            page.goto(base + f"/cases/{autopsy_case}?tab=compliance")
            assert page.evaluate("Intl.DateTimeFormat().resolvedOptions().timeZone") == "Asia/Riyadh"
            panel = page.locator("#compliance")
            expect(page.locator(".case-context-bar .compliance-badge").first).to_contain_text(text("الإشعار الأولي NCA", "Initial notification NCA"))
            expect(panel.locator(".compliance-controls")).to_contain_text("2-13-3-3")
            # No clock start recorded yet: the deadlines run from the case creation time, said as an assumption.
            assumed = text("بدء العد مفترض من وقت إنشاء القضية", "The clock start is assumed from the case creation time")
            expect(panel.locator(".compliance-clock-assumed")).to_contain_text(assumed)
            # The time itself carries the marker, drawn as a warning chip rather than text like its label.
            marker = panel.locator(".compliance-clock .compliance-clock-basis")
            expect(marker).to_have_text(text("مفترض", "Assumed"))
            expect(marker).to_have_class(re.compile(r"\bbadge\b.*\btone-attention\b"))
            # The editor never starts from the assumption: saving it as it opens cannot turn the case creation time into a
            # recorded detection time. It is typed in UTC, to the second, with the zone beside it.
            panel.locator(".compliance-clock").get_by_role("button", name=text("تعديل", "Edit"), exact=True).click()
            when = panel.locator("input[name=clock_started_at]")
            expect(when).to_have_value("")
            expect(when).to_have_attribute("step", "1")
            expect(panel.locator(".utc-field:has(input[name=clock_started_at]) .utc-field-zone")).to_have_text("UTC")
            # Ten minutes ago in UTC, to the second: the initial notification recorded below is still within its hour.
            # A time on a whole minute is shown back by the browser without its ":00", so one is never chosen.
            moment = datetime.now(UTC) - timedelta(minutes=10)
            detected = (moment - timedelta(seconds=1) if moment.second == 0 else moment).strftime("%Y-%m-%dT%H:%M:%S")
            when.fill(detected)
            editor = panel.locator("form.inline-action:has(input[name=clock_started_at])")
            editor.locator("input:not([name])").fill("Detection time from the gateway log")
            editor.get_by_role("button", name=text("حفظ", "Save"), exact=True).click()
            expect(panel.locator(".compliance-clock .compliance-clock-basis")).to_have_count(0)
            # Stored as typed, in UTC.
            stored = client.get(f"/api/cases/{autopsy_case}/compliance").json["clock_effective_at"]
            assert re.fullmatch(re.escape(detected) + r"(?:\.0+)?(?:Z|\+00:00)", stored), (stored, detected)
            # A recorded start fills the editor, seconds included, so saving it again moves nothing.
            panel.locator(".compliance-clock").get_by_role("button", name=text("تعديل", "Edit"), exact=True).click()
            expect(panel.locator("input[name=clock_started_at]")).to_have_value(detected)
            assert_accessible(page)
            gate = panel.locator(".compliance-gate").filter(has_text=text("إبلاغ الهيئة الوطنية للأمن السيبراني", "NCA notified"))
            # The step's button names the step; the form it opens takes focus, and after saving the keyboard stays in
            # the panel that was redrawn.
            gate.get_by_role("button", name=f"{text('تسجيل', 'Record')}: {text('إبلاغ الهيئة الوطنية للأمن السيبراني', 'NCA notified')}", exact=True).click()
            assert gate.evaluate("item => item.querySelector('form').contains(document.activeElement)")
            gate.get_by_role("button", name=text("تسجيل", "Record"), exact=True).last.click()
            gate = page.locator("#compliance .compliance-gate").filter(has_text=text("إبلاغ الهيئة الوطنية للأمن السيبراني", "NCA notified"))
            expect(gate.get_by_role("button", name=row_action(text("تحديث التسجيل", "Update record")))).to_be_visible()
            deadline = page.locator("#compliance .compliance-deadlines li").filter(has_text=text("الإشعار الأولي NCA", "Initial notification NCA"))
            expect(deadline).to_contain_text(text("أُنجز في الموعد", "Done on time"))
            assert page.locator("#compliance").evaluate("panel => panel.contains(document.activeElement)")
            page.set_viewport_size({"width": 390, "height": 900})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert_accessible(page)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_team_deadlines_show_the_nearest_ten_then_the_rest_and_turn_late_on_time(app, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    now = datetime.now(UTC)

    def text(ar, en):
        return ar if language == "ar" else en

    def item(index):
        # The first deadline passes thirty seconds from now; the rest are hours away.
        due = now + (timedelta(seconds=30) if index == 0 else timedelta(hours=index + 1))
        return {
            "case_id": 1000 + index,
            "reference": f"CASE-2026-{index:04d}",
            "title": f"Regulated case {index}",
            "title_en": f"Regulated case {index}",
            "regulator": "nca",
            "step": "initial",
            "status": "running",
            "due_at": due.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    deadlines = {"items": [item(index) for index in range(12)], "truncated": False}
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route(
                "**/api/compliance/deadlines*",
                lambda route: route.fulfill(status=200, headers={"Content-Type": "application/json"}, body=json.dumps(deadlines)),
            )
            page.clock.install(time=now)
            page.goto(base + "/login")
            page.locator("#email").fill("manager@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            panel = page.locator("section.panel").filter(
                has=page.get_by_role("heading", name=text("مهل الجهات التنظيمية (12)", "Regulatory deadlines (12)"), exact=True)
            )
            entries = panel.locator(".compliance-list > li")
            expect(entries).to_have_count(10)
            # The two the title counts beyond the first ten are one press away; the keyboard lands on the first of them.
            panel.get_by_role("button", name=text("عرض مهلتين أخريين", "Show 2 more deadlines"), exact=True).click()
            expect(entries).to_have_count(12)
            expect(entries.nth(10).locator("a")).to_be_focused()
            # A deadline that passes while the page is open turns from running to late in colour as well as in words.
            first = entries.first.locator(".compliance-badge")
            expect(first).not_to_have_class(re.compile(r"\bcritical\b"))
            page.clock.fast_forward(61_000)
            expect(first).to_have_class(re.compile(r"\bcritical\b"))
            expect(first.locator("time")).to_contain_text(text("متأخر", "overdue"))
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


TEAM_CATALOG = {
    "id": "team-std",
    "authority": "NCA",
    "code": "STD-1:2026",
    "name": {"ar": "معيار الفريق", "en": "Team standard"},
    "source": {"url": "https://nca.gov.sa/", "documents": ["https://nca.gov.sa/std.pdf"], "checked": "2026-11-29", "translated": ["ar"], "summarised": False},
    "controls": [
        {"id": "1", "level": "domain", "name": {"ar": "أ", "en": "A"}},
        {"id": "1-1", "level": "control", "parent": "1", "text": {"ar": "ب", "en": "B"}},
        {"id": "1-2", "level": "control", "parent": "1", "text": {"ar": "ج", "en": "C"}},
    ],
    "report_fields": [{"id": "a", "name": {"ar": "حقل", "en": "Field"}}],
}


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_dropped_control_is_marked_and_removed_by_name_adding_never_dead_ends_and_a_closed_case_takes_its_closure_report(
    app, client, login_as, autopsy_case, database, language
):
    import io

    login_as("soc_manager")
    settings = {"regulators": ["nca"], "cloud_role": "none", "deadlines": {"nca": {"initial": 60, "report": 4320, "closure": None}, "sama": {}}}
    assert client.put("/api/compliance/settings", json=settings).status_code == 200
    database.execute("UPDATE incident_cases SET severity = 'high' WHERE id = ?", (autopsy_case,))
    database.commit()
    imported = client.post(
        "/api/compliance/catalogs", data={"file": (io.BytesIO(json.dumps(TEAM_CATALOG).encode()), "catalog.json")}, content_type="multipart/form-data"
    )
    assert imported.status_code == 201, imported.json
    base = f"/api/cases/{autopsy_case}/compliance"
    view = client.get(base).json
    controls = [{key: item[key] for key in ("catalog", "id", "source", "reason")} for item in view["controls"]]
    kept = client.put(base, json={"version": view["version"], "controls": [*controls, {"catalog": "team-std", "id": "1-1", "source": "manual", "reason": ""}]})
    assert kept.status_code == 200, kept.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    def stored():
        return [
            (item["catalog"], item["id"])
            for item in json.loads(database.execute("SELECT controls FROM case_compliance WHERE case_id = ?", (autopsy_case,)).fetchone()[0])
        ]

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base_url = f"http://127.0.0.1:{server.server_port}"
            context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page = context.new_page()
            page.set_default_timeout(15000)
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base_url + "/login")
            page.locator("#email").fill("manager@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            # A new edition that drops a control a case keeps says so after the import, with both counts in words.
            page.goto(base_url + "/team")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            edition = {**TEAM_CATALOG, "controls": [TEAM_CATALOG["controls"][0], TEAM_CATALOG["controls"][2]]}
            page.locator("section.panel").filter(has_text=text("الكتالوجات", "Catalogs")).locator("input[type=file]").set_input_files(
                {"name": "catalog.json", "mimeType": "application/json", "buffer": json.dumps(edition).encode()}
            )
            expect(page.locator("#global-status")).to_have_text(
                text(
                    "استُورد الكتالوج. ضابط واحد مستخدم في قضية واحدة لم يعد في الكتالوج",
                    "Catalog imported. 1 control used in 1 case is no longer in the catalog",
                )
            )
            # On the case it is marked, shown without a name it no longer has, and removed by name.
            page.goto(base_url + f"/cases/{autopsy_case}?tab=compliance")
            panel = page.locator("#compliance")
            dropped = panel.locator(".compliance-controls li").filter(has=page.locator('[data-control-state="not-in-catalog"]'))
            expect(dropped).to_have_count(1)
            expect(dropped).to_contain_text("1-1")
            expect(dropped.locator('[data-control-state="not-in-catalog"]')).to_have_text(text("لم يعد في الكتالوج", "No longer in the catalog"))
            assert_accessible(page)
            dropped.get_by_role("button", name=f"{text('إزالة', 'Remove')}: STD-1:2026 1-1", exact=True).click()
            expect(panel.locator('[data-control-state="not-in-catalog"]')).to_have_count(0)
            assert ("team-std", "1-1") not in stored() and len(stored()) == len(controls)
            # A control list that fails to load says so in the form, and the button asks for it again.
            failed = []

            def fail_once(route):
                if failed:
                    route.continue_()
                else:
                    failed.append(route.request.url)
                    route.abort()

            page.route(re.compile(r"/api/compliance/catalogs/[^/?]+$"), fail_once)
            panel.get_by_text(text("إضافة ضابط من كتالوج", "Add a control from a catalog"), exact=True).click()
            refusal = panel.locator("details form p.notice[role=alert]")
            expect(refusal).to_contain_text(text("تعذر تحميل ضوابط الكتالوج؛ أعد المحاولة.", "The catalog's controls could not be loaded; try again."))
            add = panel.get_by_role("button", name=text("إضافة الضابط", "Add control"), exact=True)
            add.click()
            expect(refusal).to_be_hidden()
            choice = panel.locator("select[name=control]")
            expect(choice.locator("option").first).to_be_attached()
            expect(choice).to_be_focused()
            assert len(stored()) == len(controls)
            # The list leaves out what the case already has: once 1-2 is added, the team catalogue has nothing left.
            panel.locator("select[name=catalog]").select_option("team-std")
            expect(choice.locator("option")).to_have_count(1)
            expect(choice).to_have_value("1-2")
            add.click()
            expect(panel.locator(".compliance-controls")).to_contain_text("1-2")
            assert ("team-std", "1-2") in stored()
            panel.locator("select[name=catalog]").select_option("team-std")
            expect(panel.locator("select[name=control] option")).to_have_count(0)
            expect(
                panel.get_by_text(text("ضوابط هذا الكتالوج كلها مسجلة لهذه القضية.", "Every control of this catalog is already on this case."), exact=True)
            ).to_be_visible()
            # A closed case takes only its closure report: one step button, nothing else to change.
            database.execute("UPDATE incident_cases SET status = 'closed' WHERE id = ?", (autopsy_case,))
            database.commit()
            page.reload()
            gates = page.locator("#compliance .compliance-gates")
            expect(gates.get_by_role("button")).to_have_count(1)
            expect(gates.get_by_role("button")).to_have_accessible_name(
                f"{text('تسجيل', 'Record')}: {text('تقرير الإغلاق للهيئة', 'Closure report to the NCA')}"
            )
            expect(page.locator("#compliance select[name=catalog]")).to_have_count(0)
            assert_accessible(page)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_sama_figures_of_a_case_the_reader_cannot_update_are_disabled_like_its_regulators(app, client, login_as, autopsy_case, database, language):
    login_as("soc_manager")
    settings = {"regulators": ["sama"], "cloud_role": "none", "deadlines": {"nca": {}, "sama": {"initial": 60, "report": 4320, "closure": None}}}
    assert client.put("/api/compliance/settings", json=settings).status_code == 200
    database.execute("UPDATE incident_cases SET severity = 'high' WHERE id = ?", (autopsy_case,))
    database.commit()
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    figures = ("customers_impacted", "estimated_cost", "corrective_cost", "currency", "impact")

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
            page.goto(base + f"/cases/{autopsy_case}?tab=compliance")
            panel = page.locator("#compliance")
            save = panel.get_by_role("button", name=text("حفظ الأرقام", "Save figures"), exact=True)
            # An open case: the figures can be typed and saved.
            expect(save).to_be_visible()
            for name in figures:
                expect(panel.locator(f"[name={name}]")).to_be_enabled()
            # A closed case has no save action, so nothing can be typed that would then be lost.
            database.execute("UPDATE incident_cases SET status = 'closed' WHERE id = ?", (autopsy_case,))
            database.commit()
            page.reload()
            expect(panel.locator("input[name=regulator-sama]")).to_be_disabled()
            for name in figures:
                expect(panel.locator(f"[name={name}]")).to_be_disabled()
            expect(save).to_have_count(0)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
