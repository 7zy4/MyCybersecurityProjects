"""The case screens read in the page's language and keep the keyboard where the person was: an import preview, the
imports table, a new case source, the root-cause steps, the record panels, the case heading, the timeline pager, the
playbook pack, enrichment, the scope of the investigation, a YARA pack, a sample's analysis and a member's role."""

import base64
import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from playwright.sync_api import expect

from tests.e2e.browser_helpers import STATE_TIMEOUT, keep_request_interception
from tests.e2e.test_alert_review_feedback import import_alert
from tests.e2e.test_case_continuity_journeys import panel
from tests.e2e.test_detection_workflow_journeys import open_detection
from tests.e2e.test_import_mapping_decisions import keyboard_mapping
from tests.e2e.test_review_workflow import review_session
from tests.e2e.test_sample_goal_journeys import files, start_analysis, upload
from tests.e2e.test_timeline_activity_chart import call


def import_form(j):
    return j.page.get_by_role("form", name=j.text("استيراد أدلة القضية"), exact=True)


def preview(j, form, name, content):
    form.locator("input[name=file]").set_input_files({"name": name, "mimeType": "application/octet-stream", "buffer": content})
    with j.page.expect_response(lambda response: response.url.endswith("/imports/preview") and response.request.method == "POST") as answered:
        j.click("button", "معاينة السجلات والبصمة", form)
    assert answered.value.ok, answered.value.text()
    return answered.value.json()


def focused_inside(locator):
    return locator.evaluate("element => element.contains(document.activeElement)")


def store(app, statement, values):
    connection = sqlite3.connect(app.config["DATABASE"])
    with connection:
        connection.execute(statement, values)
    connection.close()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_import_preview_names_unreadable_records_and_each_file_brings_its_own_columns(app, language):
    with review_session(app, language, "import-preview-reading") as (j, _manager, _result):
        j.click("link", "السجلات")
        form = import_form(j)
        # One record read, one line the parser refused: the records are a named region read left to right, the refused
        # line is listed where it is and why, and the parser's internal marker is not shown.
        lines = b'{"title": "Gateway sign-in", "hostname": "GW-01", "timestamp": "2026-11-02T09:00:00Z"}\nnot json\n'
        answer = preview(j, form, "gateway.ndjson", lines)
        region = form.get_by_role("region", name=j.text("معاينة السجلات"), exact=True)
        expect(region).to_have_attribute("dir", "ltr")
        expect(region).to_contain_text("Gateway sign-in")
        refused = form.locator(".import-errors").filter(has_text=j.text("سجلات تعذرت قراءتها في المعاينة"))
        expect(refused.locator("li")).to_have_count(1)
        place = j.page.evaluate("format => autopsyImportPlace(format, 2)", answer["format"])
        expect(refused.locator("li")).to_contain_text(place)
        expect(refused.locator("li")).to_contain_text(j.text("سطر JSON غير صالح"))
        expect(form).not_to_contain_text("__parse_error")
        # A second file with other columns brings its own mapping choices; a mapping from a column it lacks is dropped.
        preview(j, form, "first.csv", b"when,client,summary\n2026-11-02T09:00:00Z,192.0.2.10,First file row\n")
        group = form.locator("fieldset").filter(has=j.page.locator("input[name=mapping_from]"))
        keyboard_mapping(j, group, "client", "source_ip")
        expect(group.locator("bdi")).to_have_text(["client → source_ip"])
        preview(j, form, "second.csv", b"stamp,origin,detail\n2026-11-02T10:00:00Z,192.0.2.20,Second file row\n")
        expect(group.locator("bdi")).to_have_count(0)
        keyboard_mapping(j, group, "origin", "source_ip")
        expect(group.locator("bdi")).to_have_text(["origin → source_ip"])


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_import_asked_to_stop_reads_canceling_and_is_followed_until_it_stops(app, language):
    with review_session(app, language, "import-cancel-requested") as (j, _manager, _result):
        call(
            j,
            f"/api/cases/{j.case_id}/imports",
            "POST",
            {"filename": "gateway.json", "content": json.dumps([{"title": "Gateway sign-in", "hostname": "GW-01"}])},
        )
        job = call(j, f"/api/cases/{j.case_id}/imports")["items"][0]
        store(app, "UPDATE ingestion_jobs SET status = 'cancel_requested', completed_at = NULL WHERE id = ?", (job["id"],))
        j.page.goto(j.case_url + "?tab=logs")
        j.settle()
        row = j.page.locator("tr").filter(has=j.page.get_by_role("cell", name="gateway.json", exact=True))
        expect(row.get_by_role("cell", name=j.text("جارٍ الإلغاء"), exact=True)).to_be_visible()
        # The column over the original file's download names the file, not an asset.
        original = j.page.evaluate("() => SOCifyLocale.text('الأصل', 'file')")
        assert original == ("الأصل" if language == "ar" else "Original")
        expect(j.page.get_by_role("columnheader", name=original, exact=True)).to_be_visible()
        # The stop is still under way, so the page keeps asking and shows the job once the worker has cancelled it.
        store(app, "UPDATE ingestion_jobs SET status = 'cancelled' WHERE id = ?", (job["id"],))
        cancelled = j.page.evaluate("() => autopsyImportStatus('cancelled')")
        expect(row.get_by_role("cell", name=cancelled, exact=True)).to_be_visible(timeout=STATE_TIMEOUT)


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_new_case_source_reads_its_address_left_to_right_and_hands_the_keyboard_back(app, monkeypatch, language):
    monkeypatch.delenv("SOCIFY_SOURCE_ALLOWLIST", raising=False)
    with review_session(app, language, "case-source-dialog") as (j, manager, _result):
        manager.login("manager@socify.local")
        manager.page.goto(j.case_url + "?tab=logs")
        manager.settle()
        manager.page.locator("summary").filter(has_text=manager.text("إضافة مصدر SIEM")).click()
        form = manager.page.get_by_role("form", name=manager.text("ربط SIEM مباشر"), exact=True)
        form.locator("input[name=name]").fill("Identity gateway records")
        with manager.page.expect_response(lambda response: response.url.endswith("/siem-connectors") and response.request.method == "POST") as answered:
            manager.click("button", "إنشاء موصل SIEM مباشر", form)
        created = answered.value.json()
        dialog = manager.page.get_by_role("dialog")
        # The address keeps its leading slash in an Arabic sentence: it is its own left-to-right run.
        address = dialog.locator("p bdi[dir=ltr]")
        expect(address).to_have_text(created["ingest_url"])
        assert created["ingest_url"].startswith("/")
        expect(dialog.locator("pre")).to_have_attribute("dir", "ltr")
        # The case was redrawn under the dialog: closing it hands the keyboard to the page, not to a control that is gone.
        manager.click("button", "إغلاق", dialog)
        expect(manager.page.get_by_role("dialog")).to_have_count(0)
        assert manager.page.evaluate("document.activeElement !== document.body && document.getElementById('workspace').contains(document.activeElement)")


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_root_cause_steps_are_numbered_limited_and_deleted_only_once_confirmed(app, language):
    with review_session(app, language, "root-cause-steps") as (j, _manager, _result):
        j.click("link", "التحقيق")
        add_label = j.page.evaluate("autopsyRecordAction('root_cause')")
        assert add_label == ("إضافة سبب جذري" if language == "ar" else "Add root cause")
        j.page.get_by_role("button", name=add_label, exact=True).click()
        dialog = j.page.get_by_role("dialog", name=add_label, exact=True)
        add = dialog.get_by_role("button", name=j.text("إضافة سؤال لماذا"), exact=True)
        for _ in range(3):
            add.click()
        steps = dialog.locator("fieldset.why-step")
        question = j.page.evaluate("n => SOCifyLocale.template`السؤال ${n}`", 2)
        expect(steps.locator("legend")).to_have_text([j.page.evaluate("n => SOCifyLocale.template`السؤال ${n}`", n) for n in (1, 2, 3)])
        remove = steps.nth(1).get_by_role("button", name=f"{j.text('حذف الخطوة')}: {question}", exact=True)
        steps.nth(1).get_by_label(j.text("الإجابة"), exact=True).fill("The gateway kept a reused service password")
        asked = []
        j.page.once("dialog", lambda prompt: (asked.append(prompt.message), prompt.dismiss()))
        remove.click()
        assert asked == [j.text("حذف هذه الخطوة وما كُتب فيها؟")]
        expect(steps).to_have_count(3)
        j.page.once("dialog", lambda prompt: prompt.accept())
        remove.click()
        expect(steps).to_have_count(2)
        # The step that followed takes the deleted one's number and the keyboard.
        expect(steps.locator("legend")).to_have_text([j.page.evaluate("n => SOCifyLocale.template`السؤال ${n}`", n) for n in (1, 2)])
        expect(steps.nth(1).locator("input").first).to_be_focused()
        # An unwritten step goes without a question.
        steps.nth(1).get_by_role("button", name=f"{j.text('حذف الخطوة')}: {question}", exact=True).click()
        expect(steps).to_have_count(1)
        expect(add).to_be_focused()
        # The server keeps ten steps: the tenth disables the button, says why, and keeps the keyboard in the new step.
        for _ in range(9):
            add.click()
        expect(steps).to_have_count(10)
        expect(add).to_be_disabled()
        limit = dialog.get_by_text(j.text("بلغ التحليل الحد الأعلى: 10 أسئلة"), exact=True)
        expect(limit).to_be_visible()
        expect(add).to_have_accessible_description(j.text("بلغ التحليل الحد الأعلى: 10 أسئلة"))
        expect(steps.nth(9).locator("input").first).to_be_focused()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_record_panels_name_one_record_and_show_more_hands_the_keyboard_to_what_arrived(app, language):
    with review_session(app, language, "record-panel-names") as (j, _manager, _result):
        for number in range(1, 27):
            call(j, f"/api/cases/{j.case_id}/records/war_room", "POST", {"title": f"Team note {number:02d}", "body": "Shift decision", "visibility": "team"})
        j.click("link", "التحقيق")
        add = ("إضافة فرضية", "تعديل الفرضية") if language == "ar" else ("Add hypothesis", "Edit hypothesis")
        j.page.get_by_role("button", name=add[0], exact=True).click()
        dialog = j.page.get_by_role("dialog", name=add[0], exact=True)
        dialog.locator("input[name=title]").fill("Reused service password")
        dialog.locator("textarea[name=statement]").fill("The gateway account reused a service password")
        dialog.locator("input[name=assessment]").fill(j.page.evaluate("autopsyLabel('open')"))
        j.click("button", "حفظ", dialog)
        card = j.page.locator(".record-card").filter(has=j.page.get_by_role("heading", name="Reused service password", exact=True))
        j.click("button", "تعديل", card)
        expect(j.page.get_by_role("dialog", name=add[1], exact=True)).to_be_visible()
        j.page.keyboard.press("Escape")
        expect(j.page.get_by_role("dialog")).to_have_count(0)
        note = ("إضافة ملاحظة", "Add note")[language == "en"]
        expect(j.page.get_by_role("button", name=note, exact=True)).to_be_visible()
        # The last page of notes arrives and the button goes: the keyboard moves to the first note it brought.
        more = j.page.get_by_role("button", name=j.text("عرض المزيد"), exact=True).filter(visible=True)
        expect(more).to_have_count(1)
        more.focus()
        more.press("Enter")
        expect(more).to_have_count(0)
        arrived = j.page.locator(".record-card").filter(has=j.page.get_by_role("heading", name="Team note 01", exact=True))
        expect(arrived).to_be_focused()


@pytest.mark.e2e
def test_a_case_title_and_objective_read_in_their_own_direction(app):
    with review_session(app, "ar", "case-heading-direction", create_case=False) as (j, _manager, _result):
        created = call(j, "/api/cases", "POST", {"title": "Phishing at HQ?", "reason": "alert_review", "objective": "Contain the HQ mailbox?"})
        j.page.goto(f"{j.base}/cases/{created['id']}")
        j.settle()
        heading = j.page.locator("#workspace h1")
        expect(heading).to_have_text("Phishing at HQ?")
        expect(heading).to_have_attribute("data-user-content", "true")
        expect(heading).to_have_attribute("dir", "auto")
        overview = j.page.get_by_role("heading", name="هدف التحقيق", exact=True)
        expect(overview).to_have_js_property("tagName", "H2")
        objective = j.page.locator("p[data-user-content]").filter(has_text="Contain the HQ mailbox?")
        expect(objective).to_have_attribute("dir", "auto")
        # A case waiting for approval shows its request under the same heading.
        app.config["REQUIRE_CASE_APPROVAL"] = True
        waiting = call(j, "/api/cases", "POST", {"title": "VPN at HQ?", "reason": "alert_review", "objective": "Scope the remote access"})
        j.page.goto(f"{j.base}/cases/{waiting['id']}")
        j.settle()
        heading = j.page.locator(".intake-view h1")
        expect(heading).to_have_text("VPN at HQ?")
        expect(heading).to_have_attribute("dir", "auto")


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_timeline_pager_keeps_the_keyboard_and_says_which_page_it_shows(app, language):
    with review_session(app, language, "timeline-pager-focus") as (j, _manager, _result):
        rows = [
            {"title": f"Gateway sample {index:03d}", "timestamp": f"2026-11-02T{index // 60:02d}:{index % 60:02d}:00Z", "hostname": "GW-01"}
            for index in range(110)
        ]
        call(j, f"/api/cases/{j.case_id}/imports", "POST", {"filename": "gateway.json", "content": json.dumps(rows)})
        j.page.goto(j.case_url + "?tab=investigation&timeline_scope=logs")
        j.settle()
        timeline = panel(j, "الخط الزمني الموحد للسجلات")
        following = timeline.get_by_role("button", name=j.text("التالي"), exact=True)
        following.focus()
        following.press("Enter")
        j.settle()
        expect(following).to_be_focused()
        counted = j.page.evaluate("() => countText(110, ITEM_FORMS)")
        expect(j.page.locator("#result-status")).to_have_text(f"{counted}، الصفحة 2" if language == "ar" else f"{counted}, page 2")
        # The last page has no next button: the keyboard goes to the panel, never to the page's start.
        following.press("Enter")
        j.settle()
        expect(following).to_have_count(0)
        assert focused_inside(timeline)


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_playbook_pack_counts_what_it_added_in_sentences_of_their_own(app, language):
    with review_session(app, language, "playbook-pack-counts", create_case=False) as (j, manager, _result):
        manager.login("manager@socify.local")
        manager.nav("الكتيبات")
        manager.click("button", "إضافة كتيبات SOCify")
        added = "أُضيفت 8 كتيبات منشورة" if language == "ar" else "Added 8 published playbooks"
        expect(manager.page.locator("#global-status")).to_have_text(added)
        manager.click("button", "التحقق من تحديث كتيبات SOCify")
        expect(manager.page.locator("#global-status")).to_have_text(manager.text("كتيبات SOCify محدثة"))


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_enriching_an_indicator_from_its_dialog_closes_it_and_says_the_run_finished(app, language):
    with review_session(app, language, "case-indicator-enrichment") as (j, _manager, _result):
        records = [{"title": "Gateway connection", "source_ip": "192.0.2.45", "hostname": "GW-01", "timestamp": "2026-11-02T09:00:00Z"}]
        call(j, f"/api/cases/{j.case_id}/imports", "POST", {"filename": "gateway.json", "content": json.dumps(records)})
        open_detection(j)
        row = j.page.locator("tr").filter(has=j.page.get_by_role("cell", name="192.0.2.45", exact=True))
        j.click("button", "تفاصيل الإثراء", row)
        dialog = j.page.get_by_role("dialog")
        j.click("button", "إثراء محلي بالإصدارات الحالية", dialog)
        expect(j.page.get_by_role("dialog")).to_have_count(0)
        expect(j.page.locator("#global-status")).to_have_text(j.text("اكتمل الإثراء"))
        assert j.page.evaluate("document.activeElement !== document.body")


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_the_earliest_observation_reads_as_named_facts(app, language):
    with review_session(app, language, "earliest-observation") as (j, _manager, _result):

        def observation():
            j.page.goto(j.case_url + "?tab=response")
            j.settle()
            scope = j.page.locator("details").filter(has=j.page.locator("summary", has_text=j.text("نطاق الفحص وحدوده")))
            scope.locator("summary").first.click()
            earliest = scope.locator("details").filter(has=j.page.locator("summary", has_text=j.text("أقدم ملاحظة وأدلتها")))
            earliest.locator("summary").click()
            return earliest

        earliest = observation()
        expect(earliest).to_contain_text(j.text("لا ملاحظة محفوظة"))
        expect(earliest).not_to_contain_text("null")
        base = f"/api/cases/{j.case_id}"
        call(
            j,
            base + "/imports",
            "POST",
            {"filename": "gateway.json", "content": json.dumps([{"title": "Gateway sign-in", "timestamp": "2026-11-02T09:00:00Z"}])},
        )
        log = call(j, base + "/logs")["items"][0]
        exhibit = call(j, base + f"/logs/{log['id']}/exhibit", "POST", {})
        asset = call(j, base + "/records/asset", "POST", {"name": "Identity gateway", "type": "web_server", "role": "affected"})
        body = {
            "title": "First evidenced sign-in",
            "asset_id": asset["id"],
            "evidence_id": exhibit["id"],
            "first_observed_at": "2026-11-02T09:00:00Z",
            "confidence": 70,
            "limitations": "The gateway keeps 30 days of records",
        }
        call(j, base + "/records/foothold", "POST", body)
        earliest = observation()
        facts = earliest.get_by_role("table", name=j.text("أقدم ملاحظة وأدلتها"), exact=True)
        expect(facts).to_contain_text("Identity gateway")
        expect(facts).to_contain_text("The gateway keeps 30 days of records")
        expect(facts.locator("time")).to_have_count(1)
        for internal in ("asset_id", "evidence_id", "first_observed_at", "null", "2026-11-02T09:00:00"):
            expect(earliest).not_to_contain_text(internal)


@pytest.mark.e2e
def test_a_saved_yara_pack_whose_list_could_not_refresh_says_it_was_saved(app):
    with review_session(app, "ar", "yara-reload-failure", create_case=False) as (j, manager, _result):
        manager.login("manager@socify.local")
        manager.nav("مكتبة القواعد")
        page = manager.page
        yara = panel(manager, "حزم YARA المحلية")
        yara.get_by_label("ملف قواعد YARA", exact=True).set_input_files(
            {"name": "synthetic.yar", "mimeType": "text/plain", "buffer": b'rule Browser_Test { strings: $a = "SOCIFY_BROWSER_MARKER" condition: $a }'}
        )
        fixtures = {"positive": [base64.b64encode(b"SOCIFY_BROWSER_MARKER").decode()], "negative": [base64.b64encode(b"Unrelated synthetic bytes").decode()]}
        yara.get_by_label("أمثلة YARA الاصطناعية", exact=True).set_input_files(
            {"name": "fixtures.json", "mimeType": "application/json", "buffer": json.dumps(fixtures).encode()}
        )
        for name, value in (
            ("name", "Browser YARA pack"),
            ("version", "1"),
            ("origin", "Internal synthetic fixture"),
            ("license", "Synthetic test permission"),
        ):
            yara.locator(f"input[name={name}]").fill(value)
        # The pack is stored; the library's first read after it fails.
        keep_request_interception(page)
        page.route("**/api/autopsy/intelligence", lambda route: route.abort(), times=1)
        with page.expect_response(lambda response: response.request.method == "POST" and response.url.endswith("/api/autopsy/yara")) as saved:
            manager.click("button", "حفظ", yara)
        assert saved.value.status == 201
        expect(yara.get_by_role("alert").filter(visible=True)).to_have_text("حُفظت الحزمة. تعذر تحديث القائمة؛ أعد المحاولة.")
        assert "Browser YARA pack" in [item["name"] for item in call(manager, "/api/autopsy/yara")["items"]]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_sample_analysis_that_could_not_be_read_offers_a_retry_and_keeps_its_status_line(app, language):
    with review_session(app, language, "sample-job-refresh") as (j, _manager, _result):
        files(j)
        upload(j, quarantine=True)
        start_analysis(j)
        dialog = j.page.get_by_role("dialog").last
        status = dialog.locator(".sample-job > [role=status]")
        expect(status).to_have_text(j.text("بانتظار المعالجة"))
        status.evaluate("element => { element.dataset.kept = 'yes'; }")
        # The keyboard is on a control the failed read takes away: it stays in the dialog.
        dialog.get_by_role("button", name=j.row_action("إلغاء المعالجة")).focus()
        reading = {"fails": True}

        def lose(route):
            if route.request.method == "GET" and reading["fails"]:
                route.abort()
            else:
                route.fallback()

        keep_request_interception(j.page)
        j.page.route("**/api/cases/*/jobs/*", lose)
        retry = dialog.get_by_role("button", name=j.text("إعادة المحاولة"), exact=True)
        expect(retry).to_be_visible(timeout=STATE_TIMEOUT)
        kept = dialog.locator(".sample-job > [role=status][data-kept=yes]")
        expect(kept).not_to_have_text(j.text("بانتظار المعالجة"))
        assert focused_inside(dialog)
        reading["fails"] = False
        retry.click()
        # The same status line says the state again.
        expect(kept).to_have_text(j.text("بانتظار المعالجة"))
        expect(retry).to_have_count(0)


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_choosing_the_role_a_member_already_holds_says_nothing_changed(app, language):
    with review_session(app, language, "same-role-choice", create_case=False) as (j, manager, _result):
        manager.login("manager@socify.local")
        manager.nav("الفريق")
        member = next(item for item in call(manager, "/api/team")["members"] if item["email"] == "analyst@socify.local")
        row = manager.page.locator("tr").filter(has=manager.page.get_by_role("cell", name="analyst@socify.local", exact=True))
        manager.click("button", "إدارة العضو", row)
        form = manager.page.get_by_role("dialog").locator("form").filter(has=manager.page.locator("input[name=role]"))
        form.locator("input[name=role]").fill(manager.page.evaluate("value => autopsyLabel(value)", member["role"]))
        manager.click("button", "حفظ", form)
        expect(manager.page.get_by_role("dialog")).to_have_count(0, timeout=STATE_TIMEOUT)
        said = f"يحمل {member['name']} هذا الدور مسبقًا؛ لم يتغير شيء" if language == "ar" else f"{member['name']} already holds this role; nothing changed"
        expect(manager.page.locator("#global-status")).to_have_text(said)


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_suppressed_notification_and_the_quick_report_questions_read_in_the_page_language(app, language):
    with review_session(app, language, "suppression-and-questions") as (j, _manager, _result):
        alert = import_alert(j)
        until = (datetime.now(UTC) + timedelta(days=1)).isoformat().replace("+00:00", "Z")
        review = {"version": alert["review_version"], "verdict": "false_positive", "attack_outcome": "blocked", "group": "", "suppressed_until": until}
        call(j, f"/api/cases/{j.case_id}/alerts/{alert['id']}", "PATCH", {**review, "reason": "Expected maintenance traffic in this case"})
        open_detection(j)
        expect(j.page.locator("main")).to_contain_text("إشعار مخفي مؤقتًا" if language == "ar" else "Notification temporarily suppressed")
        # A question keeps its number in both languages; its English reads in sentence case.
        j.click("link", "التقارير والمراجعة")
        question = "1. تصنيف الحادثة" if language == "ar" else "1. Incident classification"
        expect(j.page.get_by_label(question, exact=True)).to_be_visible()
