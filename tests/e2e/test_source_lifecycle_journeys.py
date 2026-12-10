"""Operate an existing source through the interface without creating replacement sources."""

import json
import sqlite3

import pytest
from playwright.sync_api import expect

from tests.e2e.test_review_workflow import review_session
from tests.e2e.test_source_goal_journeys import create_case_source, send_records, visible_logs


def source_row(journey):
    panel = journey.page.locator("section.panel").filter(has=journey.page.get_by_role("heading", name=journey.text("ربط SIEM مباشر بالقضية"), exact=True))
    return panel.get_by_role("row").filter(has=journey.page.get_by_role("cell", name="Identity gateway records", exact=True))


def closed_case_pull_refusal(journey, case_id, connector):
    """On a closed case the source row stays listed but offers no pull, and the server refuses a pull sent anyway, before
    anything is fetched. Returns the refusal's status and error code."""
    row = source_row(journey)
    expect(row).to_be_visible()
    expect(row.get_by_role("button", name=journey.row_action("سحب السجلات الآن"))).to_have_count(0)
    refused = journey.page.evaluate(
        """async ([caseId, sourceId]) => {
            try { await api(`/api/cases/${caseId}/siem-connectors/${sourceId}/pull`, { method: "POST", body: {} }); return null; }
            catch (error) { return [error.status, error.code]; }
        }""",
        [case_id, connector["id"]],
    )
    assert refused == [409, "CASE_CLOSED"], refused
    return refused


def source_actions(journey):
    row = source_row(journey)
    row.locator("summary").filter(has_text=journey.text("إدارة المصدر")).click()
    return row


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
@pytest.mark.parametrize(
    "scenario",
    [
        "source-rotate-key",
        "source-disable-retains-evidence",
        "source-resume-delivery",
        "source-cancel-rotation",
        "source-cancel-disable",
        "source-rename",
        "source-analyst-management",
    ],
)
def test_source_owner_can_manage_delivery_without_losing_retained_records(app, language, scenario):
    with review_session(app, language, scenario) as (j, manager, result):
        connector = create_case_source(j, manager)
        payload = json.dumps({"events": [{"external_id": "lifecycle-001", "title": "Retained gateway record", "hostname": "ID-GATEWAY"}]}).encode()
        assert send_records(j.base, connector, payload)[1]["accepted"] == 1
        if scenario == "source-analyst-management":
            visible_logs(j)
            expect(j.page.get_by_role("button", name=j.row_action("تجديد مفتاح الإرسال"))).to_have_count(0)
            expect(j.page.get_by_role("button", name=j.row_action("إيقاف استقبال السجلات"))).to_have_count(0)
            # Nor may the analyst set up another source for the case.
            expect(j.page.locator("summary").filter(has_text=j.text("إضافة مصدر SIEM"))).to_have_count(0)
            result["outcomes"] = ["analyst retains evidence access", "source management follows the existing manager permission"]
            return
        manager.page.goto(j.case_url + "?tab=logs")
        manager.settle()
        row = source_actions(manager)
        if scenario in {"source-rotate-key", "source-cancel-rotation"}:
            manager.page.once("dialog", lambda dialog: dialog.dismiss() if scenario == "source-cancel-rotation" else dialog.accept())
            if scenario == "source-cancel-rotation":
                manager.click("button", "تجديد مفتاح الإرسال", row)
                assert send_records(j.base, connector, payload)[1]["skipped"] == 1
            else:
                with manager.page.expect_response(lambda response: response.url.endswith("/rotate-key") and response.request.method == "POST") as changed:
                    manager.click("button", "تجديد مفتاح الإرسال", row)
                updated = changed.value.json()
                dialog = manager.page.get_by_role("dialog")
                expect(dialog.locator("pre")).to_contain_text(updated["ingest_key"])
                manager.click("button", "إغلاق", dialog)
                assert send_records(j.base, connector, payload)[0] == 401
                assert send_records(j.base, connector, payload, token=updated["ingest_key"])[1]["skipped"] == 1
                assert updated["ingest_key"] not in manager.page.locator("body").inner_text()
        elif scenario == "source-rename":
            manager.click("button", "تعديل المصدر", row)
            dialog = manager.page.get_by_role("dialog")
            dialog.locator("input[name=name]").fill("Identity gateway — reviewed")
            manager.click("button", "حفظ", dialog)
            expect(manager.page.get_by_role("cell", name="Identity gateway — reviewed", exact=True)).to_be_visible()
            assert send_records(j.base, connector, payload)[1]["skipped"] == 1
        else:
            manager.page.once("dialog", lambda dialog: dialog.dismiss() if scenario == "source-cancel-disable" else dialog.accept())
            manager.click("button", "إيقاف استقبال السجلات", row)
            if scenario == "source-cancel-disable":
                assert send_records(j.base, connector, payload)[1]["skipped"] == 1
            else:
                expect(source_row(manager)).to_contain_text(manager.text("متوقف"))
                assert send_records(j.base, connector, payload)[0] == 401
                if scenario == "source-resume-delivery":
                    row = source_actions(manager)
                    manager.click("button", "استئناف استقبال السجلات", row)
                    expect(source_row(manager)).to_contain_text(manager.text("بانتظار السجلات"))
                    assert send_records(j.base, connector, payload)[1]["skipped"] == 1
                    next_payload = json.dumps({"events": [{"external_id": "lifecycle-002", "title": "New gateway record"}]}).encode()
                    assert send_records(j.base, connector, next_payload)[1]["accepted"] == 1
        assert visible_logs(manager)["total"] == (2 if scenario == "source-resume-delivery" else 1)
        sources = manager.page.evaluate("id => api(`/api/cases/${id}/siem-connectors`)", j.case_id)["items"]
        assert len(sources) == 1 and sources[0]["id"] == connector["id"]
        assert "ingest_key" not in sources[0]
        for width in (390, 1440):
            manager.page.set_viewport_size({"width": width, "height": 1000})
            assert manager.page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        result["outcomes"] = [scenario, "retained records preserved", "same source reused", "no credential exposed in the persistent view"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_sender_retry_does_not_invalidate_the_investigators_report(app, language):
    with review_session(app, language, "source-retry-report-freshness") as (j, manager, result):
        connector = create_case_source(j, manager)
        payload = json.dumps({"events": [{"title": "Retained identity result", "hostname": "ID-GATEWAY"}]}).encode()
        assert send_records(j.base, connector, payload)[1]["accepted"] == 1
        j.click("link", "التقارير والمراجعة")
        j.click("button", "إعداد تقرير جديد")
        expect(j.page.locator(".report-revision")).to_have_count(1)
        before = j.state()
        assert send_records(j.base, connector, payload)[1]["skipped"] == 1
        j.page.reload()
        j.settle()
        expect(j.page.locator(".report-revision")).not_to_contain_text(j.text("تغيرت القضية بعد إعداد هذا التقرير"))
        after = j.state()
        assert after["version"] == before["version"]
        assert len(after["evidence"]) == len(before["evidence"]) == 1
        assert len(j.page.evaluate("id => api(`/api/cases/${id}/imports`)", j.case_id)["items"]) == 1
        result["outcomes"] = ["delivery retry acknowledged", "no duplicated evidence or import", "case and report stay current when evidence is unchanged"]


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
@pytest.mark.parametrize("scenario", ["source-retire", "source-credential-on-new-address"])
def test_a_source_is_retired_after_a_warning_and_a_new_address_asks_for_its_credential(app, language, scenario):
    with review_session(app, language, scenario) as (j, manager, result):
        connector = create_case_source(j, manager)
        payload = json.dumps({"events": [{"external_id": "retire-001", "title": "Retained gateway record", "hostname": "ID-GATEWAY"}]}).encode()
        assert send_records(j.base, connector, payload)[1]["accepted"] == 1
        if scenario == "source-credential-on-new-address":
            database = sqlite3.connect(app.config["DATABASE"])
            with database:
                database.execute(
                    "UPDATE event_sources SET endpoint = 'https://siem.example/api/events', credential_ciphertext = 'sealed', credential_configured = 1 WHERE id = ?",
                    (connector["id"],),
                )
            database.close()
        manager.page.goto(j.case_url + "?tab=logs")
        manager.settle()
        # The ingest path is machine text: it reads left to right in either language.
        expect(source_row(manager).locator('bdi[dir="ltr"]').filter(has_text=f"/api/sources/{connector['id']}/ingest")).to_be_visible()
        row = source_actions(manager)
        if scenario == "source-retire":
            asked = []
            manager.page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.dismiss()))
            manager.click("button", "إنهاء المصدر نهائيًا", row)
            assert asked and "Identity gateway records" in asked[0], asked
            assert manager.text("لا يمكن التراجع") in asked[0] or "cannot be undone" in asked[0], asked
            assert send_records(j.base, connector, payload)[1]["skipped"] == 1
            manager.page.once("dialog", lambda dialog: dialog.accept())
            manager.click("button", "إنهاء المصدر نهائيًا", row)
            retired = source_row(manager)
            expect(retired.locator('[data-source-state="retired"]')).to_have_text(manager.text("أُنهي"))
            expect(retired.locator("summary")).to_have_count(0)
            # A retired source has no key left: its collector gets the refusal any wrong key gets.
            status, refused = send_records(j.base, connector, payload)
            assert (status, refused["error"]["code"]) == (401, "INVALID_SOURCE_KEY"), refused
            assert visible_logs(manager)["total"] == 1
            result["outcomes"] = [scenario, "retire confirmed with the source named", "retired state shown", "records kept"]
            return
        manager.click("button", "تعديل المصدر", row)
        dialog = manager.page.get_by_role("dialog")
        credential = dialog.locator("input[name=credential]")
        hint = dialog.locator("#" + credential.get_attribute("aria-describedby"))
        expect(hint).to_be_hidden()
        expect(credential).not_to_have_attribute("required", "")
        dialog.locator("input[name=endpoint]").fill("https://other-siem.example/api/events")
        # A new address with a stored credential: the credential is asked for again, or its removal.
        expect(hint).to_be_visible()
        expect(credential).to_have_attribute("required", "")
        dialog.locator("input[name=remove_credential]").check()
        expect(credential).to_be_disabled()
        expect(credential).not_to_have_attribute("required", "")
        manager.click("button", "إغلاق", dialog)
        result["outcomes"] = [scenario, "credential required for a new address", "removal offered instead"]
