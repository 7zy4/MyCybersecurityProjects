from urllib.parse import parse_qs, urlparse

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import launch_browser, row_action, serve_app, shared_playwright


@pytest.fixture
def operational_browser(app):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA", viewport={"width": 1440, "height": 1000})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            root = f"http://127.0.0.1:{server.server_port}"
            page.goto(root + "/login")
            page.locator("input[name=email]").fill("manager@socify.local")
            page.locator("input[name=password]").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            yield page, root, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
def test_case_server_rejection_retains_editable_name_reason_objective_and_retry(operational_browser):
    page, _, errors = operational_browser
    page.get_by_role("button", name="إنشاء قضية", exact=True).click()
    dialog = page.get_by_role("dialog")
    dialog.locator("input[name=title]").fill("x")
    dialog.locator("input[name=title_en]").fill("x")
    dialog.locator("input[name=reason]").fill("مراجعة تنبيه")
    objective = "Preserve this investigator draft after a server validation error"
    dialog.locator("textarea[name=objective]").fill(objective)
    with page.expect_response(lambda response: response.url.endswith("/api/cases") and response.request.method == "POST") as rejected:
        dialog.get_by_role("button", name="حفظ", exact=True).click()
    assert rejected.value.status == 422
    dialog.get_by_role("alert").wait_for(state="visible")
    assert dialog.locator("input[name=title]").input_value() == "x"
    assert dialog.locator("input[name=reason]").input_value() == "مراجعة تنبيه"
    assert dialog.locator("textarea[name=objective]").input_value() == objective
    dialog.locator("input[name=title]").fill("Corrected incident draft")
    dialog.locator("input[name=title_en]").fill("Corrected incident draft")
    dialog.get_by_role("button", name="حفظ", exact=True).click()
    page.wait_for_url("**/cases/*")
    assert page.locator("textarea[name=objective]").input_value() == objective
    assert not errors


@pytest.mark.e2e
def test_team_list_batch_search_pagination_and_saved_timeline_filters_survive_navigation(operational_browser):
    page, _, errors = operational_browser
    created = page.evaluate(
        "async () => {const c=await api('/api/cases',{method:'POST',body:{title:'Browser saved case context',reason:'forensic_review',objective:'Verify stable case and filter navigation'}});const j=await api(`/api/cases/${c.id}/imports`,{method:'POST',body:{filename:'retained.json',content:JSON.stringify(Array.from({length:51},(_,i)=>({title:'Retained event '+i,severity:'high',event_time:'2026-10-20T10:00:00Z'})))}});return {caseId:c.id,jobId:j.id};}"
    )
    page.reload()
    cases = page.get_by_role("form", name="بحث القضايا", exact=True)
    cases.locator("input[name=q]").fill("saved case context")
    cases.get_by_role("button", name="بحث", exact=True).click()
    page.get_by_role("cell", name="Browser saved case context", exact=True).wait_for()
    page.reload()
    assert page.get_by_role("form", name="بحث القضايا").locator("input[name=q]").input_value() == "saved case context"
    page.get_by_role("link", name="فتح: Browser saved case context", exact=True).click()
    page.locator(".case-tabs").get_by_role("link", name="السجلات", exact=True).click()
    page.get_by_role("link", name=row_action("سجلات هذه النسخة"), exact=True).click()
    logs = page.get_by_role("form", name="بحث سجلات القضية", exact=True)
    logs.locator("input[name=q]").fill("Retained")
    logs.get_by_role("button", name="بحث السجلات", exact=True).click()
    page.get_by_role("link", name="السجلات التالية", exact=True).click()
    page.reload()
    assert parse_qs(urlparse(page.url).query)["page"] == ["2"]
    assert parse_qs(urlparse(page.url).query)["job_id"] == [str(created["jobId"])]
    page.locator(".case-tabs").get_by_role("link", name="الملخص", exact=True).click()
    page.locator(".case-tabs").get_by_role("link", name="السجلات", exact=True).click()
    assert page.get_by_role("form", name="بحث سجلات القضية").locator("input[name=q]").input_value() == "Retained"
    assert parse_qs(urlparse(page.url).query)["page"] == ["2"]
    page.locator(".case-tabs").get_by_role("link", name="التحقيق", exact=True).click()
    page.locator("input[name=timeline_q]").fill("Retained")
    page.locator("select[name=timeline_severity]").select_option("high")
    page.locator("input[name=timeline_start]").fill("2026-10-20T09:00")
    page.locator("input[name=timeline_end]").fill("2026-10-20T11:00")
    page.get_by_role("button", name="تطبيق الفلاتر", exact=True).click()
    page.get_by_role("button", name="حفظ منظر البحث", exact=True).click()
    dialog = page.get_by_role("dialog")
    dialog.locator("input[name=title]").fill("Retained scoped timeline view")
    dialog.get_by_role("button", name="حفظ", exact=True).click()
    page.get_by_role("button", name="Retained scoped timeline view", exact=True).wait_for()
    page.reload()
    assert page.locator("input[name=timeline_q]").input_value() == "Retained"
    assert page.locator("select[name=timeline_severity]").input_value() == "high"
    assert page.locator("input[name=timeline_start]").input_value() == "2026-10-20T09:00"
    page.locator("input[name=timeline_q]").fill("")
    page.locator("select[name=timeline_severity]").select_option("")
    page.get_by_role("button", name="تطبيق الفلاتر", exact=True).click()
    page.get_by_role("button", name="Retained scoped timeline view", exact=True).click()
    assert page.locator("input[name=timeline_q]").input_value() == "Retained"
    page.locator(".case-tabs").get_by_role("link", name="الاستجابة", exact=True).click()
    page.locator(".case-tabs").get_by_role("link", name="التحقيق", exact=True).click()
    assert page.locator("select[name=timeline_severity]").input_value() == "high"
    page.locator("#primary-nav").get_by_role("link", name="القضايا", exact=True).click()
    assert page.get_by_role("form", name="بحث القضايا").locator("input[name=q]").input_value() == "saved case context"
    assert not errors


@pytest.mark.e2e
def test_combined_timeline_renders_source_observation_action_notes_and_unknown_clock(operational_browser):
    page, root, errors = operational_browser
    case_id = page.evaluate(
        """async () => {
          const c=await api('/api/cases',{method:'POST',body:{title:'Mixed chronology browser proof',reason:'forensic_review',objective:'Preserve provenance across logs investigation response and notes'}});
          const base=`/api/cases/${c.id}`;
          await api(base+'/imports',{method:'POST',body:{filename:'mixed.json',content:JSON.stringify([{title:'Source clock first',event_time:'2026-10-20T10:00:00Z'},{title:'Unknown source clock last'}])}});
          const logs=await api(base+'/logs');
          const log=logs.items.find(item=>item.title==='Source clock first');
          const exhibit=await api(base+`/logs/${log.id}/exhibit`,{method:'POST',body:{}});
          const me=await api('/api/auth/me');
          await api(base+'/records/timeline',{method:'POST',body:{title:'Investigator observation second',event_time:'2026-10-20T10:00:00.000001Z',category:'observed',source:'Synthetic exhibited log',evidence_id:exhibit.id}});
          await api(base+'/records/response',{method:'POST',body:{title:'Containment action third',phase:'containment',status:'succeeded',performed_at:'2026-10-20T10:00:00.000002Z',performed_by:me.user.id,evidence_id:exhibit.id,details:'Document a synthetic local containment action with its retained evidence'}});
          await api(base+'/records/war_room',{method:'POST',body:{title:'Team decision fourth',body:'Retain uncertainty and source references',visibility:'team'}});
          await api(`/api/incidents/${c.id}/notes`,{method:'POST',body:{body:'Shared retained note fifth',visibility:'team'}});
          return c.id;
        }"""
    )
    page.goto(root + f"/cases/{case_id}?tab=investigation")
    page.locator(".autopsy-timeline > li").nth(5).wait_for()
    entries = page.locator(".autopsy-timeline > li")
    assert entries.count() == 6
    titles = entries.locator("h3").all_text_contents()
    for index, title in enumerate(("Source clock first", "Investigator observation second", "Containment action third", "Team decision fourth")):
        assert title in titles[index]
    assert "Shared retained note fifth" in entries.nth(4).inner_text()
    assert "Unknown source clock last" in titles[-1]
    assert "وقت ملاحظة أدخله المحقق" in entries.nth(1).inner_text()
    assert "وقت إجراء مسجل بواسطة المنفذ" in entries.nth(2).inner_text()
    assert "وقت التوثيق؛ ليس وقت وقوع الهجوم" in entries.nth(3).inner_text()
    assert "وقت الحدث غير معروف" in entries.nth(5).inner_text()
    page.locator("select[name=timeline_scope]").select_option("logs")
    page.get_by_role("button", name="تطبيق الفلاتر", exact=True).click()
    expect(page.locator(".autopsy-timeline > li")).to_have_count(2)
    page.reload()
    assert page.locator("select[name=timeline_scope]").input_value() == "logs"
    page.locator("select[name=timeline_scope]").select_option("all")
    page.get_by_role("button", name="تطبيق الفلاتر", exact=True).click()
    expect(page.locator(".autopsy-timeline > li")).to_have_count(6)
    assert not errors
