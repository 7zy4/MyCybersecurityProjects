"""Observed case-scope tasks with real intake and interface-only business writes."""

import json
import re

import pytest
from playwright.sync_api import expect

from tests.e2e.browser_helpers import assert_accessible
from tests.e2e.test_review_workflow import ARTIFACTS, ReviewJourney, review_session

PRIMARY = "Authorized maintenance investigation"
SECOND = "Email gateway correlation"
AWAITS_ANOTHER_MANAGER = "طلبك بانتظار اعتماد مدير آخر في الفريق؛ يمكنك سحبه برفضه"


def approve(j):
    j.page.locator("textarea[name=review_reason]").fill("Investigation approved for the documented evidence and scope.")
    j.click("button", "حفظ قرار المدير")


def open_card(j, title):
    # Each card's Open link is named with its case.
    j.page.locator(".case-selection-card").filter(has_text=title).get_by_role("link", name=f"{j.text('فتح')}: {title}", exact=True).click()
    j.settle()


def approve_as_administrator(manager, title):
    """The team's other manager, the administrator, approves the request from their own session."""
    page = manager.page.context.browser.new_page(locale=manager.page.evaluate("navigator.language"), viewport={"width": 1440, "height": 1000})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    administrator = ReviewJourney(page, manager.base, manager.steps)
    try:
        administrator.login("admin@socify.local")
        open_card(administrator, title)
        approve(administrator)
        expect(page.get_by_role("button", name=administrator.text("بدء التحقيق في هذه القضية"), exact=True)).to_be_visible()
    finally:
        page.close()
    assert not errors, errors


def prepare_pair(j, manager):
    manager.login("manager@socify.local")
    open_card(manager, PRIMARY)
    approve(manager)
    manager.nav("القضايا")
    manager.click("button", "إنشاء قضية")
    dialog = manager.page.get_by_role("dialog")
    dialog.locator("input[name=title]").fill(SECOND)
    dialog.locator("input[name=title_en]").fill(SECOND)
    manager.click("button", "حفظ", dialog)
    manager.page.wait_for_url("**/cases/*")
    second = int(re.search(r"/cases/(\d+)", manager.page.url)[1])
    # The team has another manager, the administrator, so the manager's own request waits for them: the page says so and
    # leaves the manager only withdrawing it, instead of an approval the server refuses.
    expect(manager.page.get_by_text(manager.text(AWAITS_ANOTHER_MANAGER), exact=True)).to_be_visible()
    expect(manager.page.locator("select[name=decision] option")).to_have_count(1)
    expect(manager.page.locator("select[name=decision]")).to_have_value("rejected")
    approve_as_administrator(manager, SECOND)
    manager.nav("القضايا")
    open_card(manager, PRIMARY)
    manager.click("button", "بدء التحقيق في هذه القضية")
    panel = manager.page.locator("section.panel").filter(has=manager.page.get_by_role("heading", name=manager.text("ربط قضية ذات صلة"), exact=True))
    panel.locator("summary").click()
    form = manager.page.locator("form").filter(has=manager.page.locator("[name=related_case_id]"))
    form.locator("[name=reason]").fill("The same identity activity appears in both retained sources.")
    return second, form


def search(j, query):
    form = j.page.get_by_role("form", name=j.text("بحث القضايا"))
    form.locator("[name=q]").fill(query)
    j.click("button", "بحث", form)


def upload(j, name, title):
    j.nav("السجلات")
    j.page.locator("input[name=file]").set_input_files(
        {
            "name": name,
            "mimeType": "application/json",
            "buffer": json.dumps([{"title": title, "hostname": name.upper(), "timestamp": "2026-11-02T10:00:00Z"}]).encode(),
        }
    )
    j.click("button", "استيراد وفحص فوري")
    expect(j.page.get_by_role("cell", name=title, exact=True)).to_be_visible()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
@pytest.mark.parametrize("scenario", ["scope-search-pair-selection", "scope-related-pair", "scope-relationship-wrong-target-recovery"])
def test_related_scope_goal(app, language, scenario):
    app.config.update(REQUIRE_CASE_APPROVAL=True, REQUIRE_INVESTIGATION_SELECTION=True, DEMO_MODE=False)
    with review_session(app, language, scenario) as (j, manager, result):
        second, form = prepare_pair(j, manager)
        note = form.locator("[name=reason]").input_value()
        if scenario == "scope-relationship-wrong-target-recovery":
            for invalid in [j.case_id, 999999]:
                form.locator("[name=related_case_id]").fill(str(invalid))
                manager.click("button", "حفظ", form)
                expect(form.locator("[name=reason]")).to_have_value(note)
                assert manager.page.evaluate("() => api('/api/cases')")["items"][0]["related_case_ids"] == []
            result["outcomes"] = ["self and unavailable target rejected without a partial relationship", "relationship reason preserved for correction"]
        form.locator("[name=related_case_id]").fill(str(second))
        manager.click("button", "حفظ", form)
        cases = manager.page.evaluate("() => api('/api/cases')")["items"]
        assert next(c for c in cases if c["id"] == j.case_id)["related_case_ids"] == [second]
        if scenario == "scope-relationship-wrong-target-recovery":
            expect(form.get_by_role("alert")).to_be_hidden()
            expect(manager.page.locator("#global-message")).to_have_class("global-message success")
            result["outcomes"].append("corrected approved target linked successfully")
            return
        page = manager.page.context.browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
        page.on("pageerror", lambda error: result["browser_errors"].append(str(error)))
        page.add_init_script(path="node_modules/axe-core/axe.min.js")
        peer = ReviewJourney(page, j.base, result["steps"])
        peer.case_id = j.case_id
        try:
            peer.login("manager@socify.local")
            if scenario == "scope-search-pair-selection":
                search(peer, PRIMARY)
            page.get_by_role("checkbox", name=PRIMARY, exact=True).check()
            if scenario == "scope-search-pair-selection":
                search(peer, SECOND)
                # A selected case must remain identifiable when it leaves the result page.
                expect(page.locator("#workspace")).to_contain_text(PRIMARY)
            page.get_by_role("checkbox", name=SECOND, exact=True).check()
            assert_accessible(page)
            for width in [390, 1440]:
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
                page.screenshot(path=str(ARTIFACTS / f"{scenario}-{language}-selection-{width}.png"), full_page=True)
            peer.click("button", "بدء التحقيق")
            assert page.evaluate("() => api('/api/investigation-selection')")["case_ids"] == [j.case_id, second]
            upload(peer, "identity-scope.json", "Identity evidence only")
            # Choosing in the active case list only chooses; Open opens the case.
            page.get_by_role("combobox", name=peer.text("القضية النشطة")).select_option(str(second))
            page.get_by_role("button", name=peer.text("فتح القضية المختارة"), exact=True).click()
            peer.settle()
            peer.case_id = second
            upload(peer, "email-scope.json", "Email evidence only")
            expect(page.get_by_role("cell", name="Identity evidence only", exact=True)).to_have_count(0)
            page.get_by_role("combobox", name=peer.text("القضية النشطة")).select_option(str(j.case_id))
            page.get_by_role("button", name=peer.text("فتح القضية المختارة"), exact=True).click()
            peer.settle()
            peer.nav("السجلات")
            expect(page.get_by_role("cell", name="Identity evidence only", exact=True)).to_be_visible()
            expect(page.get_by_role("cell", name="Email evidence only", exact=True)).to_have_count(0)
            for width in [390, 1440]:
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
            result["outcomes"] = [
                "both related cases selected explicitly",
                "case identity survives search" if scenario == "scope-search-pair-selection" else "related case pair available",
                "separate uploaded evidence retained while switching between cases",
            ]
        finally:
            page.screenshot(path=str(ARTIFACTS / f"{scenario}-{language}-scope.png"), full_page=True)
            result["scope_visible_text"] = page.locator("main").inner_text()
            page.close()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
@pytest.mark.parametrize("scenario", ["scope-empty-search-resume", "scope-remove-hidden-selection"])
def test_hidden_case_selection_recovery(app, language, scenario):
    app.config.update(REQUIRE_CASE_APPROVAL=True, REQUIRE_INVESTIGATION_SELECTION=True, DEMO_MODE=False)
    with review_session(app, language, scenario) as (j, manager, result):
        second, _form = prepare_pair(j, manager)
        page = manager.page.context.browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 390, "height": 1000})
        page.on("pageerror", lambda error: result["browser_errors"].append(str(error)))
        page.add_init_script(path="node_modules/axe-core/axe.min.js")
        peer = ReviewJourney(page, j.base, result["steps"])
        try:
            peer.login("manager@socify.local")
            page.get_by_role("checkbox", name=PRIMARY, exact=True).check()
            search(peer, "No matching investigation")
            selected = page.get_by_role("list", name=peer.text("القضايا المختارة"))
            expect(selected).to_contain_text(PRIMARY)
            expect(page.get_by_role("checkbox")).to_have_count(0)
            expect(page.get_by_role("button", name=peer.text("بدء التحقيق"), exact=True)).to_be_enabled()
            expected_case = j.case_id
            if scenario == "scope-remove-hidden-selection":
                selected.get_by_role("button", name=peer.text("إلغاء الاختيار") + ": " + PRIMARY, exact=True).click()
                expect(selected).to_be_hidden()
                # The search lists no checkbox for that case, so the keyboard goes to the page heading, not the document.
                expect(page.locator("#workspace h1")).to_be_focused()
                # The selection bar shows only while something is chosen: with nothing chosen there is no way to start.
                expect(page.get_by_role("button", name=peer.text("بدء التحقيق"), exact=True)).to_be_hidden()
                search(peer, SECOND)
                page.get_by_role("checkbox", name=SECOND, exact=True).check()
                expected_case = second
            for width in [390, 1440]:
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
                page.screenshot(path=str(ARTIFACTS / f"{scenario}-{language}-selection-{width}.png"), full_page=True)
            assert_accessible(page)
            peer.click("button", "بدء التحقيق")
            assert page.evaluate("() => api('/api/investigation-selection')")["case_ids"] == [expected_case]
            upload(peer, "retained-selection.json", "Explicitly selected case evidence")
            assert page.evaluate("id => api(`/api/cases/${id}/logs`)", expected_case)["total"] == 1
            result["outcomes"] = [
                "empty results retain selected case identity",
                "hidden selection removed and replaced by an unrelated case"
                if scenario == "scope-remove-hidden-selection"
                else "investigation starts from retained selection despite empty results",
                "evidence imported into the selected case",
            ]
        finally:
            page.screenshot(path=str(ARTIFACTS / f"{scenario}-{language}-scope.png"), full_page=True)
            result["scope_visible_text"] = page.locator("main").inner_text()
            page.close()
