import pytest
from playwright.sync_api import expect

from tests.e2e.browser_helpers import assert_accessible
from tests.e2e.test_review_workflow import review_session


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_manager_can_find_and_apply_readable_role_permissions(app, language):
    with review_session(app, language, "role-permission-change") as (analyst, manager, result):
        manager.login("manager@socify.local")
        manager.nav("الفريق")
        invite = manager.page.locator("section.panel").filter(has=manager.page.get_by_role("heading", name=manager.text("دعوة عضو جديد"), exact=True))
        expect(invite.get_by_label(manager.text("الدور") + " *", exact=True)).to_be_visible()
        role = manager.page.locator('.team-role-policy[data-role="analyst"]')
        saved = manager.page.evaluate("() => SOCifyLocale.template`حُفظت صلاحيات ${autopsyLabel('analyst')}`")

        def analyst_permissions():
            return manager.page.evaluate("() => api('/api/team').then(team => team.roles.find(item => item.role === 'analyst').permissions)")

        expect(role.locator("input[type=checkbox]").first).not_to_be_visible()
        role.locator("summary").click()
        create = role.get_by_label(manager.text("إنشاء القضايا"), exact=True)
        expect(create).to_be_checked()
        assert "cases.create" not in role.inner_text()
        create.uncheck()
        manager.click("button", "حفظ حدود الدور", role)
        # The save is confirmed in place: the section stays open with the boxes as the manager left them.
        expect(manager.page.locator("#global-status")).to_have_text(saved)
        expect(role).to_have_attribute("open", "")
        expect(create).not_to_be_checked()
        assert "cases.create" not in analyst_permissions()
        analyst.nav("القضايا")
        expect(analyst.page.get_by_role("button", name=analyst.text("إنشاء قضية"), exact=True)).to_have_count(0)
        create.check()
        manager.click("button", "حفظ حدود الدور", role)
        expect(manager.page.locator("#global-status")).to_have_text(saved)
        expect(role).to_have_attribute("open", "")
        expect(create).to_be_checked()
        assert "cases.create" in analyst_permissions()
        analyst.page.reload()
        analyst.settle()
        analyst.create_case()
        expect(analyst.page.get_by_role("heading", name="Authorized maintenance investigation", exact=True).first).to_be_visible()
        # Who can take a batch follows the saved role at once, on the same page: the assignment form stops offering the
        # analyst when the role loses cases.read and offers them again when it is back. The section stays open, the
        # keyboard stays on the save button, and the replaced chooser keeps its name.
        person = analyst.page.evaluate("state.user.name")
        assignment = manager.page.locator("form").filter(has=manager.page.locator("[name=instructions]"))
        assignee = assignment.get_by_label(manager.page.evaluate("autopsyLabel('assignee')") + " *", exact=True)
        save = role.get_by_role("button", name=manager.text("حفظ حدود الدور"), exact=True)
        for allowed in (False, True):
            role.locator('input[value="cases.read"]').set_checked(allowed)
            manager.click("button", "حفظ حدود الدور", role)
            expect(role).to_have_attribute("open", "")
            expect(save).to_be_focused()
            assert ("cases.read" in analyst_permissions()) == allowed
            assignee.press("ArrowDown")
            expect(assignment.get_by_role("option").filter(has_text=person)).to_have_count(1 if allowed else 0)
            manager.page.keyboard.press("Escape")
        # The layout is measured with the section still open, its boxes on the page.
        expect(create).to_be_visible()
        for width in (390, 768, 1440):
            manager.page.set_viewport_size({"width": width, "height": 1000})
            assert manager.page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        assert_accessible(manager.page)
        result["outcomes"] = [
            "role controls collapsed until selected",
            "saved role permissions confirmed with the section left open",
            "permission labels readable in selected language",
            "revoked create permission removes creation action",
            "restored permission allows actual case creation",
            "assignment choices follow the saved role policy without a redraw",
        ]
