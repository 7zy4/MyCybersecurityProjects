"""A playbook author numbers, deletes and adds steps up to the limit without losing focus or written text, sees a refused
save once, beside the form, and publishes a named version only after being asked about unsaved work."""

import json

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright
from tests.waiting import playwright_pause, wait_until

ISOLATE, POP = "⁨", "⁩"


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_steps_are_numbered_deleted_with_care_and_capped_with_a_reason(app, client, login_as, database, language):
    login_as("soc_manager")
    drafted = client.post(
        "/api/autopsy/procedures", json={"name": "Local containment", "steps": [{"title": "Record containment result", "phase": "containment"}]}
    )
    assert drafted.status_code == 201, drafted.json
    template_id = drafted.json["id"]
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    def state():
        return database.execute("SELECT state FROM autopsy_templates WHERE id = ?", (template_id,)).fetchone()[0]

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
            page.goto(base + "/playbooks")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            form = page.locator("form").filter(has=page.get_by_role("button", name=text("حفظ إصدار مسودة", "Save draft version"), exact=True))
            steps = form.locator("fieldset")
            add = form.get_by_role("button", name=text("إضافة خطوة", "Add step"), exact=True)

            def step_name(number):
                return text(f"خطوة موثقة {number}", f"Documented step {number}")

            def delete_button(number):
                return form.get_by_role("button", name=f"{text('حذف الخطوة', 'Delete step')}: {step_name(number)}", exact=True)

            # Every step's legend carries its number, and its delete button names that step.
            expect(steps.locator("legend")).to_have_text([step_name(1)])
            add.click()
            add.click()
            expect(steps.locator("legend")).to_have_text([step_name(1), step_name(2), step_name(3)])
            assert_accessible(page)
            steps.nth(1).get_by_label(text("العنوان", "Title"), exact=True).fill("Isolate the host")
            steps.nth(2).get_by_label(text("العنوان", "Title"), exact=True).fill("Reset the account")
            # A step with written text is deleted only after a question; declining keeps it.
            asked = []
            page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.dismiss()))
            delete_button(2).click()
            wait_until(lambda: asked, 15, pause=playwright_pause(page), message="deleting a written step did not ask first")
            assert asked == [text("حذف هذه الخطوة وما كُتب فيها؟", "Delete this step and what was written in it?")], asked
            expect(steps).to_have_count(3)
            page.once("dialog", lambda dialog: dialog.accept())
            delete_button(2).click()
            # The steps after it are renumbered and the keyboard lands on the step that took its place.
            expect(steps.locator("legend")).to_have_text([step_name(1), step_name(2)])
            expect(steps.nth(1).get_by_label(text("العنوان", "Title"), exact=True)).to_have_value("Reset the account")
            expect(steps.nth(1).locator("input").first).to_be_focused()
            # Deleting the last step, which holds text, asks too; then focus moves to the add button.
            page.once("dialog", lambda dialog: dialog.accept())
            delete_button(2).click()
            expect(steps).to_have_count(1)
            expect(add).to_be_focused()
            # At thirty steps the add button stops, says why, and the keyboard is on the new last step.
            limit = form.get_by_text(text("بلغ الكتيب الحد الأعلى: 30 خطوة", "This playbook has reached the limit of 30 steps."), exact=True)
            expect(limit).to_be_hidden()
            for _ in range(29):
                add.click()
            expect(steps).to_have_count(30)
            expect(add).to_be_disabled()
            expect(limit).to_be_visible()
            expect(add).to_have_accessible_description(text("بلغ الكتيب الحد الأعلى: 30 خطوة", "This playbook has reached the limit of 30 steps."))
            expect(steps.nth(29).locator("input").first).to_be_focused()
            # An empty step goes without a question, and the add button works again.
            delete_button(30).click()
            expect(steps).to_have_count(29)
            expect(add).to_be_enabled()
            expect(limit).to_be_hidden()
            for number in range(29, 1, -1):
                delete_button(number).click()
            expect(steps).to_have_count(1)

            # A refused save is said once, beside the form, not again in the page's message bar.
            refusal = {"error": {"code": "INVALID_PROCEDURE", "message": "قالب الإجراءات غير صالح"}}
            page.route(
                "**/api/autopsy/procedures",
                lambda route: (
                    route.fulfill(status=422, headers={"Content-Type": "application/json"}, body=json.dumps(refusal, ensure_ascii=False))
                    if route.request.method == "POST"
                    else route.continue_()
                ),
            )
            form.get_by_label(text("اسم القالب أو اسم الإصدار السابق", "Template name or previous version name"), exact=True).fill("Mail gateway review")
            steps.first.get_by_label(text("العنوان", "Title"), exact=True).fill("Pull the message headers")
            form.get_by_role("button", name=text("حفظ إصدار مسودة", "Save draft version"), exact=True).click()
            expect(form.get_by_role("alert")).to_have_text(text("قالب الإجراءات غير صالح", "The procedure template is invalid."))
            # The save handler drops data-saving in its finally block, after the refusal is written beside the form: once
            # it is gone the request is over, so an empty message bar is the final state, not one read too early.
            expect(form).not_to_have_attribute("data-saving", "true")
            expect(page.locator("#global-alert")).to_be_empty()
            page.unroute("**/api/autopsy/procedures")

            # Publishing asks about the unsaved form before the request: declining publishes nothing.
            version_name = f"{ISOLATE}Local containment{POP} {text('الإصدار 1', 'Version 1')}"
            publish = page.get_by_role("button", name=f"{text('اعتماد ونشر هذا الإصدار', 'Approve and publish this version')}: {version_name}", exact=True)
            asked.clear()
            page.once("dialog", lambda dialog: (asked.append(dialog.message), dialog.dismiss()))
            publish.click()
            wait_until(lambda: asked, 15, pause=playwright_pause(page), message="publishing did not ask about unsaved work")
            assert asked == [text("لديك تعديلات غير محفوظة. هل تريد مغادرتها؟", "You have unsaved changes. Leave without saving?")], asked
            assert state() == "draft"
            page.once("dialog", lambda dialog: dialog.accept())
            publish.click()
            published = f"Local containment {text('الإصدار 1', 'Version 1')}"
            expect(page.locator("#global-status")).to_have_text(text(f"نُشر {published}", f"Published {published}"))
            assert state() == "published"
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
