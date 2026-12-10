"""A held session leads to the profile step that settles it, a manager cannot remove required MFA, the password rule is
said before typing (with its real 72-byte limit, checked as the person types) and its refusals give the reason in both
languages, a code set-up the server cannot read leads to the code field for a recovery code, and a download says it is
being prepared and, refused for load, to try again shortly."""

import json
import sqlite3
import time

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from socify.security import encrypt_secret, generate_totp_secret, totp_code
from socify.timeutils import iso_now
from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright

NEW_PASSWORD = "Granite-Harbor-Lantern-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential
PASSWORD_RULE = {
    "ar": "12 محرفًا على الأقل دون احتساب المسافات، و72 بايت على الأكثر (72 حرفًا لاتينيًا أو 36 حرفًا عربيًا)",
    "en": "At least 12 characters, not counting spaces, and at most 72 bytes (72 Latin letters or 36 Arabic letters)",
}
OVER_LIMIT = {"ar": "يجب ألا تتجاوز كلمة المرور 72 بايت بترميز UTF-8", "en": "The password must be at most 72 bytes in UTF-8"}


def _page(browser, base, language):
    page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
    page.set_default_timeout(15000)
    page.add_init_script(path="node_modules/axe-core/axe.min.js")
    page.add_init_script(f"try {{ localStorage.setItem('socify-interface-language', '{language}'); }} catch (_) {{}}")
    return page


def _sign_in(page, base, email, code=None):
    page.goto(base + "/login")
    page.locator("#email").fill(email)
    page.locator("#password").fill(DEMO_LOGIN_VALUE)
    page.locator("button[type=submit]").click()
    if code:
        expect(page.locator("#mfa_code")).to_be_focused()
        page.locator("#mfa_code").fill(code())
        page.locator("button[type=submit]").click()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_temporary_password_leads_to_the_profile_step_without_a_wall_of_refusals(app, database, user_ids, language):
    database.execute("UPDATE users SET must_change_password = 1 WHERE id = ?", (user_ids["analyst"],))
    database.commit()
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _page(browser, base, language)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            # The registration form says what the rule refuses before a password is typed.
            page.goto(base + "/register")
            rule = page.locator("#password-rule")
            expect(rule).to_contain_text(PASSWORD_RULE[language])
            expect(page.locator("#password")).to_have_attribute("aria-describedby", "password-rule")
            # 37 Arabic letters are 74 bytes: the field takes them (it allows 128 characters) and says at once that they
            # are over the limit, in the server's words, so the form is not sent.
            page.locator("#password").fill("ب" * 37)
            expect(page.locator("#password")).to_have_attribute("aria-invalid", "true")
            assert page.locator("#password").evaluate("element => element.validationMessage") == OVER_LIMIT[language]
            page.locator("#password").fill("ب" * 36)
            expect(page.locator("#password")).not_to_have_attribute("aria-invalid", "true")
            assert page.locator("#password").evaluate("element => element.validity.valid")
            refused = []
            page.on("response", lambda response: refused.append(response.url) if response.status == 403 else None)
            _sign_in(page, base, "analyst@socify.local")
            page.wait_for_url("**/profile")
            notice = page.locator('[data-session-restriction="password_change"]')
            expect(notice).to_contain_text(text("أعاد ضبط دخولك", "reset your sign-in"))
            # The shell's own requests are not made while the session is held: no refusal reaches the message bar.
            page.wait_for_load_state("networkidle")
            expect(page.locator("#global-alert")).to_be_empty()
            assert len(refused) <= 1, refused
            new_password = page.locator("input[name=new_password]")
            hint = page.locator("#" + new_password.get_attribute("aria-describedby"))
            expect(hint).to_contain_text(PASSWORD_RULE[language])
            assert_accessible(page)
            # A password the rule refuses gets its own reason in English too (not the code's general sentence), shown
            # beside the form with focus back in the new password.
            save = page.locator("form").filter(has=new_password).locator("button[type=submit]")
            page.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
            new_password.fill("aaaaaaaaaaaab")
            page.locator("input[name=confirmation]").fill("aaaaaaaaaaaab")
            save.click()
            refusal = page.locator("form").filter(has=new_password).get_by_role("alert")
            expect(refusal).to_have_text(text("كلمة المرور شائعة أو سهلة التخمين", "The password is common or easy to guess"))
            expect(new_password).to_be_focused()
            new_password.fill("x" * 73)
            expect(new_password).to_have_attribute("aria-invalid", "true")
            assert new_password.evaluate("element => element.validationMessage") == OVER_LIMIT[language]
            page.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
            new_password.fill(NEW_PASSWORD)
            page.locator("input[name=confirmation]").fill(NEW_PASSWORD)
            page.locator("form").filter(has=new_password).locator("button[type=submit]").click()
            expect(page.locator("#global-status")).to_contain_text(text("يمكنك متابعة العمل الآن", "you can continue working now"))
            page.goto(base + "/cases")
            page.wait_for_url("**/cases")
            expect(page.locator("[data-session-restriction]")).to_have_count(0)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_manager_is_told_why_required_mfa_cannot_be_removed(app, user_ids, language):
    app.config.update(WTF_CSRF_ENABLED=True, REQUIRE_MFA_FOR_MANAGERS=True)
    secret = generate_totp_secret()
    with app.app_context():
        ciphertext = encrypt_secret(secret)
    connection = sqlite3.connect(app.config["DATABASE"])
    with connection:
        connection.execute(
            "INSERT INTO mfa_enrollments (user_id, secret_ciphertext, enabled, verified_at, updated_at) VALUES (?, ?, 1, ?, ?)",
            (user_ids["soc_manager"], ciphertext, iso_now(), iso_now()),
        )
    connection.close()
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _page(browser, base, language)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            _sign_in(page, base, "manager@socify.local", code=lambda: totp_code(secret, int(time.time())))
            page.wait_for_url("**/cases")
            page.goto(base + "/profile")
            panel = page.locator("section.panel").filter(has_text=text("المصادقة متعددة العوامل", "Multi-factor authentication"))
            form = panel.locator("form").filter(has=page.locator("input[name=code]"))
            form.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
            form.locator("input[name=code]").fill(totp_code(secret, int(time.time())))
            form.locator("button[type=submit]").click()
            refusal = form.get_by_role("alert")
            expect(refusal).to_have_text(
                text(
                    "يلزم هذا الخادم المديرين ومسؤولي الفرق بالمصادقة متعددة العوامل، فلا تُلغى لهذا الحساب",
                    "This server requires managers and team administrators to use multi-factor authentication, so it cannot be turned off for this account.",
                )
            )
            assert_accessible(page)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_unreadable_code_set_up_leads_to_the_code_field_for_a_recovery_code(app, user_ids, language):
    """When the server cannot read an account's code set-up (a key that changed), its message says a recovery code still
    works: the sign-in page and the profile's MFA removal form both put the keyboard in the code field, where one goes."""
    app.config.update(WTF_CSRF_ENABLED=True)
    unreadable = "INSERT INTO mfa_enrollments (user_id, secret_ciphertext, enabled, verified_at, updated_at) VALUES (?, ?, 1, ?, ?)"
    connection = sqlite3.connect(app.config["DATABASE"])
    with connection:
        connection.execute(unreadable, (user_ids["analyst"], "written-under-another-key", iso_now(), iso_now()))
    connection.close()
    server = serve_app(app)
    sentence = (
        "تعذرت على الخادم قراءة إعداد المصادقة لهذا الحساب. استخدم رمز استرداد، أو تواصل مع مسؤول الفريق"
        if language == "ar"
        else "The server could not read this account's MFA set-up. Use a recovery code, or contact your team administrator"
    )
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _page(browser, base, language)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            # Signing in: the code is asked for, then the typed code cannot be checked against the unreadable set-up.
            _sign_in(page, base, "analyst@socify.local")
            expect(page.locator("#mfa_code")).to_be_focused()
            page.locator("#mfa_code").fill("123456")
            with page.expect_response("**/api/auth/login") as refused:
                page.locator("button[type=submit]").click()
            assert refused.value.status == 409
            expect(page.locator("[data-login-message]")).to_have_text(sentence)
            code = page.locator("#mfa_code")
            expect(code).to_be_focused()
            assert code.evaluate("field => field.selectionStart === 0 && field.selectionEnd === field.value.length")
            assert_accessible(page)
            # The profile: a member whose set-up became unreadable after signing in is led to the same field.
            other = _page(browser, base, language)
            other.on("pageerror", lambda error: errors.append(str(error)))
            _sign_in(other, base, "auditor@socify.local")
            other.wait_for_function("() => !location.pathname.startsWith('/login')")
            connection = sqlite3.connect(app.config["DATABASE"])
            with connection:
                connection.execute(unreadable, (user_ids["auditor"], "written-under-another-key", iso_now(), iso_now()))
            connection.close()
            other.goto(base + "/profile")
            panel = other.locator("section.panel").filter(has_text="المصادقة متعددة العوامل" if language == "ar" else "Multi-factor authentication")
            form = panel.locator("form").filter(has=other.locator("input[name=code]"))
            form.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
            form.locator("input[name=code]").fill("123456")
            with other.expect_response(lambda response: response.url.endswith("/api/auth/mfa") and response.request.method == "DELETE") as removal:
                form.locator("button[type=submit]").click()
            assert removal.value.status == 409
            expect(form.get_by_role("alert")).to_have_text(sentence)
            expect(form.locator("input[name=code]")).to_be_focused()
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_download_says_it_is_prepared_and_refused_for_load_to_try_again_shortly(app, autopsy_case, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            page = _page(browser, base, language)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            _sign_in(page, base, "manager@socify.local")
            page.wait_for_url("**/cases")
            page.goto(base + f"/cases/{autopsy_case}")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            # The file is fetched whole before the browser can save it: until it arrives, the page says it is being
            # prepared, beside the link and through the live region, and a second click starts nothing.
            held = []
            page.route("**/api/cases/*/capsule*", lambda route: held.append(route))
            page.evaluate(
                """caseId => {
                    const link = document.createElement("a");
                    link.href = `/api/cases/${caseId}/capsule?profile=team`;
                    link.textContent = "export";
                    link.id = "export-held";
                    document.querySelector("#workspace").append(link);
                }""",
                autopsy_case,
            )
            page.locator("#export-held").click()
            preparing = text("جارٍ تجهيز التنزيل…", "Preparing the download…")
            expect(page.locator("#export-held + .download-progress")).to_have_text(preparing)
            expect(page.locator("#export-held")).to_have_attribute("aria-busy", "true")
            expect(page.locator("#result-status")).to_have_text(preparing)
            page.locator("#export-held").click()
            expect(page.locator("#result-status")).to_have_text(preparing)
            assert len(held) == 1
            with page.expect_download() as saved:
                held[0].fulfill(status=200, headers={"Content-Type": "application/zip", "Content-Disposition": 'attachment; filename="case.zip"'}, body=b"PK")
            assert saved.value.suggested_filename == "case.zip"
            expect(page.locator(".download-progress")).to_have_count(0)
            expect(page.locator("#export-held")).not_to_have_attribute("aria-busy", "true")
            expect(page.locator("#result-status")).to_have_text("")
            page.unroute("**/api/cases/*/capsule*")
            # The ingress answers a fifth download at once with 429 and Retry-After: 10 (deploy/nginx.conf).
            body = {"error": {"code": "TOO_MANY_DOWNLOADS", "message": "تنزيلات كثيرة قيد الإرسال الآن؛ انتظر قليلًا ثم أعد المحاولة"}}
            page.route(
                "**/api/cases/*/capsule*",
                lambda route: route.fulfill(
                    status=429, headers={"Retry-After": "10", "Content-Type": "application/json"}, body=json.dumps(body, ensure_ascii=False)
                ),
            )
            page.evaluate(
                """caseId => {
                    const link = document.createElement("a");
                    link.href = `/api/cases/${caseId}/capsule?profile=team`;
                    link.textContent = "export";
                    link.id = "export-probe";
                    document.querySelector("#workspace").append(link);
                }""",
                autopsy_case,
            )
            page.locator("#export-probe").click()
            alert = page.locator("#global-alert")
            expect(alert).to_contain_text(
                text(
                    "تنزيلات كثيرة قيد الإرسال الآن؛ انتظر قليلًا ثم أعد المحاولة", "Too many downloads are in progress right now; wait a moment, then try again"
                )
            )
            # Ten takes the plural of three to ten in Arabic.
            expect(alert).to_contain_text(text("أعد المحاولة بعد 10 ثوانٍ.", "Try again in 10 seconds."))
            expect(page.locator(".download-progress")).to_have_count(0)
            # The page stays where it was: no broken download page replaced it.
            assert f"/cases/{autopsy_case}" in page.url
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
