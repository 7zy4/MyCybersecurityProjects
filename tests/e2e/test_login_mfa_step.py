"""The second sign-in step opens the code field and keeps what the user already typed; a code step locked by wrong codes
says so, and an administrator reopens it from the permissions page."""

import re
import sqlite3
import time

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect

from socify.security import encrypt_secret, generate_totp_secret, totp_code
from socify.timeutils import iso_now
from tests.e2e.browser_helpers import assert_accessible, launch_browser, serve_app, shared_playwright


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_mfa_challenge_opens_and_focuses_the_code_field_without_losing_the_password(app, user_ids, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    secret = generate_totp_secret()
    with app.app_context():
        ciphertext = encrypt_secret(secret)
    connection = sqlite3.connect(app.config["DATABASE"])
    with connection:
        connection.execute(
            "INSERT INTO mfa_enrollments (user_id, secret_ciphertext, enabled, verified_at, updated_at) VALUES (?, ?, 1, ?, ?)",
            (user_ids["analyst"], ciphertext, iso_now(), iso_now()),
        )
    connection.close()
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 390, "height": 900})
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            page.add_init_script(f"try {{ localStorage.setItem('socify-interface-language', '{language}'); }} catch (_) {{}}")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login?next=/cases%3Fview%3Dmine")
            expect(page.locator("html")).to_have_attribute("lang", language)
            expect(page.locator("details.auth-mfa")).not_to_have_attribute("open", "")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            with page.expect_response("**/api/auth/login") as challenge:
                page.locator("button[type=submit]").click()
            assert challenge.value.status == 428
            expect(page.locator("details.auth-mfa")).to_have_attribute("open", "")
            expect(page.locator("#mfa_code")).to_be_focused()
            # Asking for the code is the next step, not a failure: a polite status in the plain notice tone, never red.
            prompt = page.locator("[data-login-message]")
            expect(prompt).to_have_attribute("role", "status")
            expect(prompt).to_contain_text("authenticator" if language == "en" else "رمز المصادقة")
            assert page.get_by_role("alert").count() == 0
            red = page.evaluate(
                "() => { const probe = document.createElement('p'); probe.className = 'notice error'; document.body.append(probe); const colour = getComputedStyle(probe).color; probe.remove(); return colour; }"
            )
            assert prompt.evaluate("element => getComputedStyle(element).color") != red
            expect(page.locator("#email")).to_have_value("analyst@socify.local")
            expect(page.locator("#password")).to_have_value(DEMO_LOGIN_VALUE)
            assert page.evaluate("localStorage.getItem('socify-login-mfa')") == "1"
            assert_accessible(page)
            page.locator("#mfa_code").fill(totp_code(secret, int(time.time())))
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases?view=mine")
            # A new visit without the session cookie shows that this browser remembers the code step.
            # Leave the case list first, so none of its requests can bring the session cookie back.
            page.wait_for_load_state("networkidle")
            page.goto("about:blank")
            page.context.clear_cookies()
            page.goto(base + "/login")
            expect(page.locator("details.auth-mfa")).to_have_attribute("open", "")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


def _enrol(app, user_id, failed_codes=0):
    """MFA for one account, with that many wrong codes in a row already counted against it."""
    secret = generate_totp_secret()
    with app.app_context():
        ciphertext = encrypt_secret(secret)
    connection = sqlite3.connect(app.config["DATABASE"])
    with connection:
        connection.execute(
            "INSERT INTO mfa_enrollments (user_id, secret_ciphertext, enabled, verified_at, updated_at, failed_codes) VALUES (?, ?, 1, ?, ?, ?)",
            (user_id, ciphertext, iso_now(), iso_now(), failed_codes),
        )
    connection.close()
    return secret


def _page(browser, language, width=1440):
    page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": width, "height": 900})
    page.add_init_script(path="node_modules/axe-core/axe.min.js")
    page.add_init_script(f"try {{ localStorage.setItem('socify-interface-language', '{language}'); }} catch (_) {{}}")
    return page


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_a_locked_code_step_says_so_instead_of_blaming_the_password(app, user_ids, language):
    app.config.update(WTF_CSRF_ENABLED=True, MFA_LOCK_ATTEMPTS=10)
    secret = _enrol(app, user_ids["analyst"], failed_codes=10)
    server = serve_app(app)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = _page(browser, language, 390)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(f"http://127.0.0.1:{server.server_port}/login")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("details.auth-mfa summary").click()
            # Even the right code is refused while the step is locked: the page names the lock and who can lift it.
            page.locator("#mfa_code").fill(totp_code(secret, int(time.time())))
            with page.expect_response("**/api/auth/login") as refused:
                page.locator("button[type=submit]").click()
            assert refused.value.status == 423
            notice = page.locator("[data-login-message]")
            expect(notice).to_have_attribute("role", "alert")
            expect(notice).to_have_text(
                "أُوقف التحقق بالرمز لهذا الحساب بعد رموز خاطئة متتالية كثيرة؛ اطلب من مسؤول الفريق إعادة فتحه"
                if language == "ar"
                else "Code verification for this account is locked after many wrong codes in a row; ask the team administrator to unlock it"
            )
            assert "/login" in page.url
            assert_accessible(page)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_administrator_unlocks_a_locked_code_step_from_the_permissions_page(app, user_ids, database, language):
    app.config.update(WTF_CSRF_ENABLED=True, MFA_LOCK_ATTEMPTS=10)
    _enrol(app, user_ids["analyst"], failed_codes=10)
    _enrol(app, user_ids["auditor"], failed_codes=2)
    server = serve_app(app)

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = _page(browser, language)
            page.set_default_timeout(20_000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login")
            page.locator("#email").fill("admin@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + "/admin")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            # The member's name as the page shows it, in the interface language.
            name = next(row["name"] for row in page.evaluate("() => api('/api/admin/users')")["items"] if row["id"] == user_ids["analyst"])
            # Only the locked account carries the badge and the unlock, named with the person; one wrong code is no lock.
            unlock = page.get_by_role("button", name=re.compile("^" + re.escape(text("أعد فتح التحقق بالرمز", "Unlock code verification")) + ": "))
            expect(unlock).to_have_count(1)
            row = page.locator(f"#admin-user-{user_ids['analyst']}")
            expect(row.get_by_role("button", name=f"{text('أعد فتح التحقق بالرمز', 'Unlock code verification')}: {name}", exact=True)).to_be_visible()
            expect(row).to_contain_text(text("موقوف بعد رموز خاطئة", "Locked after wrong codes"))
            expect(page.locator(f"#admin-user-{user_ids['auditor']} button")).to_have_count(0)
            assert_accessible(page)
            unlock.click()
            dialog = page.get_by_role("dialog")
            expect(dialog).to_contain_text(name)
            reason = dialog.locator("textarea[name=reason]")
            expect(reason).to_be_focused()
            submit = dialog.get_by_role("button", name=text("أعد فتح التحقق بالرمز", "Unlock code verification"), exact=True)
            # Too short a reason is refused in the dialog, with focus back on it; the refusal states the range the server
            # accepts, as the field's label does.
            expect(dialog.get_by_text(text("سبب إعادة الفتح (من 10 إلى 1000 محرف)", "Reason for unlocking (10 to 1000 characters)"))).to_be_visible()
            reason.fill("checked")
            dialog.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
            submit.click()
            expect(dialog.get_by_role("alert")).to_have_text(
                text(
                    "يلزم سبب واضح من 10 إلى 1000 محرف لإعادة فتح التحقق بالرمز",
                    "Give a clear reason of 10 to 1000 characters for unlocking code verification",
                )
            )
            expect(reason).to_be_focused()
            # So is one longer than the server keeps, should a value reach the field past its own length limit.
            reason.evaluate("element => { element.value = 'x'.repeat(1001); }")
            submit.click()
            expect(dialog.get_by_role("alert")).to_have_text(
                text(
                    "يلزم سبب واضح من 10 إلى 1000 محرف لإعادة فتح التحقق بالرمز",
                    "Give a clear reason of 10 to 1000 characters for unlocking code verification",
                )
            )
            expect(reason).to_be_focused()
            assert database.execute("SELECT failed_codes FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0] == 10
            # A wrong password is refused in the dialog, with focus on the password.
            reason.fill("Called the analyst; the wrong codes were a clock drift on their phone")
            dialog.locator("input[name=current_password]").fill("not-the-password-2026!")  # pragma: allowlist secret
            submit.click()
            expect(dialog.get_by_role("alert")).not_to_have_text("")
            expect(dialog.locator("input[name=current_password]")).to_be_focused()
            assert database.execute("SELECT failed_codes FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0] == 10
            dialog.locator("input[name=current_password]").fill(DEMO_LOGIN_VALUE)
            submit.click()
            expect(page.get_by_role("dialog")).to_have_count(0)
            expect(page.locator("#global-status")).to_have_text(
                f"أُعيد فتح التحقق بالرمز لحساب {name}" if language == "ar" else f"Code verification for {name} is unlocked"
            )
            row = page.locator(f"#admin-user-{user_ids['analyst']}")
            expect(row).to_be_focused()
            expect(page.get_by_role("button", name=re.compile("^" + re.escape(text("أعد فتح التحقق بالرمز", "Unlock code verification"))))).to_have_count(0)
            enrolment = database.execute("SELECT failed_codes, enabled FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()
            assert tuple(enrolment) == (0, 1)
            assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'mfa_unlocked'").fetchone()[0] == 1
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
