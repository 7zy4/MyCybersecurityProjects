"""Finishing an MFA enrollment: one time only, with a code that is consumed, and wrong codes count toward the same
re-check limit as passwords. A session alone (no password, no fresh code) can never replace the recovery codes."""

import hashlib
import json

import pytest

from socify.security import totp_code
from tests.conftest import DEMO_LOGIN_VALUE

CREDENTIALS = {"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE}
# Every test here builds codes from the moment the server's one-time-code clock is held at (tests/conftest.py).
pytestmark = pytest.mark.usefixtures("totp_moment")


def _enroll(client):
    enrolled = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE})
    assert enrolled.status_code == 200, enrolled.json
    return enrolled.json["secret"]


def _codes(database, user_id):
    return sorted(row[0] for row in database.execute("SELECT code_hash FROM mfa_backup_codes WHERE user_id = ?", (user_id,)))


def test_verify_with_mfa_already_on_never_replaces_the_recovery_codes(client, login_as, database, user_ids, totp_moment):
    login_as("analyst")
    secret = _enroll(client)
    first = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, totp_moment - 30)})
    assert first.status_code == 200 and len(first.json["backup_codes"]) == 10
    issued = _codes(database, user_ids["analyst"])
    # A fresh, valid code and no password: still refused, and the issued recovery codes stay exactly as they were.
    again = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)})
    assert again.status_code == 409 and again.json["error"]["code"] == "MFA_ALREADY_ENABLED"
    assert "backup_codes" not in again.json
    assert _codes(database, user_ids["analyst"]) == issued
    assert client.get("/api/auth/mfa/status").json["recovery_codes_remaining"] == 10


def test_the_enrollment_code_is_consumed_and_cannot_be_replayed(app, client, login_as, database, user_ids, totp_moment):
    login_as("analyst")
    secret = _enroll(client)
    code = totp_code(secret, totp_moment - 30)
    assert client.post("/api/auth/mfa/verify", json={"code": code}).status_code == 200
    counter = database.execute("SELECT last_totp_counter FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0]
    assert counter is not None and totp_code(secret, counter * 30) == code
    assert client.post("/api/auth/mfa/verify", json={"code": code}).json["error"]["code"] == "MFA_ALREADY_ENABLED"
    replay = app.test_client().post("/api/auth/login", json={**CREDENTIALS, "mfa_code": code})
    assert replay.status_code == 401 and replay.json["error"]["code"] == "INVALID_MFA_CODE"
    assert app.test_client().post("/api/auth/login", json={**CREDENTIALS, "mfa_code": totp_code(secret)}).status_code == 200


def test_a_pending_enrollment_with_a_used_counter_cannot_be_enabled_by_that_code(client, login_as, database, user_ids, totp_moment):
    # Two verifications racing: the second finds the counter already consumed and issues nothing.
    login_as("analyst")
    secret = _enroll(client)
    database.execute("UPDATE mfa_enrollments SET last_totp_counter = ? WHERE user_id = ?", (totp_moment // 30, user_ids["analyst"]))
    refused = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, totp_moment)})
    assert refused.status_code == 409 and _codes(database, user_ids["analyst"]) == []
    assert client.get("/api/auth/mfa/status").json["enabled"] is False


def test_wrong_codes_use_up_the_re_check_limit_and_end_the_session(app, client, login_as, database):
    app.config.update(RATE_LIMIT_LOGIN_ATTEMPTS=50)
    login_as("analyst")
    _enroll(client)
    with client.session_transaction() as state:
        digest = hashlib.sha256(state["session_id"].encode()).hexdigest()
    for _ in range(4):
        wrong = client.post("/api/auth/mfa/verify", json={"code": "000000"})
        assert wrong.status_code == 422 and wrong.json["error"]["code"] == "INVALID_MFA_CODE"
    limited = client.post("/api/auth/mfa/verify", json={"code": "000000"})
    assert limited.status_code == 429 and limited.json["error"]["code"] == "REAUTH_RATE_LIMITED"
    assert database.execute("SELECT revoked_reason FROM auth_sessions WHERE session_hash = ?", (digest,)).fetchone()[0] == "reauthentication_limit"


def test_a_blocked_account_cannot_verify_even_with_a_valid_code(app, client, login_as, database, user_ids):
    app.config.update(RATE_LIMIT_LOGIN_ATTEMPTS=50, REAUTH_REVOKE_SESSION=False)
    login_as("analyst")
    secret = _enroll(client)
    for _ in range(5):
        client.post("/api/auth/mfa/verify", json={"code": "000000"})
    blocked = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)})
    assert blocked.status_code == 429 and blocked.json["error"]["code"] == "REAUTH_RATE_LIMITED"
    assert client.get("/api/auth/mfa/status").json["enabled"] is False


# A code typed on an Arabic keyboard (Arabic-Indic digits) crashed MFA set-up with a 500 and was
# refused at sign-in even when correct. Every code entry now reads it as the same code.

EASTERN = str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩")
PERSIAN = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")


def test_codes_typed_with_arabic_indic_digits_work_everywhere(client, login_as, database, user_ids, totp_moment):
    login_as("analyst")
    secret = _enroll(client)
    wrong = client.post("/api/auth/mfa/verify", json={"code": "١٢٣٤٥٦" if totp_code(secret) != "123456" else "٦٥٤٣٢١"})
    assert (wrong.status_code, wrong.json["error"]["code"]) == (422, "INVALID_MFA_CODE")
    enabled = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, totp_moment - 30).translate(EASTERN)})
    assert enabled.status_code == 200, enabled.json
    backup = enabled.json["backup_codes"]
    client.post("/api/auth/logout")
    signed_in = client.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": " ".join(totp_code(secret).translate(PERSIAN))})
    assert signed_in.status_code == 200, signed_in.json
    client.post("/api/auth/logout")
    # A recovery code (hexadecimal) typed with Arabic-Indic digits and grouped with spaces.
    grouped = backup[0][:16].translate(EASTERN) + " " + backup[0][16:].lower()
    assert client.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": grouped}).status_code == 200
    # The code that signed in above is used up; the next one turns MFA off.
    removed = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": totp_code(secret, totp_moment + 30).translate(EASTERN)})
    assert removed.status_code == 204


def test_no_code_shape_ever_crashes(client, login_as):
    login_as("analyst")
    _enroll(client)
    # Each shape is refused as a wrong code, until the verification limit answers instead; never a server error.
    for code in ("١٢٣", "²²²²²²", "１２３４５６", "٠" * 7):
        answer = client.post("/api/auth/mfa/verify", json={"code": code})
        assert (answer.status_code, answer.json["error"]["code"]) in {(422, "INVALID_MFA_CODE"), (429, "RATE_LIMITED")}, code


# Turning MFA off accepted a code that had already opened a session, and a
# recovery code it was given was used up outside the removal's own write.


def _enabled_with_codes(client, moment):
    secret = _enroll(client)
    verified = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, moment - 30)})
    assert verified.status_code == 200
    return secret, verified.json["backup_codes"]


def test_a_code_that_opened_a_session_cannot_turn_mfa_off(client, login_as, database, user_ids, totp_moment):
    login_as("analyst")
    secret, _backup = _enabled_with_codes(client, totp_moment)
    client.post("/api/auth/logout")
    code = totp_code(secret)
    assert client.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": code}).status_code == 200
    replay = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": code})
    assert (replay.status_code, replay.json["error"]["code"]) == (403, "REAUTHENTICATION_FAILED")
    assert client.get("/api/auth/mfa/status").json["enabled"] is True
    fresh = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": totp_code(secret, totp_moment + 30)})
    assert fresh.status_code == 204
    assert database.execute("SELECT COUNT(*) FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0] == 0


def test_a_recovery_code_is_used_only_by_a_removal_that_happens(client, login_as, database, user_ids, monkeypatch, totp_moment):
    from socify import auth

    login_as("analyst")
    _secret, backup = _enabled_with_codes(client, totp_moment)

    def failing(*_args, **_kwargs):
        raise RuntimeError("the removal fails after the code was checked")

    monkeypatch.setattr(auth, "end_person_sessions", failing)
    try:
        answer = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": backup[0]})
    except RuntimeError:
        pass
    else:
        assert answer.status_code == 500
    unused = "SELECT COUNT(*) FROM mfa_backup_codes WHERE user_id = ? AND consumed_at IS NULL"
    assert database.execute(unused, (user_ids["analyst"],)).fetchone()[0] == 10
    monkeypatch.undo()
    assert client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": backup[0]}).status_code == 204


def test_wrong_codes_in_a_row_lock_the_code_step_until_an_administrator_resets_it(app, client, login_as, database, user_ids, totp_moment):
    app.config.update(RATE_LIMIT_LOGIN_ATTEMPTS=100, RATE_LIMIT_LOGIN_ACCOUNT_ATTEMPTS=0, RATE_LIMIT_LOGIN_IP_ATTEMPTS=0, MFA_LOCK_ATTEMPTS=3)
    login_as("analyst")
    secret = _enroll(client)
    assert client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, totp_moment - 30)}).status_code == 200
    browser = app.test_client()

    def sign_in(code):
        return browser.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": code})

    # A right code clears the count, so two wrong codes before it and two after lock nothing.
    assert [sign_in("000000").status_code for _ in range(2)] == [401, 401]
    assert sign_in(totp_code(secret)).status_code == 200
    assert [sign_in("000000").json["error"]["code"] for _ in range(2)] == ["INVALID_MFA_CODE"] * 2
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'mfa_locked'").fetchone()[0] == 0
    # The third wrong code in a row locks the code step: a right code (or a recovery code) is refused from then on.
    assert sign_in("000000").json["error"]["code"] == "INVALID_MFA_CODE"
    locked = sign_in(totp_code(secret, totp_moment + 30))
    assert locked.status_code == 423 and locked.json["error"]["code"] == "MFA_LOCKED"
    audit = database.execute("SELECT resource_id, result FROM security_audit_logs WHERE action = 'mfa_locked'").fetchall()
    assert [tuple(row) for row in audit] == [(str(user_ids["analyst"]), "denied")]
    # Only the people who can unlock it are told: the administrators (users.manage), not the team's managers.
    told = {row[0] for row in database.execute("SELECT user_id FROM notifications WHERE kind = 'mfa_locked'")}
    assert told == {user_ids["admin"]}
    # The administrator's reset removes MFA and its lock: the password alone signs in again.
    login_as("admin")
    reset = client.delete(f"/api/admin/users/{user_ids['analyst']}/mfa", json={"reason": "Locked after wrong codes", "current_password": DEMO_LOGIN_VALUE})
    assert reset.status_code == 204
    assert app.test_client().post("/api/auth/login", json=CREDENTIALS).status_code == 200


def test_an_administrator_unlocks_a_locked_code_step_and_the_account_keeps_its_mfa(app, client, login_as, database, user_ids, totp_moment):
    app.config.update(RATE_LIMIT_LOGIN_ATTEMPTS=100, RATE_LIMIT_LOGIN_ACCOUNT_ATTEMPTS=0, RATE_LIMIT_LOGIN_IP_ATTEMPTS=0, MFA_LOCK_ATTEMPTS=2)
    login_as("analyst")
    secret = _enroll(client)
    assert client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, totp_moment - 30)}).status_code == 200
    browser = app.test_client()
    for _ in range(2):
        browser.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": "000000"})
    assert browser.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": totp_code(secret)}).status_code == 423
    url = f"/api/admin/users/{user_ids['analyst']}/mfa/unlock"
    body = {"reason": "Checked with the analyst by phone", "current_password": DEMO_LOGIN_VALUE}
    # Accounts are the administrators' business: a manager may not unlock, and the administrator confirms with a reason
    # and their own password.
    login_as("soc_manager")
    assert client.post(url, json=body).status_code == 403
    login_as("admin")
    # The team page learns from the server which account is locked, to offer the unlock there.
    locked = {item["id"]: item["mfa_locked"] for item in client.get("/api/admin/users").json["items"]}
    assert locked[user_ids["analyst"]] is True and locked[user_ids["admin"]] is False
    assert client.post(url, json={**body, "reason": "short"}).json["error"]["code"] == "UNLOCK_REASON_REQUIRED"
    wrong = client.post(url, json={**body, "current_password": "not-the-password"})  # pragma: allowlist secret
    assert (
        wrong.status_code == 403 and database.execute("SELECT failed_codes FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0] == 2
    )
    unlocked = client.post(url, json=body)
    assert unlocked.status_code == 204, unlocked.json
    # The enrollment stays: the password alone is not enough, and the right code signs in.
    enrollment = database.execute("SELECT enabled, failed_codes FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()
    assert tuple(enrollment) == (1, 0)
    password_only = app.test_client().post("/api/auth/login", json=CREDENTIALS)
    assert (password_only.status_code, password_only.json["error"]["code"]) == (428, "MFA_REQUIRED")
    assert app.test_client().post("/api/auth/login", json={**CREDENTIALS, "mfa_code": totp_code(secret, totp_moment + 30)}).status_code == 200
    audit = database.execute("SELECT actor_id, details FROM security_audit_logs WHERE action = 'mfa_unlocked' AND resource_type = 'mfa'").fetchone()
    assert audit["actor_id"] == user_ids["admin"]
    assert json.loads(audit["details"]) == {"reason": "Checked with the analyst by phone", "failures": 2}
    # Nothing is locked any more.
    again = client.post(url, json=body)
    assert again.status_code == 409 and again.json["error"]["code"] == "MFA_NOT_LOCKED"
    # The lock notification and the locked person's message point at the unlock, not at removing MFA.
    from pathlib import Path

    from socify.auth import MFA_LOCKED_MESSAGE

    notifications = (Path(__file__).resolve().parents[2] / "static" / "notifications.js").read_text(encoding="utf-8")
    told = next(line for line in notifications.splitlines() if 'case "mfa_locked"' in line)
    assert "أعد فتح التحقق بالرمز" in told and "إعادة ضبط" not in told
    assert MFA_LOCKED_MESSAGE.endswith("إعادة فتحه")


def test_the_server_password_reset_opens_a_locked_code_step_and_keeps_mfa(app, database, user_ids):
    from scripts.bootstrap_team import reset_password

    database.execute(
        "INSERT INTO mfa_enrollments(user_id, secret_ciphertext, enabled, updated_at, failed_codes) VALUES (?, 'x', 1, '2026-11-22T00:00:00Z', 10)",
        (user_ids["admin"],),
    )
    reset_password(app, "admin@socify.local", "A-long-unique-pass-2026!")  # pragma: allowlist secret
    row = database.execute("SELECT enabled, failed_codes FROM mfa_enrollments WHERE user_id = ?", (user_ids["admin"],)).fetchone()
    assert tuple(row) == (1, 0)
    details = database.execute("SELECT details FROM security_audit_logs WHERE action = 'password_reset' ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert json.loads(details)["mfa_unlocked"] is True


WRONG_PASSWORD = "Not-the-password-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic value
INCORRECT_REAUTH_MESSAGE = "كلمة المرور الحالية غير صحيحة"
INCORRECT_CODE_MESSAGE = "رمز المصادقة غير صحيح أو سبق استخدامه"


def _refusal(answer):
    return answer.status_code, answer.json["error"]["code"], answer.json["error"]["message"]


def test_a_refused_re_check_says_whether_the_password_or_the_code_was_wrong(client, login_as, totp_moment):
    login_as("analyst")
    refused = client.post("/api/auth/mfa/enroll", json={"current_password": WRONG_PASSWORD})
    assert _refusal(refused) == (403, "REAUTHENTICATION_FAILED", INCORRECT_REAUTH_MESSAGE)
    secret, _backup = _enabled_with_codes(client, totp_moment)
    wrong_password = client.delete("/api/auth/mfa", json={"current_password": WRONG_PASSWORD, "code": totp_code(secret)})
    assert _refusal(wrong_password) == (403, "REAUTHENTICATION_FAILED", INCORRECT_REAUTH_MESSAGE)
    wrong_code = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": "000000"})
    assert _refusal(wrong_code) == (403, "REAUTHENTICATION_FAILED", INCORRECT_CODE_MESSAGE)


def test_wrong_codes_at_removal_count_toward_the_lock_and_a_locked_code_step_removes_nothing(app, client, login_as, database, user_ids, totp_moment):
    app.config.update(RATE_LIMIT_LOGIN_ATTEMPTS=100, MFA_LOCK_ATTEMPTS=3, REAUTH_REVOKE_SESSION=False)
    login_as("analyst")
    secret, _backup = _enabled_with_codes(client, totp_moment)
    for _ in range(3):
        wrong = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": "000000"})
        assert wrong.json["error"]["code"] == "REAUTHENTICATION_FAILED"
    assert database.execute("SELECT failed_codes FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0] == 3
    # Locked: even the right password and a right code remove nothing, and the attempt is not even counted.
    attempts = database.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]
    locked = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": totp_code(secret, totp_moment + 30)})
    assert (locked.status_code, locked.json["error"]["code"]) == (423, "MFA_LOCKED")
    assert database.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0] == attempts
    assert client.get("/api/auth/mfa/status").json["enabled"] is True
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'mfa_locked'").fetchone()[0] == 1


def test_enrolment_with_mfa_on_is_refused_before_the_password_is_compared(client, login_as, database, totp_moment):
    login_as("analyst")
    _enabled_with_codes(client, totp_moment)
    before = database.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]
    # A right password here would have settled as a success and wiped the wrong guesses an MFA removal counted.
    for password in (DEMO_LOGIN_VALUE, WRONG_PASSWORD):
        answer = client.post("/api/auth/mfa/enroll", json={"current_password": password})
        assert (answer.status_code, answer.json["error"]["code"]) == (409, "MFA_ALREADY_ENABLED")
    assert database.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0] == before


def test_a_verification_that_loses_the_race_is_not_counted_as_a_guess(client, login_as, database, user_ids, monkeypatch):
    from socify import auth

    login_as("analyst")
    secret = _enroll(client)
    failed = "SELECT COUNT(*) FROM login_attempts WHERE succeeded = 0"
    before = database.execute(failed).fetchone()[0]
    matched = auth.matching_totp_counter

    # Another verification uses the same code between the check and the write: the code was right, so no guess is left.
    def lose_the_race(*args):
        counter = matched(*args)
        database.execute("UPDATE mfa_enrollments SET last_totp_counter = ? WHERE user_id = ?", (counter, user_ids["analyst"]))
        return counter

    monkeypatch.setattr(auth, "matching_totp_counter", lose_the_race)
    refused = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)})
    assert (refused.status_code, refused.json["error"]["code"]) == (409, "MFA_ALREADY_ENABLED")
    assert database.execute(failed).fetchone()[0] == before


def _notifications(database, user_id):
    return [
        (row["kind"], json.loads(row["detail"]) if row["detail"] else None)
        for row in database.execute("SELECT kind, detail FROM notifications WHERE user_id = ? ORDER BY id", (user_id,))
    ]


def test_sign_in_and_removal_record_how_the_code_step_was_passed_and_tell_the_owner_of_a_recovery_code(app, client, login_as, database, user_ids, totp_moment):
    login_as("analyst")
    secret, backup = _enabled_with_codes(client, totp_moment)
    client.post("/api/auth/logout")

    def last_login():
        return json.loads(database.execute("SELECT details FROM security_audit_logs WHERE action = 'login' ORDER BY id DESC LIMIT 1").fetchone()[0])

    assert client.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": totp_code(secret)}).status_code == 200
    assert last_login()["method"] == "totp"
    assert _notifications(database, user_ids["analyst"]) == []
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": backup[0]}).status_code == 200
    assert last_login()["method"] == "recovery_code"
    assert _notifications(database, user_ids["analyst"]) == [("recovery_code_used", {"purpose": "sign_in", "remaining": "9"})]
    removed = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": backup[1]})
    assert removed.status_code == 204
    details = json.loads(database.execute("SELECT details FROM security_audit_logs WHERE action = 'disabled' AND resource_type = 'mfa'").fetchone()[0])
    assert details["method"] == "recovery_code"
    assert _notifications(database, user_ids["analyst"])[-1] == ("recovery_code_used", {"purpose": "mfa_removal"})
    # Without MFA a sign-in has no code step to describe.
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json=CREDENTIALS).status_code == 200
    assert "method" not in last_login()


def _denied_sign_ins(database, user_id):
    rows = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'login' AND result = 'denied' AND resource_id = ? ORDER BY id", (str(user_id),)
    )
    return [json.loads(row[0])["reason"] for row in rows]


def test_a_wrong_code_after_the_right_password_is_recorded_and_a_locked_code_step_is_not_counted_as_a_guess(
    app, client, login_as, database, user_ids, totp_moment
):
    app.config.update(RATE_LIMIT_LOGIN_ATTEMPTS=3, RATE_LIMIT_LOGIN_ACCOUNT_ATTEMPTS=0, RATE_LIMIT_LOGIN_IP_ATTEMPTS=0, MFA_LOCK_ATTEMPTS=2)
    login_as("analyst")
    secret = _enroll(client)
    assert client.post("/api/auth/mfa/verify", json={"code": totp_code(secret, totp_moment - 30)}).status_code == 200
    browser = app.test_client()

    def sign_in(code):
        return browser.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": code})

    assert [sign_in("000000").json["error"]["code"] for _ in range(2)] == ["INVALID_MFA_CODE"] * 2
    # Right password, locked code step: the answer stays the lock (no code is compared, so nothing is counted toward the
    # sign-in limit, which would otherwise answer LOGIN_RATE_LIMITED from the next try), and each refusal is recorded.
    assert [sign_in(totp_code(secret)).json["error"]["code"] for _ in range(4)] == ["MFA_LOCKED"] * 4
    assert database.execute("SELECT COUNT(*) FROM login_attempts WHERE succeeded = 0").fetchone()[0] == 2
    assert _denied_sign_ins(database, user_ids["analyst"]) == ["invalid_mfa_code"] * 2 + ["mfa_locked"] * 4


def test_a_secret_the_server_cannot_read_is_reported_apart_from_a_wrong_code_and_a_recovery_code_still_works(
    app, client, login_as, database, user_ids, totp_moment
):
    from cryptography.fernet import Fernet

    from socify.auth import MFA_KEY_UNREADABLE_MESSAGE

    app.config.update(MFA_LOCK_ATTEMPTS=2)
    login_as("analyst")
    secret, backup = _enabled_with_codes(client, totp_moment)
    # The credential key was replaced without the rotation script: the stored secret is a token another key made.
    foreign = Fernet(Fernet.generate_key()).encrypt(secret.encode()).decode()
    database.execute("UPDATE mfa_enrollments SET secret_ciphertext = ? WHERE user_id = ?", (foreign, user_ids["analyst"]))
    database.commit()
    browser = app.test_client()
    for _ in range(3):
        answer = browser.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": totp_code(secret)})
        assert answer.status_code == 409 and answer.json["error"] == {"code": "MFA_KEY_MISMATCH", "message": MFA_KEY_UNREADABLE_MESSAGE}
    # Not the person's fault: nothing counts toward the code lock or the sign-in limits, and each refusal is recorded.
    assert database.execute("SELECT failed_codes FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0] == 0
    assert database.execute("SELECT COUNT(*) FROM login_attempts WHERE succeeded = 0").fetchone()[0] == 0
    assert _denied_sign_ins(database, user_ids["analyst"]) == ["mfa_key_mismatch"] * 3
    # A recovery code needs no secret and signs in.
    assert browser.post("/api/auth/login", json={**CREDENTIALS, "mfa_code": backup[0]}).status_code == 200
    # Removal answers the same way for a six-digit code, uncounted and recorded, and a recovery code removes MFA.
    refused = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": totp_code(secret, totp_moment + 30)})
    assert refused.status_code == 409 and refused.json["error"] == {"code": "MFA_KEY_MISMATCH", "message": MFA_KEY_UNREADABLE_MESSAGE}
    assert database.execute("SELECT failed_codes FROM mfa_enrollments WHERE user_id = ?", (user_ids["analyst"],)).fetchone()[0] == 0
    assert database.execute("SELECT COUNT(*) FROM login_attempts WHERE succeeded = 0").fetchone()[0] == 0
    record = database.execute("SELECT result, details FROM security_audit_logs WHERE action = 'reauthentication_failed'").fetchone()
    assert record["result"] == "denied" and json.loads(record["details"]) == {"path": "/api/auth/mfa", "reason": "mfa_key_mismatch"}
    assert client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": backup[1]}).status_code == 204


def test_the_authenticator_link_keeps_its_secret_whatever_the_address_holds(client, login_as, database, user_ids):
    from urllib.parse import parse_qs, unquote, urlsplit

    database.execute("UPDATE users SET email = 'first#soc?a&b%x@socify.local' WHERE id = ?", (user_ids["analyst"],))
    database.commit()
    login_as("analyst")
    enrolled = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE})
    assert enrolled.status_code == 200, enrolled.json
    link = urlsplit(enrolled.json["otpauth_uri"])
    assert (link.scheme, link.netloc, unquote(link.path)) == ("otpauth", "totp", "/SOCify:first#soc?a&b%x@socify.local")
    assert parse_qs(link.query)["secret"] == [enrolled.json["secret"]] and parse_qs(link.query)["issuer"] == ["SOCify"]


def test_the_reason_for_an_unlock_or_a_reset_is_ten_to_a_thousand_characters_once_trimmed(client, login_as, database, user_ids):
    login_as("admin")
    body = {"current_password": DEMO_LOGIN_VALUE}
    unlock = client.post(f"/api/admin/users/{user_ids['analyst']}/mfa/unlock", json={**body, "reason": "x" * 1001})
    assert unlock.status_code == 422 and unlock.json["error"] == {
        "code": "UNLOCK_REASON_REQUIRED",
        "message": "يلزم سبب واضح من 10 إلى 1000 محرف لإعادة فتح التحقق بالرمز",
    }
    path = f"/api/admin/users/{user_ids['analyst']}/mfa"
    for reason in ("x" * 1001, "  too short  "):
        reset = client.delete(path, json={**body, "reason": reason})
        assert reset.status_code == 422 and reset.json["error"] == {
            "code": "RESET_REASON_REQUIRED",
            "message": "يلزم سبب واضح من 10 إلى 1000 محرف لإعادة ضبط MFA",
        }
    assert client.delete(path, json={**body, "reason": "  " + "y" * 1000 + "  "}).status_code == 204
    details = json.loads(database.execute("SELECT details FROM security_audit_logs WHERE action = 'admin_reset'").fetchone()[0])
    assert details["reason"] == "y" * 1000
