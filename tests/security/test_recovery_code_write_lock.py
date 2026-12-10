"""Recovery codes are slow bcrypt work: up to ten comparisons when one is used, ten hashes when they are issued. None of it
runs while the request holds the database's single write lock, which would stall every other write on the server; the
code is still used up once, inside the transaction that relies on it. Turning MFA on ends the person's other sessions."""

import hashlib
import json

from socify import auth
from socify.db import get_db
from socify.security import totp_code
from tests.conftest import DEMO_LOGIN_VALUE, issue_session

CREDENTIALS = {"email": "analyst@socify.local", "password": DEMO_LOGIN_VALUE}


def _watch_the_lock(monkeypatch):
    """Record, for every recovery-code comparison and hash, whether the request held the write lock at that moment."""
    calls = []
    compare, digest = auth.verify_recovery_code, auth.hash_recovery_code

    def checked_compare(code, encoded):
        calls.append(("compare", get_db().in_transaction))
        return compare(code, encoded)

    def checked_hash(code):
        calls.append(("hash", get_db().in_transaction))
        return digest(code)

    monkeypatch.setattr(auth, "verify_recovery_code", checked_compare)
    monkeypatch.setattr(auth, "hash_recovery_code", checked_hash)
    return calls


def _session_hash(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def test_turning_mfa_on_hashes_the_codes_outside_the_lock_and_ends_the_other_sessions(app, client, login_as, database, user_ids, monkeypatch):
    login_as("analyst")
    other = issue_session(app, user_ids["analyst"])
    calls = _watch_the_lock(monkeypatch)
    secret = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE}).json["secret"]
    verified = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)})
    assert verified.status_code == 200 and len(verified.json["backup_codes"]) == 10
    assert calls == [("hash", False)] * 10
    # A session opened before MFA guarded the account (perhaps a stolen one) ends; the one that turned it on stays.
    with client.session_transaction() as state:
        current = _session_hash(state["session_id"])
    ended = dict(database.execute("SELECT session_hash, revoked_reason FROM auth_sessions WHERE user_id = ?", (user_ids["analyst"],)).fetchall())
    assert ended[_session_hash(other)] == "mfa_enabled" and ended[current] is None
    assert client.get("/api/auth/me").status_code == 200
    details = database.execute("SELECT details FROM security_audit_logs WHERE action = 'enabled' AND resource_type = 'mfa' ORDER BY id DESC").fetchone()[0]
    assert json.loads(details) == {"sessions_ended": 1}


def test_a_recovery_code_is_compared_outside_the_lock_at_sign_in_and_when_mfa_is_removed(app, client, login_as, monkeypatch):
    login_as("analyst")
    secret = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE}).json["secret"]
    codes = client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)}).json["backup_codes"]
    calls = _watch_the_lock(monkeypatch)
    signed_in = app.test_client().post("/api/auth/login", json={**CREDENTIALS, "mfa_code": codes[0]})
    assert signed_in.status_code == 200, signed_in.json
    assert calls and all(call == ("compare", False) for call in calls)
    # Used once: the same code opens nothing afterwards.
    replay = app.test_client().post("/api/auth/login", json={**CREDENTIALS, "mfa_code": codes[0]})
    assert replay.status_code == 401 and replay.json["error"]["code"] == "INVALID_MFA_CODE"
    calls.clear()
    removed = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": codes[1]})
    assert removed.status_code == 204
    assert calls and all(call == ("compare", False) for call in calls)
    assert client.get("/api/auth/mfa/status").json["enabled"] is False


def test_a_wrong_recovery_code_still_removes_nothing(client, login_as, monkeypatch):
    login_as("analyst")
    secret = client.post("/api/auth/mfa/enroll", json={"current_password": DEMO_LOGIN_VALUE}).json["secret"]
    assert client.post("/api/auth/mfa/verify", json={"code": totp_code(secret)}).status_code == 200
    calls = _watch_the_lock(monkeypatch)
    refused = client.delete("/api/auth/mfa", json={"current_password": DEMO_LOGIN_VALUE, "code": "0" * 32})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "REAUTHENTICATION_FAILED"
    assert len(calls) == 10 and all(call == ("compare", False) for call in calls)
    status = client.get("/api/auth/mfa/status").json
    assert status["enabled"] is True and status["recovery_codes_remaining"] == 10
