import hashlib
import math
import re
import secrets
import sqlite3
import unicodedata
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import timedelta
from typing import Any, TypeGuard
from urllib.parse import quote, unquote

import bcrypt
from flask import Blueprint, current_app, flash, g, jsonify, redirect, render_template, request, session, url_for
from flask_wtf.csrf import generate_csrf

from .account_policy import MANAGEMENT_ROLES, manager_mfa_required, session_restriction
from .api_contract import answers, boolean, request_body, text
from .audit import record_audit
from .db import get_db, inserted_id, transaction
from .maintenance import prune_if_due
from .recovery_codes import hash_recovery_code, verify_recovery_code
from .roles import ACTIVE_ROLES
from .security import (
    actor_id,
    current_user,
    decrypt_secret,
    encrypt_secret,
    error_response,
    generate_totp_secret,
    login_required,
    matching_totp_counter,
    normalize_code,
    password_context,
    password_error,
    require_permission,
)
from .timeutils import iso_now, iso_stamp, parse_timestamp, utc_now

auth_api = Blueprint("auth", __name__)


def _active_user() -> dict[str, Any]:
    user = current_user()
    if user is None:
        raise PermissionError("authentication required")
    return user


DELEGATE_ACCOUNT_MESSAGE = "اسم الحساب المرتبط وكلمة مروره ومصادقته تدار في فريق مزود الخدمة"


def _delegate_account_refused():
    """A linked MSSP account is a passwordless copy of its provider-side account, kept in step from it: its name,
    password and MFA are changed there, never in the client team (same code as API tokens refuse it with)."""
    return error_response("DELEGATE_ACCOUNT_MANAGED", DELEGATE_ACCOUNT_MESSAGE, 409)


def unsafe_name(value: str) -> bool:
    """A person's name is shown on every page and in audit records, often beside text in the other direction, so control,
    format (direction overrides included), private-use and unassigned characters (Unicode category C) are refused
    wherever a name is set: at registration and on the profile page."""
    return any(unicodedata.category(char).startswith("C") for char in value)


def _bounded_utf8(value: object, maximum: int) -> TypeGuard[str]:
    try:
        return isinstance(value, str) and len(value.encode()) <= maximum
    except UnicodeError:
        return False


def _password_matches(candidate: object, encoded: object) -> bool:
    if not _bounded_utf8(candidate, 72) or not candidate:
        return False
    if isinstance(encoded, str):
        try:
            matched = bcrypt.checkpw(candidate.encode(), encoded.encode())
        except (ValueError, UnicodeError):
            matched = None
        if matched is not None:
            return matched
    bcrypt.hashpw(candidate.encode(), bcrypt.gensalt(rounds=12))
    return False


def _payload() -> dict[str, Any]:
    if request.is_json:
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}
    return dict(request.form)


def _identifier_hash(email: str) -> str:
    pepper = current_app.config["SECRET_KEY"]
    raw = pepper if isinstance(pepper, bytes) else str(pepper).encode()
    return hashlib.sha256(raw + email.strip().lower().encode()).hexdigest()


def _window_start() -> str:
    return iso_stamp(utc_now() - timedelta(seconds=int(current_app.config["RATE_LIMIT_LOGIN_WINDOW_SECONDS"])))


def _failures(identity: str, ip_address: str) -> int:
    """Failures for this identity from this address inside the window and after its most recent success there.

    A success closes the count, so a user who signs in correctly many times is never locked out by earlier mistakes.
    Row ids order the attempts, so a failure recorded in the same second as a later success is not counted.
    """
    digest = _identifier_hash(identity)
    return int(
        get_db()
        .execute(
            """SELECT COUNT(*) FROM login_attempts WHERE identifier_hash = ? AND ip_address = ? AND succeeded = 0 AND occurred_at >= ?
            AND id > COALESCE((SELECT MAX(id) FROM login_attempts WHERE identifier_hash = ? AND ip_address = ? AND succeeded = 1), 0)""",
            (digest, ip_address, _window_start(), digest, ip_address),
        )
        .fetchone()[0]
    )


def _account_failures(identity: str) -> int:
    """Failures for this identity from every address inside the window and after its most recent success from any address."""
    digest = _identifier_hash(identity)
    return int(
        get_db()
        .execute(
            """SELECT COUNT(*) FROM login_attempts WHERE identifier_hash = ? AND succeeded = 0 AND occurred_at >= ?
            AND id > COALESCE((SELECT MAX(id) FROM login_attempts WHERE identifier_hash = ? AND succeeded = 1), 0)""",
            (digest, _window_start(), digest),
        )
        .fetchone()[0]
    )


def _rate_limited(email: str, ip_address: str) -> bool:
    return _failures(email, ip_address) >= int(current_app.config["RATE_LIMIT_LOGIN_ATTEMPTS"])


def _address_rate_limited(ip_address: str) -> bool:
    """Bound failures from one address across every account, so rotating usernames does not reset the limit. Only failed
    sign-ins count: the other limiters keep their own rows in the same table, and a collector sending an old ingest key
    from an office's address must not lock everyone there out of signing in."""
    limit = int(current_app.config.get("RATE_LIMIT_LOGIN_IP_ATTEMPTS") or 0)
    if limit <= 0:
        return False
    count = (
        get_db()
        .execute(
            "SELECT COUNT(*) FROM login_attempts WHERE ip_address = ? AND succeeded = 0 AND occurred_at >= ? AND kind = 'sign_in'",
            (ip_address, _window_start()),
        )
        .fetchone()[0]
    )
    return int(count) >= limit


def _account_throttle_delay(failures: int) -> int:
    """Seconds an account waits after its latest failure: 30, then doubling with each further failure, never past the window."""
    limit = int(current_app.config.get("RATE_LIMIT_LOGIN_ACCOUNT_ATTEMPTS") or 0)
    window = int(current_app.config["RATE_LIMIT_LOGIN_WINDOW_SECONDS"])
    return min(30 * 2 ** min(max(failures - limit, 0), 16), window)


def _account_throttle_seconds(identity: str, ip_address: str) -> int:
    """How long this account must wait before another password check from this address; 0 when it may go ahead.

    Failures are counted across every address since the account's last success. An address the account has signed in
    from before is not throttled, so guessing from elsewhere slows the guesser without locking the owner out.
    Unknown and existing accounts are treated alike, so the answer reveals nothing about which accounts exist.
    """
    limit = int(current_app.config.get("RATE_LIMIT_LOGIN_ACCOUNT_ATTEMPTS") or 0)
    if limit <= 0:
        return 0
    failures = _account_failures(identity)
    if failures < limit:
        return 0
    digest = _identifier_hash(identity)
    if get_db().execute("SELECT 1 FROM login_attempts WHERE identifier_hash = ? AND ip_address = ? AND succeeded = 1 LIMIT 1", (digest, ip_address)).fetchone():
        return 0
    latest = get_db().execute("SELECT MAX(occurred_at) FROM login_attempts WHERE identifier_hash = ? AND succeeded = 0", (digest,)).fetchone()[0]
    remaining = (parse_timestamp(latest) + timedelta(seconds=_account_throttle_delay(failures)) - utc_now()).total_seconds()
    return max(0, math.ceil(remaining))


def _note_account_failure(identity: str, user: sqlite3.Row | None) -> None:
    """Once failures reach the account limit, each further one is audited for the team's managers to see."""
    limit = int(current_app.config.get("RATE_LIMIT_LOGIN_ACCOUNT_ATTEMPTS") or 0)
    if user is None or limit <= 0:
        return
    failures = _account_failures(identity)
    if failures >= limit:
        record_audit(
            get_db(),
            "login_throttled",
            "user",
            user["id"],
            "denied",
            {"failures": failures, "retry_after": _account_throttle_delay(failures)},
            workspace=int(user["workspace_id"] or 1),
        )


def _failures_since_last_success(identity: str, before: int) -> int:
    """Failures for this identity after its previous success and before attempt ``before`` (the one now succeeding)."""
    digest = _identifier_hash(identity)
    return int(
        get_db()
        .execute(
            "SELECT COUNT(*) FROM login_attempts WHERE identifier_hash = ? AND succeeded = 0 AND id < ? AND id > COALESCE((SELECT MAX(id) FROM login_attempts WHERE identifier_hash = ? AND succeeded = 1 AND id < ?), 0)",
            (digest, before, digest, before),
        )
        .fetchone()[0]
    )


def attempts_exhausted(identity: str, limit_key: str) -> bool:
    """Failure-only limiter for unauthenticated endpoints; successful requests are never counted."""
    limit = int(current_app.config.get(limit_key) or 0)
    return limit > 0 and _failures(identity, request.remote_addr or "unknown") >= limit


def record_failed_attempt(identity: str, kind: str) -> None:
    """Count a failure for one of the limiters other than sign-in (``ATTEMPT_KINDS``)."""
    if kind not in ATTEMPT_KINDS - {"sign_in"}:
        raise ValueError(kind)
    _record_attempt(identity, request.remote_addr or "unknown", False, kind)


# What a wrong ingest credential can be sent to: an alert intake integration, a log source's ingest key, an API token.
CREDENTIAL_RESOURCES = frozenset({"intake_integration", "source", "api_token"})


def record_rejected_credential(resource: str, resource_id: int, workspace: int, details: dict[str, Any] | None = None) -> None:
    """Tell a team that a wrong credential was sent to one of its ingest endpoints (``CREDENTIAL_RESOURCES``): one audit
    record per endpoint and client address in each sign-in window. The failure limiter counts every attempt but writes
    nothing a team can read, so without this record a team never learns that someone outside is guessing, or that a
    forgotten integration still sends with a revoked secret. Checked and written in one short write, so a burst of
    guesses still makes one record."""
    if resource not in CREDENTIAL_RESOURCES:
        raise ValueError(resource)
    window = int(current_app.config.get("RATE_LIMIT_LOGIN_WINDOW_SECONDS") or 900)
    since = iso_stamp(utc_now() - timedelta(seconds=window))
    with _short_write():
        recent = (
            get_db()
            .execute(
                "SELECT 1 FROM security_audit_logs WHERE workspace_id = ? AND action = 'credential_rejected' AND resource_type = ? AND resource_id = ? "
                "AND ip_address IS ? AND created_at >= ? LIMIT 1",
                (workspace, resource, str(resource_id), request.remote_addr, since),
            )
            .fetchone()
        )
        if recent is None:
            record_audit(get_db(), "credential_rejected", resource, resource_id, "denied", details or {}, workspace=workspace)


# What a row of login_attempts was an attempt at. Every limiter keeps its rows in that table; only the per-address
# sign-in limit (_address_rate_limited) reads across identities, and it counts sign-ins alone.
ATTEMPT_KINDS = frozenset({"sign_in", "reauthentication", "registration", "api_token", "intake_signature", "source_key", "metrics_token"})


def _record_attempt(email: str, ip_address: str, succeeded: bool, kind: str) -> int:
    cursor = get_db().execute(
        "INSERT INTO login_attempts (identifier_hash, ip_address, succeeded, occurred_at, kind) VALUES (?, ?, ?, ?, ?)",
        (_identifier_hash(email), ip_address, 1 if succeeded else 0, iso_now(), kind),
    )
    return inserted_id(cursor)


@contextmanager
def _short_write() -> Iterator[sqlite3.Connection]:
    """A short write transaction, or the caller's own when one is already open (SQLite transactions do not nest)."""
    connection = get_db()
    if connection.in_transaction:
        yield connection
        return
    with transaction(connection) as active:
        yield active


def _settle_attempt(attempt: int, succeeded: bool) -> None:
    """Mark a reserved attempt as a success, or withdraw it when it turned out not to be an attempt at all (the first
    step of a two-step sign-in). A reserved attempt left as it is stays counted as a failure."""
    with _short_write() as connection:
        if succeeded:
            connection.execute("UPDATE login_attempts SET succeeded = 1 WHERE id = ?", (attempt,))
        else:
            connection.execute("DELETE FROM login_attempts WHERE id = ?", (attempt,))


def step_up_account(user: dict[str, Any]) -> tuple[int, str | None]:
    """Whose password a step-up re-check verifies, and its hash: the person's own account. A linked MSSP account has no
    usable password of its own; its owner proves themselves with their home account's password, accepted only while
    that account is active and the grant behind the linked account still stands. Failures count against the home
    account, the one whose password is being tried."""
    if not user.get("delegate_of"):
        row = get_db().execute("SELECT password_hash FROM users WHERE id = ? AND is_active = 1", (user["id"],)).fetchone()
        return int(user["id"]), row["password_hash"] if row else None
    home = int(user["delegate_of"])
    row = (
        get_db()
        .execute(
            "SELECT home.password_hash FROM users home JOIN tenant_grants g ON g.user_id = home.id "
            "WHERE home.id = ? AND home.is_active = 1 AND home.delegate_of IS NULL AND g.delegate_user_id = ? AND g.revoked_at IS NULL",
            (home, user["id"]),
        )
        .fetchone()
    )
    return home, row["password_hash"] if row else None


def _reauthentication_identity(user_id: int) -> str:
    return f"reauth:{user_id}"


def _reauthentication_blocked(user_id: int) -> bool:
    """True once the account has used up its password re-checks; counted across addresses, since a stolen session may move."""
    limit = int(current_app.config.get("RATE_LIMIT_REAUTH_ATTEMPTS") or 0)
    return limit > 0 and _account_failures(_reauthentication_identity(user_id)) >= limit


def _record_reauthentication(user_id: int, succeeded: bool) -> None:
    _record_attempt(_reauthentication_identity(user_id), request.remote_addr or "unknown", succeeded, "reauthentication")


def _end_current_session(reason: str) -> None:
    raw = session.get("session_id")
    if isinstance(raw, str):
        digest = hashlib.sha256(raw.encode()).hexdigest()
        get_db().execute(
            "UPDATE auth_sessions SET revoked_at = ?, revoked_reason = ? WHERE session_hash = ? AND revoked_at IS NULL", (iso_now(), reason, digest)
        )
    session.clear()


def _reauthentication_limited(user_id: int):
    """Refuse further guesses; by default the session that kept guessing is ended, so a stolen session cannot go on."""
    end_session = bool(current_app.config.get("REAUTH_REVOKE_SESSION", True))
    record_audit(get_db(), "reauthentication_limited", "auth", user_id, "denied", {"path": request.path, "session_ended": end_session}, actor=user_id)
    if end_session:
        _end_current_session("reauthentication_limit")
    return error_response(
        "REAUTH_RATE_LIMITED", "محاولات تحقق خاطئة كثيرة من هذا الحساب. سجّل الدخول من جديد أو حاول لاحقًا", 429, {"session_ended": end_session}
    )


def _reauthentication_failed(user_id: int, code: str, message: str, status: int, *, counted: bool = False):
    """Refuse a wrong re-check; ``counted`` when the attempt was already reserved as a failure (``_reserve_reauthentication``).
    Every wrong re-check is audited, not only the one that reaches the limit: the limit counts per window, so a patient
    guesser who stays under it would otherwise leave no trace."""
    if not counted:
        _record_reauthentication(user_id, False)
    record_audit(get_db(), "reauthentication_failed", "auth", user_id, "denied", {"path": request.path}, actor=user_id)
    if _reauthentication_blocked(user_id):
        return _reauthentication_limited(user_id)
    return error_response(code, message, status)


def _reserve_reauthentication(user_id: int) -> int | None:
    """Check the re-check limit and count this attempt, as a failure until it succeeds, in one short write before the slow
    password comparison: requests sent at once queue here, so a burst cannot run more guesses than the limit allows.
    Returns the reserved attempt, or None when the limit is already used up."""
    with _short_write():
        if _reauthentication_blocked(user_id):
            return None
        return _record_attempt(_reauthentication_identity(user_id), request.remote_addr or "unknown", False, "reauthentication")


# What a refused re-check says: which of the two things the person typed was wrong. The password can already be tried
# alone on the enrolment and step-up routes, and every route shares one attempt limit, so naming it reveals nothing more.
INCORRECT_REAUTH_MESSAGE = "كلمة المرور الحالية غير صحيحة"
INCORRECT_CODE_MESSAGE = "رمز المصادقة غير صحيح أو سبق استخدامه"


def step_up_refusal(user: dict[str, Any], supplied: object, message: str):
    """The password re-check every sensitive decision shares (containment on an important target, a promotion to manager,
    deactivating a manager, an administrator's MFA reset): None when ``supplied`` is the person's own password, else the
    refusal. A linked MSSP account proves itself with its home account (``step_up_account``). A request that sends no
    password learns that one is needed (REAUTHENTICATION_REQUIRED with the caller's ``message``, which is what makes the
    interface ask) and is not counted as a guess; a wrong one answers REAUTHENTICATION_FAILED, saying the password was
    wrong, and counts toward the shared limit."""
    account, stored = step_up_account(user)
    if _reauthentication_blocked(account):
        return _reauthentication_limited(account)
    if supplied is None:
        return error_response("REAUTHENTICATION_REQUIRED", message, 403)
    attempt = _reserve_reauthentication(account)
    if attempt is None:
        return _reauthentication_limited(account)
    if not _password_matches(supplied, stored):
        return _reauthentication_failed(account, "REAUTHENTICATION_FAILED", INCORRECT_REAUTH_MESSAGE, 403, counted=True)
    _settle_attempt(attempt, True)
    return None


def end_person_sessions(user_id: int, reason: str, keep_session_hash: str | None = None) -> int:
    """End every open session of a person: their own account's and those of each linked MSSP account they own. A linked
    account acts only inside a session its owner started, so a credential event on the owner (password change, MFA reset
    or removal, deactivation, role change) must end those sessions too. ``keep_session_hash`` spares the session making
    the change. Returns how many sessions ended."""
    return int(
        get_db()
        .execute(
            "UPDATE auth_sessions SET revoked_at = ?, revoked_reason = ? WHERE revoked_at IS NULL AND session_hash IS NOT ? "
            "AND (user_id = ? OR user_id IN (SELECT id FROM users WHERE delegate_of = ?))",
            (iso_now(), reason, keep_session_hash, user_id, user_id),
        )
        .rowcount
    )


def current_session_hash() -> str | None:
    raw = session.get("session_id")
    return hashlib.sha256(raw.encode()).hexdigest() if isinstance(raw, str) else None


RECOVERY_CODE = re.compile(r"[0-9A-Fa-f]{10}|[0-9A-Fa-f]{32}")


def _recovery_match(user_id: int, candidate: object) -> int | None:
    """The unused recovery code ``candidate`` matches, compared before any write transaction opens: each comparison is a
    slow bcrypt check (up to ten per attempt), and holding the database's single write lock through them would stall
    every other write on the server. The caller uses the code up inside its own transaction (``_mfa_valid``)."""
    code = normalize_code(candidate)
    if code is None or not RECOVERY_CODE.fullmatch(code):
        return None
    rows = get_db().execute("SELECT id, code_hash FROM mfa_backup_codes WHERE user_id = ? AND consumed_at IS NULL", (user_id,)).fetchall()
    return next((int(row["id"]) for row in rows if verify_recovery_code(code, row["code_hash"])), None)


def _consume_recovery_code(user_id: int, code_id: int) -> bool:
    """Use up a matched recovery code once: of two requests that matched the same code, only one changes the row."""
    consumed = get_db().execute(
        "UPDATE mfa_backup_codes SET consumed_at = ? WHERE id = ? AND user_id = ? AND consumed_at IS NULL", (iso_now(), code_id, user_id)
    )
    return consumed.rowcount == 1


def _backup_code_valid(user_id: int, code: str) -> bool:
    match = _recovery_match(user_id, code)
    return match is not None and _consume_recovery_code(user_id, match)


class MfaSecretUnreadable(Exception):
    """The stored authenticator secret cannot be decrypted with the server's key (a key replaced without the rotation
    script, a database restored beside another key). A six-digit code cannot be checked then: the fault is the server's,
    so it is not counted against the person, and a recovery code, which needs no secret, still works."""


# Said at sign-in and at MFA removal, where the person cannot enrol again; enrolment keeps its own sentence.
MFA_KEY_UNREADABLE_MESSAGE = "تعذرت على الخادم قراءة إعداد المصادقة لهذا الحساب. استخدم رمز استرداد، أو تواصل مع مسؤول الفريق"


def _mfa_valid(user_id: int, candidate: object, consume: bool = False, recovery: int | None = None) -> bool:
    """Whether ``candidate`` is a current TOTP code or a recovery code (True when the account has no MFA). A recovery
    code counts only as ``recovery``, the code ``_recovery_match`` found for it before the transaction, and is used up
    here. Raises MfaSecretUnreadable for a six-digit code when the stored secret cannot be read."""
    enrollment = get_db().execute("SELECT secret_ciphertext, enabled FROM mfa_enrollments WHERE user_id = ?", (user_id,)).fetchone()
    if not enrollment or not enrollment["enabled"]:
        return True
    # Typed on any keyboard: Arabic-Indic digits and spaces are read as the code (socify.security.normalize_code).
    candidate = normalize_code(candidate)
    if candidate is None or not (re.fullmatch(r"[0-9]{6}", candidate) or RECOVERY_CODE.fullmatch(candidate)):
        return False
    if len(candidate) != 6:
        # Checked against its own verifier, before and without the secret: a recovery code is the way in when the
        # secret cannot be read.
        return recovery is not None and _consume_recovery_code(user_id, recovery)
    try:
        secret = decrypt_secret(enrollment["secret_ciphertext"])
    except ValueError as exc:
        raise MfaSecretUnreadable from exc
    counter = matching_totp_counter(secret, candidate)
    if counter is None:
        return False
    if not consume:
        return True
    # A code that already opened a session cannot open another one inside its validity window.
    accepted = get_db().execute(
        "UPDATE mfa_enrollments SET last_totp_counter = ? WHERE user_id = ? AND (last_totp_counter IS NULL OR last_totp_counter < ?)",
        (counter, user_id, counter),
    )
    return accepted.rowcount == 1


MFA_LOCKED_MESSAGE = "أُوقف التحقق بالرمز لهذا الحساب بعد رموز خاطئة متتالية كثيرة؛ اطلب من مسؤول الفريق إعادة فتحه"


def _mfa_locked(user_id: int) -> bool:
    """Whether wrong codes in a row reached SOCIFY_MFA_LOCK_ATTEMPTS: the code step then refuses even a right code until
    an administrator unlocks it and keeps the person's MFA (admin_unlock_mfa), or the server administrator resets their
    password."""
    limit = int(current_app.config.get("MFA_LOCK_ATTEMPTS") or 0)
    row = get_db().execute("SELECT failed_codes FROM mfa_enrollments WHERE user_id = ? AND enabled = 1", (user_id,)).fetchone()
    return limit > 0 and row is not None and int(row["failed_codes"]) >= limit


def _note_mfa_failure(user: Mapping[str, Any]) -> None:
    """Count a wrong code against the account with no time window: the sign-in limits above slow guessing but reset
    with their window, which leaves room for thousands of guesses a day at a six-digit code once the password is known.
    Every code check counts here, at sign-in and when MFA is removed: the removal's password re-check counts only the
    failures since the last right password, and a right password is easy for whoever holds it to send. The wrong code
    that reaches the limit is audited and the team's administrators, who can unlock it, are told."""
    limit = int(current_app.config.get("MFA_LOCK_ATTEMPTS") or 0)
    get_db().execute("UPDATE mfa_enrollments SET failed_codes = failed_codes + 1 WHERE user_id = ? AND enabled = 1", (user["id"],))
    row = get_db().execute("SELECT failed_codes FROM mfa_enrollments WHERE user_id = ?", (user["id"],)).fetchone()
    if limit <= 0 or row is None or int(row["failed_codes"]) != limit:
        return
    workspace = int(user["workspace_id"] or 1)
    record_audit(get_db(), "mfa_locked", "user", user["id"], "denied", {"failures": limit}, workspace=workspace)
    from .notifications import account_administrators, notify

    name = get_db().execute("SELECT socify_user_name(name, name_ar, name_en) FROM users WHERE id = ?", (user["id"],)).fetchone()[0]
    notify(account_administrators(workspace), "mfa_locked", workspace=workspace, detail={"member": str(name or "")})


def _verification_method(recovery: int | None) -> str:
    """How a code step was passed, for its audit record: a recovery code (``_recovery_match`` found one before the
    transaction, and ``_mfa_valid`` accepted it) or the authenticator's current code. Six digits never match a recovery
    code, so the two cannot be confused."""
    return "recovery_code" if recovery is not None else "totp"


def _note_recovery_code_use(user: Mapping[str, Any], purpose: str) -> None:
    """Tell the account's owner that one of its recovery codes was used: to sign in (with how many are left, so they know
    when to issue new ones) or to remove MFA. A recovery code is the credential most likely to be used by someone else (a
    saved file, a printed sheet), so its use reaches the owner, not only the audit log that managers read."""
    from .notifications import notify

    detail = {"purpose": purpose}
    if purpose == "sign_in":
        remaining = get_db().execute("SELECT COUNT(*) FROM mfa_backup_codes WHERE user_id = ? AND consumed_at IS NULL", (user["id"],)).fetchone()[0]
        detail["remaining"] = str(int(remaining))
    notify([int(user["id"])], "recovery_code_used", workspace=int(user["workspace_id"] or 1), detail=detail)


def _start_session(user: sqlite3.Row, not_after: str | None = None, details: dict[str, Any] | None = None) -> dict[str, Any]:
    row = user
    raw_session_id = secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw_session_id.encode()).hexdigest()
    now = utc_now()
    expiry = now + current_app.permanent_session_lifetime
    if not_after is not None:
        # A session that replaces another without a sign-in (an MSSP switch) keeps the absolute lifetime of the sign-in
        # it came from, so switching back and forth never extends it.
        expiry = min(expiry, parse_timestamp(not_after))
    session.clear()
    # The principal cached for this request belonged to the session just ended; whatever runs next in the request (an
    # audit entry, a permission check) resolves the new one.
    g.pop("current_user", None)
    session.permanent = True
    session["user_id"] = int(row["id"])
    session["workspace_id"] = int(row["workspace_id"] or 1)
    session["user_role"] = str(row["role"])
    session["session_id"] = raw_session_id
    get_db().execute(
        """INSERT INTO auth_sessions
        (session_hash, user_id, workspace_id, created_at, last_seen_at, expires_at, ip_address, user_agent)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            digest,
            row["id"],
            row["workspace_id"] or 1,
            iso_stamp(now),
            iso_stamp(now),
            iso_stamp(expiry),
            request.remote_addr or "unknown",
            request.headers.get("User-Agent", "")[:500],
        ),
    )
    get_db().execute("UPDATE users SET last_login = ? WHERE id = ?", (iso_now(), row["id"]))
    record_audit(get_db(), "login", "auth", row["id"], details=details, actor=int(row["id"]), workspace=int(row["workspace_id"] or 1))
    prune_if_due(get_db())
    return {"id": row["id"], "email": row["email"], "name": row["name"], "role": row["role"], "workspace_id": row["workspace_id"] or 1}


def _login_denied(user: Mapping[str, Any], reason: str) -> None:
    """A refused sign-in of an existing account, recorded in its team's audit log with the reason."""
    record_audit(get_db(), "login", "auth", user["id"], "denied", {"reason": reason}, actor=int(user["id"]), workspace=int(user["workspace_id"] or 1))


def _login_response(data: dict[str, Any]):
    email = data.get("email")
    password = data.get("password")
    ip_address = request.remote_addr or "unknown"
    if not _bounded_utf8(email, 320) or not isinstance(email, str) or not _bounded_utf8(password, 72) or not email.strip() or not password:
        return error_response("INVALID_CREDENTIALS", "بيانات الدخول غير صحيحة", 401)
    normalized_email = email.strip().lower()
    # The limits are checked and this attempt counted (as a failure until it succeeds) in one short write transaction,
    # before the slow password check: concurrent requests queue here, so a burst sent at once cannot all pass a limit
    # that only some of them should.
    with transaction():
        if _rate_limited(normalized_email, ip_address) or _address_rate_limited(ip_address):
            return error_response("LOGIN_RATE_LIMITED", "تجاوزت الحد المسموح لمحاولات الدخول. حاول لاحقًا", 429)
        wait = _account_throttle_seconds(normalized_email, ip_address)
        if wait:
            body, status = error_response("LOGIN_RATE_LIMITED", "محاولات دخول خاطئة كثيرة لهذا الحساب. أعد المحاولة بعد قليل", 429, {"retry_after": wait})
            body.headers["Retry-After"] = str(wait)
            return body, status
        attempt = _record_attempt(normalized_email, ip_address, False, "sign_in")
    user = (
        get_db()
        .execute(
            "SELECT u.id, u.email, u.password_hash, u.name, u.role, u.workspace_id, u.is_active, u.delegate_of, "
            "w.is_active AS workspace_active FROM users u JOIN workspaces w ON w.id = u.workspace_id WHERE lower(u.email) = ?",
            (normalized_email,),
        )
        .fetchone()
    )
    matched = _password_matches(password, user["password_hash"] if user else None)
    # A linked MSSP account never signs in by password; its owner switches into it. A member of a switched-off team
    # gets the same answer as a wrong password, before any MFA step, so the second step tells nothing about them.
    valid_password = bool(user and user["is_active"] and user["workspace_active"] and matched and user["delegate_of"] is None)
    if not valid_password:
        _note_account_failure(normalized_email, user)
        if user:
            _login_denied(user, "invalid_credentials")
        return error_response("INVALID_CREDENTIALS", "بيانات الدخول غير صحيحة", 401)
    enrollment = get_db().execute("SELECT enabled FROM mfa_enrollments WHERE user_id = ?", (user["id"],)).fetchone()
    if enrollment and enrollment["enabled"] and not data.get("mfa_code"):
        # The first step of a two-step sign-in: the password was right and no code was sent yet. This is not a failure.
        _settle_attempt(attempt, False)
        return error_response("MFA_REQUIRED", "أدخل رمز المصادقة متعددة العوامل", 428)
    missed = _failures_since_last_success(normalized_email, attempt)
    recovery = _recovery_match(int(user["id"]), data.get("mfa_code")) if enrollment and enrollment["enabled"] and not _mfa_locked(int(user["id"])) else None
    with transaction():
        # Read again where the session is written: an account switched off (or a team deactivated) while the password
        # was being checked opens no session.
        current = (
            get_db()
            .execute(
                "SELECT u.id, u.email, u.name, u.role, u.workspace_id, u.is_active, u.delegate_of, u.must_change_password "
                "FROM users u JOIN workspaces w ON w.id = u.workspace_id "
                "WHERE u.id = ? AND u.is_active = 1 AND u.delegate_of IS NULL AND w.is_active = 1",
                (user["id"],),
            )
            .fetchone()
        )
        if current is None:
            return error_response("INVALID_CREDENTIALS", "بيانات الدخول غير صحيحة", 401)
        # The code is checked, and a TOTP step or recovery code used up, only for an account that may open a session
        # now and in the same transaction as that session.
        if _mfa_locked(int(user["id"])):
            # No code is compared, so the reserved attempt is withdrawn, as on the other exits that are not a guess: the
            # right password, refused here, would otherwise count toward the limits and hide the lock behind them.
            _settle_attempt(attempt, False)
            _login_denied(user, "mfa_locked")
            return error_response("MFA_LOCKED", MFA_LOCKED_MESSAGE, 423)
        try:
            valid = _mfa_valid(int(user["id"]), data.get("mfa_code"), consume=True, recovery=recovery)
        except MfaSecretUnreadable:
            # The server's key cannot read the secret: nothing is counted against the person; the record tells the team
            # administrator and the server administrator that the key is wrong.
            _settle_attempt(attempt, False)
            _login_denied(user, "mfa_key_mismatch")
            return error_response("MFA_KEY_MISMATCH", MFA_KEY_UNREADABLE_MESSAGE, 409)
        if not valid:
            _note_account_failure(normalized_email, user)
            _note_mfa_failure(user)
            # Right password, wrong second factor: recorded every time, as a wrong password is, since the limits above
            # record only the failure that reaches them.
            _login_denied(user, "invalid_mfa_code")
            return error_response("INVALID_MFA_CODE", "رمز المصادقة غير صحيح", 401)
        get_db().execute("UPDATE mfa_enrollments SET failed_codes = 0 WHERE user_id = ? AND failed_codes != 0", (user["id"],))
        _settle_attempt(attempt, True)
        # The sign-in record says how the code step was passed, for an account that has one.
        mfa_on = bool(enrollment and enrollment["enabled"])
        signed_in = _start_session(current, details={"method": _verification_method(recovery)} if mfa_on else None)
        if mfa_on and recovery is not None:
            _note_recovery_code_use(current, "sign_in")
        restriction = session_restriction(dict(current))
    limit = int(current_app.config.get("RATE_LIMIT_LOGIN_ACCOUNT_ATTEMPTS") or 0)
    if limit > 0 and missed >= limit:
        # Shown once to the owner after sign-in: someone failed to sign in to this account many times.
        session["security_notice"] = {"failed_sign_ins": missed}
    # A session held by the account policy says so at once, so the sign-in page can go straight to the profile page.
    return jsonify(
        {"message": "تم تسجيل الدخول", "user": signed_in, "session_restriction": restriction, "correlation_id": request.environ.get("socify.correlation_id")}
    )


def safe_next_path(value: object) -> str:
    """A same-site page to return to after sign-in; anything else, including other sites and API paths, falls back to the case list."""
    # Only URL characters: browsers drop tabs and newlines, so "/<TAB>/evil.example" would turn into "//evil.example".
    if not isinstance(value, str) or len(value) > 2048 or not re.fullmatch(r"/(?![/\\])[A-Za-z0-9\-._~!$&'()*+,;=:@%/?]*", value):
        return "/cases"
    if unquote(value).startswith(("//", "/\\")):
        return "/cases"
    path = value.rstrip("?")
    if path.split("?", 1)[0] in {"/login", "/logout", "/register"} or path.startswith("/api/"):
        return "/cases"
    # Built from a fixed "/" and the remainder without leading slashes, so the result is a path on this site by
    # construction (never "//host"), whatever the checks above let through.
    return "/" + path[1:].lstrip("/\\")


@auth_api.get("/login")
def login_page():
    next_path = safe_next_path(request.args.get("next"))
    if current_user():
        return redirect(next_path)
    return render_template("login.html", csrf_token=generate_csrf(), next_path=next_path, session_ended_idle=request.args.get("reason") == "idle")


@auth_api.post("/login")
def login_form():
    data = _payload()
    response = _login_response(data)
    if request.is_json:
        return response
    if isinstance(response, tuple):
        messages = {
            "LOGIN_RATE_LIMITED": "محاولات دخول كثيرة. انتظر انتهاء مدة الحماية ثم أعد المحاولة دون تكرار الطلب.",
            "MFA_REQUIRED": "أدخل رمز المصادقة متعددة العوامل أو رمز الاسترداد الخاص بك.",
            "INVALID_MFA_CODE": "رمز المصادقة غير صحيح. تحقق من الرمز وتوقيت جهازك.",
            "MFA_LOCKED": MFA_LOCKED_MESSAGE,
            "MFA_KEY_MISMATCH": MFA_KEY_UNREADABLE_MESSAGE,
        }
        body = response[0].get_json(silent=True) or {}
        code = body.get("error", {}).get("code")
        # Asking for the code is the next step of signing in, not a failure: shown in the plain notice tone and announced
        # politely (role="status" in login.html), as the page with JavaScript shows it.
        flash(messages.get(code, "تعذر تسجيل الدخول. تحقق من البريد وكلمة المرور."), "info" if code == "MFA_REQUIRED" else "error")
        next_path = safe_next_path(data.get("next"))
        follow: dict[str, Any] = {"next": next_path} if next_path != "/cases" else {}
        # The code field stays open where a code (or, when the server cannot read the secret, a recovery code) helps.
        if body.get("error", {}).get("code") in {"MFA_REQUIRED", "INVALID_MFA_CODE", "MFA_KEY_MISMATCH"}:
            return redirect(url_for("auth.login_page", mfa=1, **follow))
        return redirect(url_for("auth.login_page", **follow))
    return redirect(safe_next_path(data.get("next")))


@auth_api.post("/api/auth/login")
@answers(200, 401, 409, 423, 428, 429)
@request_body(
    {
        "email": text(320, format="email"),
        "password": text(72),
        "mfa_code": text(description="The code from the authenticator app, or an unused recovery code, once the password step answered 428"),
    },
    required=("email", "password"),
    forms=True,
)
def login_api():
    return _login_response(_payload())


@auth_api.get("/register")
def register_page():
    return render_template("register.html", csrf_token=generate_csrf())


# What an invitation's registration sends, from the API (its body declaration) and from the registration page's form.
REGISTRATION_FIELDS = {
    "invitation_token": text(200, min_length=32),
    "email": text(format="email", description="The address the invitation was issued to"),
    "name": text(120, min_length=2),
    "password": text(128, min_length=12),
    "csrf_token": text(description="The page form's CSRF token; an API client sends X-CSRFToken instead"),
}


def _register(data: dict[str, Any]):
    if attempts_exhausted("registration", "RATE_LIMIT_REGISTER_ATTEMPTS"):
        return error_response("REGISTRATION_RATE_LIMITED", "محاولات تسجيل مرفوضة كثيرة من هذا العنوان. حاول لاحقًا", 429)
    response = _register_account(data)
    # Only rejected invitations and existing accounts count; ordinary validation mistakes never lock a real user out.
    if response[1] in {403, 409} or (response[1] == 422 and response[0].get_json()["error"]["code"] == "INVALID_INVITATION"):
        record_failed_attempt("registration", "registration")
    return response


def _register_account(data: dict[str, Any]):
    token = data.get("invitation_token")
    if not isinstance(token, str) or not 32 <= len(token) <= 200 or not token.strip():
        return error_response("REGISTRATION_DISABLED", "إنشاء الحسابات يتطلب دعوة صالحة من مدير الأمن السيبراني", 403)
    # The registration page posts a form here too; the API's body declaration is the same field set.
    if set(data) - set(REGISTRATION_FIELDS):
        return error_response("INVALID_REGISTRATION", "أرسل حقول الدعوة والحساب المعروفة فقط", 422)
    email = data.get("email")
    name = data.get("name")
    password = data.get("password")
    if not isinstance(email, str) or not isinstance(name, str) or not re_email(email) or not 2 <= len(name.strip()) <= 120 or unsafe_name(name):
        return error_response("INVALID_REGISTRATION", "تحقق من الاسم والبريد الإلكتروني", 422)
    problem = password_error(password, email=email, name=name)
    if problem:
        return error_response("WEAK_PASSWORD", problem, 422)
    address = email.strip().lower()
    # The invitation is checked before anything about existing accounts: a request without a valid one for this address
    # learns nothing about who has an account, and costs no password hashing.
    invitation = _open_invitation(token, address)
    if invitation is None:
        return _invalid_invitation()
    # The team's name is known only now; a password built from it is refused like one built from the person's own name.
    problem = password_error(password, email=email, name=name, team=invitation["team_name"])
    if problem:
        return error_response("WEAK_PASSWORD", problem, 422)
    password_hash = bcrypt.hashpw(str(password).encode(), bcrypt.gensalt(rounds=12)).decode()
    try:
        with transaction():
            # Read again where the account is written: an invitation used, withdrawn or expired meanwhile opens nothing.
            # The invitation alone decides the team and the role; a new team is created with scripts/bootstrap_team.py.
            invite_row = _open_invitation(token, address)
            if invite_row is None:
                return _invalid_invitation()
            if get_db().execute("SELECT 1 FROM users WHERE lower(email)=?", (address,)).fetchone():
                return error_response("ACCOUNT_EXISTS", "تعذر إنشاء الحساب بهذه البيانات", 409)
            target_workspace, target_role, target_team = invite_row["workspace_id"], invite_row["role"], invite_row["team_name"]
            cursor = get_db().execute(
                """INSERT INTO users
                (email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                (address, password_hash, name.strip(), target_role, target_team, target_workspace, iso_now(), iso_now()),
            )
            user_id = inserted_id(cursor)
            get_db().execute(
                "INSERT INTO workspace_memberships (workspace_id, user_id, role, created_at) VALUES (?, ?, ?, ?)",
                (target_workspace, user_id, target_role, iso_now()),
            )
            get_db().execute("UPDATE team_invitations SET consumed_at = ? WHERE id = ?", (iso_now(), invite_row["id"]))
            record_audit(get_db(), "register", "user", user_id, actor=user_id, workspace=target_workspace)
    except Exception as exc:
        if "UNIQUE" in str(exc).upper():
            return error_response("ACCOUNT_EXISTS", "تعذر إنشاء الحساب بهذه البيانات", 409)
        raise
    return jsonify({"message": "تم إنشاء الحساب"}), 201


def _open_invitation(token: str, address: str) -> sqlite3.Row | None:
    """The unused, unexpired invitation of an active team that ``token`` opens for ``address``; None for anything else.
    An invitation acts with its issuer's authority, so it also needs the issuer to still hold it: an active member of that
    team, not a linked account, in a management role."""
    from .teams import MANAGEMENT_ROLES

    roles = sorted(MANAGEMENT_ROLES)
    marks = ",".join("?" for _ in roles)
    row = (
        get_db()
        .execute(
            "SELECT i.*, w.name AS team_name FROM team_invitations i JOIN workspaces w ON w.id = i.workspace_id "
            "JOIN users issuer ON issuer.id = i.created_by AND issuer.is_active = 1 AND issuer.delegate_of IS NULL "
            f"AND issuer.workspace_id = i.workspace_id AND issuer.role IN ({marks}) "  # nosec B608  # placeholders only
            "WHERE i.token_hash = ? AND i.consumed_at IS NULL AND i.expires_at > ? AND w.is_active = 1",
            (*roles, hashlib.sha256(token.encode()).hexdigest(), iso_now()),
        )
        .fetchone()
    )
    return row if row is not None and row["email"] == address else None


def _invalid_invitation():
    return error_response("INVALID_INVITATION", "الدعوة غير صالحة أو منتهية أو لبريد آخر", 422)


def re_email(value: str) -> bool:
    if len(value) > 254 or value.count("@") != 1:
        return False
    local, domain = value.rsplit("@", 1)
    return bool(local and "." in domain and not any(char.isspace() for char in value))


@auth_api.post("/register")
def register_form():
    data = _payload()
    response = _register(data)
    if request.is_json:
        return response
    if isinstance(response, tuple) and response[1] >= 400:
        fields = {
            key: value
            for key, limit in {"name": 120, "email": 254, "team_name": 120, "invitation_token": 200}.items()
            if isinstance(value := data.get(key), str) and len(value) <= limit
        }
        return render_template("register.html", csrf_token=generate_csrf(), form_values=fields, registration_error=response[0].get_json()["error"]), response[1]
    flash("تم إنشاء الحساب. يمكنك تسجيل الدخول الآن", "success")
    return redirect(url_for("auth.login_page"))


@auth_api.post("/api/auth/register")
@answers(201, 403, 409, 422, 429)
@request_body(REGISTRATION_FIELDS, required=("invitation_token", "email", "name", "password"), forms=True)
def register_api():
    return _register(_payload())


def _revoke_current_session() -> None:
    raw = session.get("session_id")
    user_id = session.get("user_id")
    workspace = session.get("workspace_id")
    ended = 0
    if isinstance(raw, str):
        digest = hashlib.sha256(raw.encode()).hexdigest()
        # A session already ended (by an administrator, a password change) keeps the time and reason it ended with.
        ended = (
            get_db()
            .execute("UPDATE auth_sessions SET revoked_at = ?, revoked_reason = 'logout' WHERE session_hash = ? AND revoked_at IS NULL", (iso_now(), digest))
            .rowcount
        )
    # Only a sign-out that ended an open session is recorded: a cookie replayed after its session ended changes nothing,
    # and must not add sign-outs to the person's history.
    if isinstance(user_id, int) and ended:
        record_audit(get_db(), "logout", "auth", user_id, actor=user_id, workspace=int(workspace or 1))
    session.clear()


@auth_api.post("/logout")
def logout_page():
    _revoke_current_session()
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"message": "تم تسجيل الخروج"})
    return redirect(url_for("ui.index"))


@auth_api.post("/api/auth/logout")
@answers(200)
def logout_api():
    _revoke_current_session()
    return jsonify({"message": "تم تسجيل الخروج"})


@auth_api.get("/api/auth/csrf")
@answers(200)
def csrf_token_api():
    return jsonify({"csrf_token": generate_csrf()})


@auth_api.get("/api/auth/me")
@answers(200)
@login_required
def me():
    from .security import effective_permissions

    user = _active_user()
    permissions = effective_permissions(user)
    user = {**user, "is_delegate": bool(user.get("delegate_of"))}
    if user["is_delegate"]:
        from .mssp import affiliations

        # The shell shows the person's own name, and under it the role and the provider they act for. The account's
        # address is a reserved placeholder and is not sent.
        user.update(email=None, provider_name=affiliations([int(user["id"])]).get(int(user["id"])))
    body: dict[str, Any] = {"user": user, "permissions": sorted(permissions), "csrf_token": generate_csrf(), "session_restriction": session_restriction(user)}
    notice = session.pop("security_notice", None)
    if isinstance(notice, dict):
        body["security_notice"] = notice
    return jsonify(body)


# The sessions a person owns: their own account's and those of every linked MSSP account they own (``mssp``), whichever
# of the two the current session belongs to.
PERSON_SESSIONS = (
    "SELECT s.id, s.session_hash, s.user_id, s.workspace_id, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.ip_address, s.user_agent, "
    "u.delegate_of, w.name AS team_name FROM auth_sessions s JOIN users u ON u.id = s.user_id LEFT JOIN workspaces w ON w.id = s.workspace_id "
    "WHERE (s.user_id = ? OR u.delegate_of = ?)"
)


def _person_id() -> int:
    user = _active_user()
    return int(user.get("delegate_of") or user["id"])


@auth_api.get("/api/auth/sessions")
@answers(200)
@login_required
def sessions_list():
    digest = current_session_hash() or ""
    person = _person_id()
    rows = get_db().execute(f"{PERSON_SESSIONS} ORDER BY s.created_at DESC, s.id DESC LIMIT 50", (person, person)).fetchall()
    items = []
    for row in rows:
        item = {key: row[key] for key in ("id", "created_at", "last_seen_at", "expires_at", "revoked_at", "ip_address", "user_agent")}
        item["is_current"] = secrets.compare_digest(row["session_hash"], digest)
        # A session in a client team, through one of the person's linked accounts: named by the client team it acts in.
        item["is_linked"] = row["delegate_of"] is not None
        item["team_name"] = row["team_name"] if item["is_linked"] else None
        items.append(item)
    return jsonify({"items": items})


@auth_api.delete("/api/auth/sessions/<int:session_id>")
@answers(204, 404)
@login_required
def revoke_session(session_id: int):
    """End one of the person's sessions, also one opened in a client team through their linked account."""
    person = _person_id()
    with transaction():
        row = get_db().execute(f"{PERSON_SESSIONS} AND s.id = ?", (person, person, session_id)).fetchone()
        if not row:
            return error_response("SESSION_NOT_FOUND", "الجلسة غير موجودة", 404)
        ended = (
            get_db()
            .execute("UPDATE auth_sessions SET revoked_at = ?, revoked_reason = 'user_revoked' WHERE id = ? AND revoked_at IS NULL", (iso_now(), session_id))
            .rowcount
        )
        if ended:
            details = {"session_user_id": int(row["user_id"]), "linked": row["delegate_of"] is not None}
            record_audit(get_db(), "revoke", "auth_session", session_id, details=details)
            if row["delegate_of"] is not None and int(row["workspace_id"]) != int(_active_user()["workspace_id"]):
                # The client team sees its linked account's session end, as it sees it start and end on a switch.
                record_audit(get_db(), "revoke", "auth_session", session_id, details=details, actor=person, workspace=int(row["workspace_id"]))
    return "", 204


@auth_api.put("/api/profile/display-name")
@answers(200, 409, 422)
@login_required
@request_body({"name_ar": text(100), "name_en": text(100)}, required=("name_ar", "name_en"))
def update_display_name():
    if _active_user().get("delegate_of"):
        return _delegate_account_refused()
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "name_ar" not in data or "name_en" not in data:
        return error_response("INVALID_DISPLAY_NAME", "أدخل اسم العرض بالعربية والإنجليزية", 422)
    values = {}
    for key in ("name_ar", "name_en"):
        value = data[key]
        if not isinstance(value, str) or len(value) > 100 or unsafe_name(value):
            return error_response("INVALID_DISPLAY_NAME", "اسم العرض يجب ألا يتجاوز 100 محرف دون محارف تحكم", 422)
        values[key] = value.strip()
    with transaction():
        updated = get_db().execute(
            "UPDATE users SET name_ar=?, name_en=? WHERE id=? AND workspace_id=?",
            (values["name_ar"], values["name_en"], actor_id(), int(_active_user()["workspace_id"])),
        )
        if updated.rowcount == 1:
            # The person's linked accounts in client teams are copies of this account: they carry the same names, so a
            # client team never shows an MSSP analyst under an old name (the copies refuse their own name changes).
            get_db().execute("UPDATE users SET name_ar=?, name_en=? WHERE delegate_of=?", (values["name_ar"], values["name_en"], actor_id()))
        record_audit(get_db(), "update", "display_name", actor_id(), details=values)
    return jsonify(values)


@auth_api.post("/api/profile/password")
@answers(200, 403, 409, 422, 429)
@login_required
@request_body({"current_password": text(72), "new_password": text(128, min_length=12)}, required=("current_password", "new_password"), forms=True)
def change_password():
    if _active_user().get("delegate_of"):
        return _delegate_account_refused()
    data = _payload()
    current = data.get("current_password")
    new = data.get("new_password")
    principal = _active_user()
    problem = password_error(new, **password_context(principal))
    if not _bounded_utf8(current, 72) or problem:
        return error_response("INVALID_PASSWORD_CHANGE", problem or "كلمة المرور الحالية مطلوبة", 422)
    temporary = bool(principal.get("must_change_password"))
    if temporary and new == current:
        # The operator who set the temporary password knows it, and after an operator's MFA reset the password may have
        # gone with the device; keeping it would leave the account shared.
        return error_response("INVALID_PASSWORD_CHANGE", "اختر كلمة مرور جديدة تختلف عن الحالية", 422)
    attempt = _reserve_reauthentication(actor_id())
    if attempt is None:
        return _reauthentication_limited(actor_id())
    user = get_db().execute("SELECT password_hash FROM users WHERE id = ? AND is_active = 1", (actor_id(),)).fetchone()
    if not _password_matches(current, user["password_hash"] if user else None):
        return _reauthentication_failed(actor_id(), "CURRENT_PASSWORD_INCORRECT", INCORRECT_REAUTH_MESSAGE, 403, counted=True)
    _settle_attempt(attempt, True)
    replacement = bcrypt.hashpw(str(new).encode(), bcrypt.gensalt(rounds=12)).decode()
    with transaction():
        get_db().execute(
            "UPDATE users SET password_hash = ?, password_changed_at = ?, must_change_password = 0 WHERE id = ?", (replacement, iso_now(), actor_id())
        )
        # Every other session ends, including those of the person's linked accounts in client teams, and so do the
        # person's API tokens, which act as the account whose password just changed, and the invitations they issued.
        ended = end_person_sessions(actor_id(), "password_changed", current_session_hash())
        from .api_tokens import revoke_person_tokens
        from .teams import withdraw_issued_invitations

        revoke_person_tokens(actor_id(), "password_changed")
        details: dict[str, Any] = {"sessions_ended": ended}
        if temporary:
            # Not named after the password: a detail key naming a secret is redacted (socify.security.sensitive_key).
            details["temporary_replaced"] = True
        withdrawn = withdraw_issued_invitations(actor_id())
        if withdrawn:
            details["invitations_withdrawn"] = withdrawn
        record_audit(get_db(), "password_change", "user", actor_id(), details=details)
    return jsonify({"message": "تم تغيير كلمة المرور وإلغاء الجلسات الأخرى"})


@auth_api.post("/api/auth/mfa/enroll")
@answers(200, 403, 409, 429)
@login_required
@request_body({"current_password": text(72, description="The acting person's own password")}, required=("current_password",), forms=True)
def mfa_enroll():
    if _active_user().get("delegate_of"):
        return _delegate_account_refused()
    # With MFA on, enrolment can only be refused, so it is refused before the password is compared: a right password
    # here would otherwise settle as a success and wipe the wrong guesses an MFA removal counted against the re-check
    # limit, for nothing.
    enrollment = get_db().execute("SELECT enabled FROM mfa_enrollments WHERE user_id = ?", (actor_id(),)).fetchone()
    if enrollment and enrollment["enabled"]:
        return error_response("MFA_ALREADY_ENABLED", "ألغِ التفعيل الحالي بعد التحقق قبل إعادة التسجيل", 409)
    attempt = _reserve_reauthentication(actor_id())
    if attempt is None:
        return _reauthentication_limited(actor_id())
    supplied = _payload().get("current_password")
    user = get_db().execute("SELECT password_hash FROM users WHERE id = ?", (actor_id(),)).fetchone()
    if not _password_matches(supplied, user["password_hash"] if user else None):
        return _reauthentication_failed(actor_id(), "REAUTHENTICATION_FAILED", INCORRECT_REAUTH_MESSAGE, 403, counted=True)
    _settle_attempt(attempt, True)
    secret = generate_totp_secret()
    encrypted = encrypt_secret(secret)
    updated = get_db().execute(
        """INSERT INTO mfa_enrollments (user_id, secret_ciphertext, enabled, updated_at)
        VALUES (?, ?, 0, ?) ON CONFLICT(user_id) DO UPDATE SET secret_ciphertext = excluded.secret_ciphertext,
        enabled = 0, verified_at = NULL, updated_at = excluded.updated_at WHERE mfa_enrollments.enabled = 0""",
        (actor_id(), encrypted, iso_now()),
    )
    if updated.rowcount != 1:
        return error_response("MFA_ALREADY_ENABLED", "ألغِ التفعيل الحالي بعد التحقق قبل إعادة التسجيل", 409)
    user = _active_user()
    # The address is percent-encoded in the label: one holding "#", "?", "%" or "&" (an address may) would otherwise cut
    # the URI before its secret. "@" stays as written, as authenticator apps show it.
    uri = f"otpauth://totp/SOCify:{quote(user['email'], safe='@')}?secret={secret}&issuer=SOCify&algorithm=SHA1&digits=6&period=30"
    record_audit(get_db(), "enroll_started", "mfa", actor_id())
    return jsonify({"secret": secret, "otpauth_uri": uri})


@auth_api.get("/api/auth/mfa/status")
@answers(200)
@login_required
def mfa_status():
    row = get_db().execute("SELECT enabled, verified_at FROM mfa_enrollments WHERE user_id = ?", (actor_id(),)).fetchone()
    remaining = get_db().execute("SELECT COUNT(*) FROM mfa_backup_codes WHERE user_id = ? AND consumed_at IS NULL", (actor_id(),)).fetchone()[0]
    return jsonify(
        {
            "enabled": bool(row and row["enabled"]),
            "pending": bool(row and not row["enabled"]),
            "verified_at": row["verified_at"] if row else None,
            "recovery_codes_remaining": remaining,
        }
    )


@auth_api.post("/api/auth/mfa/verify")
@answers(200, 404, 409, 422, 429)
@login_required
@request_body({"code": text(description="The six-digit code from the authenticator app")}, required=("code",), forms=True)
def mfa_verify():
    """Finish an enrollment started with the password (``mfa/enroll``): the first valid code turns MFA on and issues the
    recovery codes, once. With MFA already on this is refused, so a session alone (no password, no fresh code) can never
    replace the recovery codes; the code used here is consumed, so it cannot open a session afterwards either."""
    if _active_user().get("delegate_of"):
        return _delegate_account_refused()
    # The guess is counted before the code is compared, in one short write with the limit check, so codes sent at once
    # cannot run past the limit; a request that turns out not to be a guess (nothing to verify) is withdrawn.
    attempt = _reserve_reauthentication(actor_id())
    if attempt is None:
        return _reauthentication_limited(actor_id())
    code = normalize_code(_payload().get("code"))
    enrollment = get_db().execute("SELECT secret_ciphertext, enabled FROM mfa_enrollments WHERE user_id = ?", (actor_id(),)).fetchone()
    if not enrollment:
        _settle_attempt(attempt, False)
        return error_response("MFA_ENROLLMENT_NOT_FOUND", "ابدأ إعداد المصادقة أولًا", 404)
    if code is None:
        _settle_attempt(attempt, False)
        return error_response("INVALID_MFA_CODE", "رمز المصادقة غير صحيح", 422)
    if enrollment["enabled"]:
        _settle_attempt(attempt, False)
        return error_response("MFA_ALREADY_ENABLED", "المصادقة متعددة العوامل مفعّلة؛ لا تُصدر رموز استرداد جديدة من هنا", 409)
    try:
        secret = decrypt_secret(enrollment["secret_ciphertext"])
    except ValueError:
        _settle_attempt(attempt, False)
        return error_response("MFA_KEY_MISMATCH", "تعذر فك إعداد المصادقة. أعد التسجيل", 409)
    counter = matching_totp_counter(secret, code)
    if counter is None:
        return _reauthentication_failed(actor_id(), "INVALID_MFA_CODE", "رمز المصادقة غير صحيح", 422, counted=True)
    codes = [secrets.token_hex(16).upper() for _ in range(10)]
    # Hashed before the write transaction opens: ten bcrypt hashes would otherwise hold the database's write lock.
    hashed = [hash_recovery_code(item) for item in codes]
    with transaction():
        # Enabled only from the pending state and only with a code newer than any already used: two verifications sent
        # at once, or a replayed code, cannot issue a second set of recovery codes.
        enabled = get_db().execute(
            "UPDATE mfa_enrollments SET enabled = 1, verified_at = ?, updated_at = ?, last_totp_counter = ? "
            "WHERE user_id = ? AND enabled = 0 AND (last_totp_counter IS NULL OR last_totp_counter < ?)",
            (iso_now(), iso_now(), counter, actor_id(), counter),
        )
        if enabled.rowcount != 1:
            # Another verification got there first (a double submit): the code was right, so this is no guess and the
            # reserved attempt is withdrawn, as on the other exits that are not a wrong code.
            _settle_attempt(attempt, False)
            return error_response("MFA_ALREADY_ENABLED", "المصادقة متعددة العوامل مفعّلة؛ لا تُصدر رموز استرداد جديدة من هنا", 409)
        get_db().execute("DELETE FROM mfa_backup_codes WHERE user_id = ?", (actor_id(),))
        get_db().executemany(
            "INSERT INTO mfa_backup_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
            [(actor_id(), code_hash, iso_now()) for code_hash in hashed],
        )
        _settle_attempt(attempt, True)
        # Sessions opened before MFA guarded the account (one of them may be a stolen one) end here, in every client team
        # too, as they do when MFA is removed; the session that turned it on stays.
        ended = end_person_sessions(actor_id(), "mfa_enabled", current_session_hash())
        record_audit(get_db(), "enabled", "mfa", actor_id(), details={"sessions_ended": ended})
    return jsonify({"message": "تم تفعيل المصادقة متعددة العوامل", "backup_codes": codes})


@auth_api.delete("/api/auth/mfa")
@answers(204, 403, 409, 423, 429)
@login_required
@request_body(
    {"current_password": text(72, description="The acting person's own password"), "code": text(64, description="A current code or an unused recovery code")},
    required=("current_password", "code"),
    forms=True,
)
def mfa_disable():
    principal = _active_user()
    if principal.get("delegate_of"):
        return _delegate_account_refused()
    if manager_mfa_required() and principal.get("role") in MANAGEMENT_ROLES:
        return error_response("MFA_REQUIRED_FOR_ROLE", "يلزم هذا الخادم المديرين ومسؤولي الفرق بالمصادقة متعددة العوامل، فلا تُلغى لهذا الحساب", 409)
    # The code step locked by wrong codes in a row (at sign-in or here) removes nothing, whatever is sent: otherwise the
    # removal would be a second door for guessing the code past the lock.
    if _mfa_locked(actor_id()):
        return error_response("MFA_LOCKED", MFA_LOCKED_MESSAGE, 423)
    data = _payload()
    password = data.get("current_password")
    code = data.get("code")
    attempt = _reserve_reauthentication(actor_id())
    if attempt is None:
        return _reauthentication_limited(actor_id())
    user = get_db().execute("SELECT password_hash FROM users WHERE id = ?", (actor_id(),)).fetchone()
    if not _password_matches(password, user["password_hash"] if user else None):
        return _reauthentication_failed(actor_id(), "REAUTHENTICATION_FAILED", INCORRECT_REAUTH_MESSAGE, 403, counted=True)
    recovery = _recovery_match(actor_id(), code)
    with transaction():
        # Read again where the code is checked: wrong codes sent at once may have locked it meanwhile. No code is
        # compared, so the reserved attempt is withdrawn.
        if _mfa_locked(actor_id()):
            _settle_attempt(attempt, False)
            return error_response("MFA_LOCKED", MFA_LOCKED_MESSAGE, 423)
        # The code is checked and used up in the same write that removes MFA, as at sign-in: a code that already opened a
        # session cannot be replayed inside its validity window, and a recovery code is used once whatever happens next.
        had_mfa = get_db().execute("SELECT 1 FROM mfa_enrollments WHERE user_id = ? AND enabled = 1", (actor_id(),)).fetchone() is not None
        try:
            valid = _mfa_valid(actor_id(), code, consume=True, recovery=recovery)
        except MfaSecretUnreadable:
            # The server's key cannot read the secret: withdrawn and not counted, as at sign-in; recorded for the
            # administrators.
            _settle_attempt(attempt, False)
            record_audit(
                get_db(), "reauthentication_failed", "auth", actor_id(), "denied", {"path": request.path, "reason": "mfa_key_mismatch"}, actor=actor_id()
            )
            return error_response("MFA_KEY_MISMATCH", MFA_KEY_UNREADABLE_MESSAGE, 409)
        if not valid:
            # A wrong code counts toward the lock with no time window, as at sign-in (_note_mfa_failure).
            _note_mfa_failure(principal)
            return _reauthentication_failed(actor_id(), "REAUTHENTICATION_FAILED", INCORRECT_CODE_MESSAGE, 403, counted=True)
        _settle_attempt(attempt, True)
        get_db().execute("DELETE FROM mfa_backup_codes WHERE user_id = ?", (actor_id(),))
        get_db().execute("DELETE FROM mfa_enrollments WHERE user_id = ?", (actor_id(),))
        # Sessions opened while MFA guarded the account do not outlive its removal, here or in a client team; nor do
        # the person's API tokens or the invitations they issued.
        ended = end_person_sessions(actor_id(), "mfa_disabled", current_session_hash())
        from .api_tokens import revoke_person_tokens
        from .teams import withdraw_issued_invitations

        revoke_person_tokens(actor_id(), "mfa_disabled")
        details: dict[str, Any] = {"sessions_ended": ended}
        if had_mfa:
            # How the code step was passed; a recovery code used for it is also told to the owner.
            details["method"] = _verification_method(recovery)
        withdrawn = withdraw_issued_invitations(actor_id())
        if withdrawn:
            details["invitations_withdrawn"] = withdrawn
        record_audit(get_db(), "disabled", "mfa", actor_id(), details=details)
        if had_mfa and recovery is not None:
            _note_recovery_code_use(principal, "mfa_removal")
    return "", 204


ADMIN_USERS = (
    "SELECT id, email, socify_user_name(name,name_ar,name_en) AS name, role, socify_user_name(team,team,team_en) AS team, is_active, created_at, last_login, delegate_of, "
    "EXISTS (SELECT 1 FROM mfa_enrollments m WHERE m.user_id = users.id AND m.enabled = 1) AS mfa_enabled "
    "FROM users WHERE workspace_id = ? AND id = COALESCE(?, id) ORDER BY name"
)


def admin_user_items(workspace: int, user_id: int | None = None) -> list[dict[str, Any]]:
    """Administration rows of one team (or one of its members), one shape for the list and for an update's answer. A
    linked MSSP account's address is a reserved placeholder, so it is never sent: the row says whom it acts for."""
    from .mssp import affiliations

    rows = get_db().execute(ADMIN_USERS, (workspace, user_id)).fetchall()
    providers = affiliations([row["id"] for row in rows if row["delegate_of"] is not None])
    items = []
    for row in rows:
        item = dict(row)
        item["is_delegate"] = item.pop("delegate_of") is not None
        item["mfa_enabled"] = bool(item["mfa_enabled"])
        # Wrong codes in a row locked the person's code step: the interface offers the unlock (admin_unlock_mfa).
        item["mfa_locked"] = item["mfa_enabled"] and _mfa_locked(int(row["id"]))
        item["email"] = None if item["is_delegate"] else item["email"]
        item["provider_name"] = providers.get(row["id"]) if item["is_delegate"] else None
        items.append(item)
    return items


@auth_api.get("/api/admin/users")
@answers(200)
@require_permission("users.read")
def users_list():
    return jsonify({"items": admin_user_items(int(_active_user()["workspace_id"]))})


@auth_api.patch("/api/admin/users/<int:user_id>")
@answers(200, 403, 404, 409, 422, 429)
@require_permission("users.manage")
@request_body(
    {
        "role": text(choices=ACTIVE_ROLES),
        "is_active": boolean(),
        "current_password": text(72, description="The administrator's own password, needed to promote, demote or switch a manager off or on"),
    },
    forms=True,
)
def update_user(user_id: int):
    workspace = int(_active_user()["workspace_id"])
    data = _payload()
    updates: dict[str, Any] = {}
    if "role" in data:
        # The roles the team page offers plus the administrator role; a retired role (instructor) is never given again.
        if not isinstance(data["role"], str) or data["role"] not in ACTIVE_ROLES:
            return error_response("INVALID_ROLE", "الدور غير صالح", 422)
        updates["role"] = data["role"]
    if "is_active" in data:
        if not isinstance(data["is_active"], bool):
            return error_response("INVALID_USER_STATE", "حدد حالة الحساب: نشط أو موقوف", 422)
        if user_id == actor_id() and not data["is_active"]:
            return error_response("SELF_DISABLE_DENIED", "لا يمكن تعطيل حساب الجلسة الحالية", 409)
        updates["is_active"] = 1 if data["is_active"] else 0
    assignments = ", ".join(f"{field} = ?" for field in updates)
    from .teams import MANAGEMENT_STEP_UP_MESSAGE, delegate_persistence_refused, member_change_needs_step_up, removes_last_admin, removes_last_manager

    # Handing out or taking away management (promotion, demotion, switching a manager off or back on) needs the acting
    # administrator's password again. Checked before the write transaction (a password check is slow) and again inside
    # it on the account as it is; a change that would remove the team's last manager is refused before any password.
    verified = False
    before = get_db().execute("SELECT id, role, is_active, delegate_of FROM users WHERE id = ? AND workspace_id = ?", (user_id, workspace)).fetchone()
    if before is not None and removes_last_admin(before, updates, workspace, user_id):
        # Accounts are managed by administrators only: the team's last one is never demoted or switched off.
        return error_response("LAST_ADMIN", "لا يمكن إزالة آخر مسؤول للفريق", 409)
    if before is not None and before["delegate_of"] is None and member_change_needs_step_up(before, updates):
        refused = delegate_persistence_refused(_active_user())
        if refused is None and removes_last_manager(before, updates, workspace, user_id):
            refused = error_response("LAST_MANAGER", "لا يمكن إزالة آخر مدير", 409)
        if refused is None:
            refused = step_up_refusal(_active_user(), data.get("current_password"), MANAGEMENT_STEP_UP_MESSAGE)
        if refused is not None:
            return refused
        verified = True
    with transaction():
        # Read inside the write transaction: the checks below (last manager, linked account, open work) are made on the
        # account as it is when the change is written, not as another request left it a moment earlier.
        row = get_db().execute("SELECT id, role, is_active, delegate_of FROM users WHERE id = ? AND workspace_id = ?", (user_id, workspace)).fetchone()
        if not row:
            return error_response("USER_NOT_FOUND", "المستخدم غير موجود", 404)
        if row["delegate_of"] is not None and ("role" in data or data.get("is_active") is True):
            # A linked MSSP account's role and activation follow the provider's grant only; withdrawing it is allowed below.
            from .teams import DELEGATE_ROLE_MESSAGE

            return error_response("DELEGATE_ROLE_MANAGED", DELEGATE_ROLE_MESSAGE, 409)
        if row["delegate_of"] is None:
            # The team's own members are the team's own managers' business; a linked account changes none of them.
            refused = delegate_persistence_refused(_active_user())
            if refused is not None:
                return refused
        if not updates:
            return error_response("NO_CHANGES", "لم تُرسل حقول قابلة للتعديل", 422)
        if removes_last_admin(row, updates, workspace, user_id):
            return error_response("LAST_ADMIN", "لا يمكن إزالة آخر مسؤول للفريق", 409)
        if removes_last_manager(row, updates, workspace, user_id):
            return error_response("LAST_MANAGER", "لا يمكن إزالة آخر مدير", 409)
        if row["delegate_of"] is None and member_change_needs_step_up(row, updates) and not verified:
            return error_response("REAUTHENTICATION_REQUIRED", MANAGEMENT_STEP_UP_MESSAGE, 403)
        if updates.get("is_active") == 0 and row["is_active"]:
            # Deactivating here follows the team page's rules exactly (shared helpers): a linked account is withdrawn by
            # the team's own manager only, and a member who still holds work is handed over there first.
            from .teams import DELEGATE_GRANT_MESSAGE, delegate_withdrawal_refused, member_open_work

            if delegate_withdrawal_refused(row, _active_user()):
                return error_response("DELEGATE_GRANT_MANAGED", DELEGATE_GRANT_MESSAGE, 403)
            _, open_work = member_open_work(workspace, user_id)
            if any(open_work.values()):
                return error_response("HANDOFF_REQUIRED", "سلّم قضايا العضو ومهامه من صفحة الفريق قبل إيقافه", 409, open_work)
        grants_ended = 0
        if updates.get("is_active") == 0 and row["is_active"]:
            if row["delegate_of"] is not None:
                from .mssp import revoke_delegate

                grants_ended = revoke_delegate(user_id, actor_id(), None)
            else:
                from .mssp import revoke_member_grants

                # A provider member deactivated here leaves every client team too, as on the team page.
                grants_ended = revoke_member_grants(user_id, actor_id(), None)
        get_db().execute(f"UPDATE users SET {assignments} WHERE id = ?", (*updates.values(), user_id))
        role_changed = "role" in updates and updates["role"] != row["role"]
        if "role" in updates:
            get_db().execute("UPDATE workspace_memberships SET role = ? WHERE workspace_id = ? AND user_id = ?", (updates["role"], workspace, user_id))
        withdrawn = {"invitations_withdrawn": 0, "ingest_keys_withdrawn": 0}
        if updates.get("is_active") == 0 or role_changed:
            # As on the team page: a session opened under the old role does not keep its permissions, and the person's
            # linked accounts in client teams and the invitations they issued end with it.
            from .teams import MANAGEMENT_ROLES, withdraw_issued_invitations

            end_person_sessions(user_id, "deactivated" if updates.get("is_active") == 0 else "role_changed")
            # A move between the management roles keeps the invitations; leaving them, or the team, ends them.
            if updates.get("is_active") == 0 or updates.get("role", row["role"]) not in MANAGEMENT_ROLES:
                withdrawn["invitations_withdrawn"] = withdraw_issued_invitations(user_id)
        from .api_tokens import MANAGER_ROLES as TOKEN_ROLES
        from .api_tokens import revoke_person_tokens

        if updates.get("is_active") == 0:
            from .mssp import withdraw_case_connector_keys

            revoke_person_tokens(user_id, "deactivated")
            withdrawn["ingest_keys_withdrawn"] = withdraw_case_connector_keys(user_id, workspace)
        elif role_changed and updates["role"] not in TOKEN_ROLES:
            # Only managers hold tokens; a demoted account's tokens end with its management role.
            revoke_person_tokens(user_id, "role_changed")
        details: dict[str, Any] = {"fields": list(updates)}
        if role_changed:
            details.update({"from": row["role"], "to": updates["role"]})
        if grants_ended:
            details["grants_revoked"] = grants_ended
        details.update({key: count for key, count in withdrawn.items() if count})
        record_audit(get_db(), "update", "user", user_id, details=details)
    return jsonify(admin_user_items(workspace, user_id)[0])


@auth_api.post("/api/admin/users/<int:user_id>/mfa/unlock")
@answers(204, 403, 404, 409, 422, 429)
@require_permission("users.manage")
@request_body(
    {"reason": text(1000, min_length=10), "current_password": text(72, description="The acting person's own password")},
    required=("reason", "current_password"),
    forms=True,
)
def admin_unlock_mfa(user_id: int):
    """Reopen a member's code step after wrong codes in a row locked it (SOCIFY_MFA_LOCK_ATTEMPTS), keeping their MFA:
    the count starts again at zero and the next sign-in still asks for a code. The reset below removes MFA instead, so
    someone who knows the password and locked the account on purpose would then sign in with the password alone. The
    administrator confirms with their own password, and the unlock is audited with its reason."""
    data = _payload()
    reason = data.get("reason")
    # Counted without surrounding spaces, the reason the audit record keeps; at most 1000 characters, as a deactivation's.
    if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 1000:
        return error_response("UNLOCK_REASON_REQUIRED", "يلزم سبب واضح من 10 إلى 1000 محرف لإعادة فتح التحقق بالرمز", 422)
    workspace = int(_active_user()["workspace_id"])
    user = get_db().execute("SELECT id, delegate_of FROM users WHERE id = ? AND workspace_id = ?", (user_id, workspace)).fetchone()
    if not user:
        return error_response("USER_NOT_FOUND", "المستخدم غير موجود", 404)
    if user["delegate_of"] is not None:
        return _delegate_account_refused()
    from .teams import delegate_persistence_refused

    refused = delegate_persistence_refused(_active_user())
    if refused is not None:
        return refused
    refused = step_up_refusal(_active_user(), data.get("current_password"), "إعادة فتح التحقق بالرمز: أدخل كلمة مرورك للمتابعة")
    if refused is not None:
        return refused
    with transaction():
        # Read again where the unlock is written: still this team's own member, and still locked.
        if not get_db().execute("SELECT 1 FROM users WHERE id = ? AND workspace_id = ? AND delegate_of IS NULL", (user_id, workspace)).fetchone():
            return error_response("USER_NOT_FOUND", "المستخدم غير موجود", 404)
        if not _mfa_locked(user_id):
            return error_response("MFA_NOT_LOCKED", "التحقق بالرمز لهذا الحساب غير موقوف", 409)
        failures = int(get_db().execute("SELECT failed_codes FROM mfa_enrollments WHERE user_id = ?", (user_id,)).fetchone()[0])
        get_db().execute("UPDATE mfa_enrollments SET failed_codes = 0 WHERE user_id = ? AND enabled = 1", (user_id,))
        record_audit(get_db(), "mfa_unlocked", "mfa", user_id, details={"reason": reason.strip(), "failures": failures})
    return "", 204


@auth_api.delete("/api/admin/users/<int:user_id>/mfa")
@answers(204, 403, 404, 409, 422, 429)
@require_permission("users.manage")
@request_body(
    {"reason": text(1000, min_length=10), "current_password": text(72, description="The acting person's own password")},
    required=("reason", "current_password"),
    forms=True,
)
def admin_reset_mfa(user_id: int):
    data = _payload()
    reason = data.get("reason")
    if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 1000:
        return error_response("RESET_REASON_REQUIRED", "يلزم سبب واضح من 10 إلى 1000 محرف لإعادة ضبط MFA", 422)
    if user_id == actor_id():
        # An administrator removes their own MFA with their password and a current code (DELETE /api/auth/mfa), never
        # with the reset meant for someone who has lost their device: that would skip the second factor entirely.
        return error_response("SELF_MFA_RESET_DENIED", "أوقف مصادقتك من صفحة ملفك بكلمة المرور ورمز المصادقة", 409)
    workspace = int(_active_user()["workspace_id"])
    user = get_db().execute("SELECT id, delegate_of FROM users WHERE id = ? AND workspace_id = ?", (user_id, workspace)).fetchone()
    if not user:
        return error_response("USER_NOT_FOUND", "المستخدم غير موجود", 404)
    if user["delegate_of"] is not None:
        return _delegate_account_refused()
    from .teams import delegate_persistence_refused

    refused = delegate_persistence_refused(_active_user())
    if refused is not None:
        return refused
    refused = step_up_refusal(_active_user(), data.get("current_password"), "إعادة ضبط المصادقة: أدخل كلمة مرورك للمتابعة")
    if refused is not None:
        return refused
    with transaction():
        # Read again where the reset is written: the account is still this team's own member, not a linked account.
        if not get_db().execute("SELECT 1 FROM users WHERE id = ? AND workspace_id = ? AND delegate_of IS NULL", (user_id, workspace)).fetchone():
            return error_response("USER_NOT_FOUND", "المستخدم غير موجود", 404)
        get_db().execute("DELETE FROM mfa_backup_codes WHERE user_id = ?", (user_id,))
        get_db().execute("DELETE FROM mfa_enrollments WHERE user_id = ?", (user_id,))
        ended = end_person_sessions(user_id, "mfa_reset")
        from .api_tokens import revoke_person_tokens
        from .teams import withdraw_issued_invitations

        revoke_person_tokens(user_id, "mfa_reset")
        details: dict[str, Any] = {"reason": reason.strip(), "sessions_ended": ended}
        withdrawn = withdraw_issued_invitations(user_id)
        if withdrawn:
            details["invitations_withdrawn"] = withdrawn
        record_audit(get_db(), "admin_reset", "mfa", user_id, details=details)
    return "", 204
