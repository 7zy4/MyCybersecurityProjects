"""What a signed-in session may do before its account meets the server's account policy.

Two conditions hold a session to the few routes that settle them. Every other route answers 403 with the condition's
code and a page leads to the profile page, where both are settled:

- ``password_change``: the server operator set the account's password (the first administrator of a new team, or a
  password reset from the server), so someone else knows it, or reset its MFA from the server, which leaves the
  account with only a password that may have been lost with the device. Until its owner replaces it, nothing done
  under the account can be attributed to one person.
- ``mfa_enrolment``: SOCIFY_REQUIRE_MFA_FOR_MANAGERS=1 and the account is a manager or an administrator without MFA.
  Every management action and every password re-check would otherwise be one password away.

When both apply the password comes first: enrolment starts with the password, which must be the person's own by then.

A linked MSSP account is checked where it is entered (socify.mssp.switch). A request made with an API token is no
session and is not held here; the token is refused where it is read instead (socify.api_tokens.authenticate_bearer)
when its account is a manager or administrator without the MFA the server requires, so a token issued before the
setting was turned on cannot go around it. The check runs before every view (prepare_request in socify.create_app),
so no route can leave it out.
"""

from typing import Any

from flask import current_app, redirect, request

from .db import get_db
from .security import current_user, error_response

MANAGEMENT_ROLES = frozenset({"soc_manager", "admin"})
TEMPORARY_CREDENTIAL = "password_change"
MFA_ENROLMENT = "mfa_enrolment"
PROFILE_PAGE = "/profile"

# What every held session keeps: its own identity and sessions (reading and ending them), signing in and out, and the
# static files. The profile page is kept too (``PROFILE_PAGE``): it holds the password change and the MFA set-up.
SESSION_ENDPOINTS = frozenset(
    {
        "static",
        "ui.index",
        "auth.me",
        "auth.csrf_token_api",
        "auth.sessions_list",
        "auth.revoke_session",
        "auth.login_page",
        "auth.login_form",
        "auth.login_api",
        "auth.logout_page",
        "auth.logout_api",
    }
)
# The routes that settle each condition.
SETTLING_ENDPOINTS = {
    TEMPORARY_CREDENTIAL: frozenset({"auth.change_password"}),
    MFA_ENROLMENT: frozenset({"auth.mfa_status", "auth.mfa_enroll", "auth.mfa_verify"}),
}
REFUSALS = {
    TEMPORARY_CREDENTIAL: ("PASSWORD_CHANGE_REQUIRED", "وضع مسؤول الخادم كلمة مرورك أو أعاد ضبط دخولك؛ غيّر كلمة المرور من صفحة ملفك الشخصي قبل متابعة العمل"),
    MFA_ENROLMENT: (
        "MFA_ENROLMENT_REQUIRED",
        "يلزم هذا الخادم المديرين ومسؤولي الفرق بالمصادقة متعددة العوامل؛ فعّلها من صفحة ملفك الشخصي قبل متابعة العمل",
    ),
}


def mfa_enabled(user_id: int) -> bool:
    return get_db().execute("SELECT 1 FROM mfa_enrollments WHERE user_id = ? AND enabled = 1", (user_id,)).fetchone() is not None


def manager_mfa_required() -> bool:
    """Whether the server requires MFA of managers and administrators (SOCIFY_REQUIRE_MFA_FOR_MANAGERS)."""
    return bool(current_app.config.get("REQUIRE_MFA_FOR_MANAGERS"))


def mfa_missing_for_role(role: object, user_id: int) -> bool:
    """True when the server requires MFA of ``role`` and the account ``user_id`` has none."""
    return manager_mfa_required() and role in MANAGEMENT_ROLES and not mfa_enabled(user_id)


def session_restriction(user: dict[str, Any] | None) -> str | None:
    """The condition holding this principal's session (``TEMPORARY_CREDENTIAL`` first), or None."""
    if not user or user.get("delegate_of") or user.get("api_token_id") is not None:
        return None
    if user.get("must_change_password"):
        return TEMPORARY_CREDENTIAL
    if mfa_missing_for_role(user.get("role"), int(user["id"])):
        return MFA_ENROLMENT
    return None


def restricted_session_refusal():
    """Before every view: None when the request may go on, else the refusal of a held session (or, for a page, the way
    to the profile page)."""
    endpoint = request.endpoint
    # No route (the same 404 for everyone), a static file or a health check: nothing a session reaches.
    if endpoint is None or endpoint == "static" or endpoint.startswith("platform.health_"):
        return None
    kind = session_restriction(current_user())
    if kind is None:
        return None
    if endpoint in SESSION_ENDPOINTS or endpoint in SETTLING_ENDPOINTS[kind] or (endpoint == "ui.dashboard" and request.path == PROFILE_PAGE):
        return None
    if request.method == "GET" and not request.path.startswith("/api/") and not request.is_json:
        return redirect(PROFILE_PAGE)
    code, message = REFUSALS[kind]
    return error_response(code, message, 403, {"restriction": kind})
