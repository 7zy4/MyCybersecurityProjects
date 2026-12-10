import argparse
import getpass
import os
import secrets
import stat
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import bcrypt

from scripts.environment import load_checkout_environment
from socify import create_app
from socify.api_tokens import revoke_person_tokens
from socify.audit import record_audit
from socify.auth import end_person_sessions, re_email, unsafe_name
from socify.autopsy_domain import text_value
from socify.db import get_db, inserted_id, transaction
from socify.security import password_context, password_error
from socify.teams import grant_team_administrator, withdraw_issued_invitations
from socify.timeutils import iso_now


def normalized_email(email: str) -> str:
    normalized = text_value(email, 254, True).lower()
    if not re_email(normalized):
        raise ValueError("البريد الإلكتروني غير صالح")
    return normalized


def create_manager(app, email: str, name: str, team: str, password: str) -> int:
    """A new team and its first account. The account is the team's administrator: unlocking or resetting a member's MFA
    needs ``users.manage``, which only an administrator holds inside a team, and an administrator keeps every manager
    function, so the team never starts without someone who can do both. The password is temporary
    (``must_change_password``): the operator has seen it, so the account works only to replace it until its owner does."""
    normalized = normalized_email(email)
    name, team = text_value(name, 120, True), text_value(team, 120, True)
    # The rules the application sets a name by (registration: 2 to 120 characters, no character of Unicode category C,
    # socify.auth.unsafe_name): the first account's name and the team's are shown on every page, in audit records and in
    # reports, often beside text in the other direction, and the profile page would refuse to save such a name back.
    if len(name) < 2 or unsafe_name(name):
        raise ValueError("الاسم من 2 إلى 120 محرفًا دون محارف تحكم أو اتجاه")
    if unsafe_name(team):
        raise ValueError("اسم الفريق حتى 120 محرفًا دون محارف تحكم أو اتجاه")
    problem = password_error(password, email=normalized, name=name, team=team)
    if problem:
        raise ValueError(problem)
    encoded = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
    with app.app_context(), transaction():
        if get_db().execute("SELECT 1 FROM users WHERE lower(email) = ?", (normalized,)).fetchone():
            raise ValueError("الحساب موجود؛ لن تتم إعادة تعيينه أو تعديل بياناته")
        now = iso_now()
        workspace = inserted_id(
            get_db().execute("INSERT INTO workspaces(public_id, name, created_at) VALUES (?, ?, ?)", (f"organization-{uuid.uuid4().hex}", team, now))
        )
        user = inserted_id(
            get_db().execute(
                "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active, must_change_password) "
                "VALUES (?, ?, ?, 'admin', ?, ?, ?, ?, 1, 1)",
                (normalized, encoded, name, team, workspace, now, now),
            )
        )
        get_db().execute("INSERT INTO workspace_memberships(workspace_id, user_id, role, created_at) VALUES (?, ?, 'admin', ?)", (workspace, user, now))
        record_audit(get_db(), "bootstrap", "organization", workspace, actor=user, workspace=workspace)
        # A new team starts with the SOCify playbook pack published, so its first case has a playbook to follow.
        from socify.playbook_pack import install

        install(get_db(), workspace, user)
    return user


# A linked MSSP account never signs in with a password (socify.auth): its owner signs in to the provider team and
# switches into it, so a password set here would open nothing and would end the owner's session in the client team.
LINKED_RECOVERY_MESSAGE = "الحساب مرتبط بمزود خدمة مدارة؛ أعد ضبط كلمة مرور حسابه في فريق المزود"


def reset_password(app, email: str, password: str, *, temporary: bool = True) -> int:
    """The server administrator's password reset. The new password is temporary, as a new team's first one is: the
    server administrator has seen it, so the account works only to replace it until its owner does. Only the synthetic
    demo passes ``temporary=False``: its passwords are kept in its accounts file by design, and a replaced one would no
    longer match that file, so the demo could not start again."""
    normalized = normalized_email(email)
    with app.app_context():
        # Checked against the account it is for (its email, names and team), as the person's own change is.
        account = get_db().execute("SELECT email, name, name_ar, name_en, team, workspace_id FROM users WHERE lower(email)=?", (normalized,)).fetchone()
        problem = password_error(password, **password_context(dict(account))) if account else password_error(password, email=normalized)
    if problem:
        raise ValueError(problem)
    replacement = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
    with app.app_context(), transaction():
        user = get_db().execute("SELECT id, workspace_id, is_active, delegate_of FROM users WHERE lower(email)=?", (normalized,)).fetchone()
        if not user:
            raise ValueError("الحساب غير موجود في قاعدة البيانات المحددة؛ لن يُنشأ حساب بديل")
        if not user["is_active"]:
            raise ValueError("الحساب معطل؛ يلزم الرجوع إلى مسؤول الفريق")
        if user["delegate_of"] is not None:
            raise ValueError(LINKED_RECOVERY_MESSAGE)
        get_db().execute(
            "UPDATE users SET password_hash=?, password_changed_at=?, must_change_password=? WHERE id=?", (replacement, iso_now(), int(temporary), user["id"])
        )
        # Whatever the old password let someone hold ends with it, as on a password change in the app: the person's
        # sessions (and their linked accounts' in client teams), their API tokens and the invitations they issued. The
        # audit page reads ``origin`` as who initiated the change.
        details = {
            "origin": "local_server_administrator",
            "sessions_ended": end_person_sessions(user["id"], "password_reset"),
            "tokens": revoke_person_tokens(user["id"], "password_reset", workspace=user["workspace_id"]),
        }
        withdrawn = withdraw_issued_invitations(user["id"])
        if withdrawn:
            details["invitations_withdrawn"] = withdrawn
        # The code step locked after wrong codes in a row opens again; MFA itself stays. Without this a team's only
        # administrator, locked out, would have nobody to reset it.
        if get_db().execute("UPDATE mfa_enrollments SET failed_codes = 0 WHERE user_id = ? AND failed_codes != 0", (user["id"],)).rowcount:
            details["mfa_unlocked"] = True
        record_audit(get_db(), "password_reset", "user", user["id"], details=details, workspace=user["workspace_id"])
    return int(user["id"])


def reset_mfa(app, email: str) -> int:
    """The server administrator's MFA reset, separate from the password reset on purpose (that one keeps MFA, so it never
    weakens an account by surprise). It is the way back for someone nobody in the team can reset: a team's only
    administrator who lost the authenticator and the recovery codes (an administrator cannot reset their own MFA, and
    only an administrator resets another member's). The enrolment and recovery codes go, and so does everything the old
    second factor guarded: the person's sessions (and their linked accounts' in client teams), API tokens and the
    invitations they issued. The account is then down to its password, which may have been lost with the device, so it
    must be changed at the next sign-in. Recorded in the account's team; ``origin`` says the server administrator did it."""
    normalized = normalized_email(email)
    with app.app_context(), transaction():
        user = get_db().execute("SELECT id, workspace_id, is_active, delegate_of FROM users WHERE lower(email)=?", (normalized,)).fetchone()
        if not user:
            raise ValueError("الحساب غير موجود في قاعدة البيانات المحددة؛ لن يُنشأ حساب بديل")
        if not user["is_active"]:
            raise ValueError("الحساب معطل؛ يلزم الرجوع إلى مسؤول الفريق")
        if user["delegate_of"] is not None:
            # A linked MSSP account has no MFA of its own: its owner's home account carries it.
            raise ValueError("الحساب مرتبط بمزود خدمة مدارة؛ أعد ضبط مصادقة حسابه في فريق المزود")
        enrolled = get_db().execute("SELECT 1 FROM mfa_enrollments WHERE user_id = ? AND enabled = 1", (user["id"],)).fetchone() is not None
        get_db().execute("DELETE FROM mfa_backup_codes WHERE user_id = ?", (user["id"],))
        get_db().execute("DELETE FROM mfa_enrollments WHERE user_id = ?", (user["id"],))
        get_db().execute("UPDATE users SET must_change_password = 1 WHERE id = ?", (user["id"],))
        details = {
            "origin": "local_server_administrator",
            "mfa_enabled": enrolled,
            "sessions_ended": end_person_sessions(user["id"], "mfa_reset"),
            "tokens": revoke_person_tokens(user["id"], "mfa_reset", workspace=user["workspace_id"]),
        }
        withdrawn = withdraw_issued_invitations(user["id"])
        if withdrawn:
            details["invitations_withdrawn"] = withdrawn
        record_audit(get_db(), "mfa_reset", "user", user["id"], details=details, workspace=user["workspace_id"])
    return int(user["id"])


def account_status(app, email: str) -> dict:
    normalized = normalized_email(email)
    with app.app_context():
        user = (
            get_db()
            .execute(
                "SELECT u.id,u.email,u.is_active,u.delegate_of,COALESCE(m.enabled,0) AS mfa_enabled FROM users u "
                "LEFT JOIN mfa_enrollments m ON m.user_id=u.id WHERE lower(u.email)=?",
                (normalized,),
            )
            .fetchone()
        )
        if not user:
            raise ValueError("الحساب غير موجود في قاعدة البيانات المحددة؛ لن يُنشأ حساب بديل")
        return dict(user)


def recovery_account(app, email: str) -> dict:
    user = account_status(app, email)
    if not user["is_active"]:
        raise ValueError("الحساب معطل؛ يلزم الرجوع إلى مسؤول الفريق")
    if user["delegate_of"] is not None:
        raise ValueError(LINKED_RECOVERY_MESSAGE)
    return user


@contextmanager
def private_password_file(app, prefix: str) -> Iterator[tuple[Path, str]]:
    if app.config["ENV_NAME"] != "development":
        raise ValueError("حفظ كلمة المرور في ملف خاص مخصص للتطوير؛ استخدم الإدخال التفاعلي في الإنتاج")
    directory = Path(app.config["DATABASE"]).resolve().parent / ".account-recovery"
    destination = None
    try:
        # The folder is proven private by its POSIX owner and mode, which Windows does not have: there the password is
        # typed in instead.
        if not hasattr(os, "geteuid"):
            raise ValueError("حفظ كلمة المرور في ملف خاص يتطلب نظام Linux أو macOS؛ استخدم الإدخال التفاعلي")
        if directory.is_symlink():
            raise ValueError("مجلد الاستعادة يجب ألا يكون رابطًا رمزيًا")
        directory.mkdir(mode=0o700, exist_ok=True)
        if stat.S_IMODE(directory.stat().st_mode) != 0o700 or directory.stat().st_uid != os.geteuid():
            raise ValueError("مجلد الاستعادة يجب أن يكون خاصًا بمالك الخادم بصلاحية 0700")
        descriptor, filename = tempfile.mkstemp(prefix=prefix, suffix=".txt", dir=directory)
        destination = Path(filename)
        password = secrets.token_urlsafe(24)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            output.write(password + "\n")
            output.flush()
            os.fsync(output.fileno())
        yield destination, password
    except Exception:
        if destination is not None:
            destination.unlink(missing_ok=True)
        raise


def generate_recovery_file(app, email: str) -> Path:
    user = recovery_account(app, email)
    with private_password_file(app, f"access-{user['id']}-") as (destination, password):
        reset_password(app, user["email"], password)
    return destination


def generate_manager_file(app, email: str, name: str, team: str) -> tuple[int, Path]:
    with private_password_file(app, "new-manager-") as (destination, password):
        user_id = create_manager(app, email, name, team, password)
    return user_id, destination


def grant_administrator(app, email: str) -> int:
    """Make an existing active account its team's administrator while the team has none (socify.teams)."""
    normalized = normalized_email(email)
    with app.app_context(), transaction():
        return grant_team_administrator(normalized)


def typed_password(prompt: str) -> str:
    """A password typed at a hidden prompt, asked twice: a typing mistake would otherwise set a password nobody knows."""
    password = getpass.getpass(prompt)
    if password != getpass.getpass("أعد إدخال كلمة المرور: "):
        raise ValueError("كلمتا المرور غير متطابقتين؛ لم يتغير شيء")
    return password


TEMPORARY = "The password is temporary: it works only to change it at the first sign-in."


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a team and its administrator without public registration or default credentials")
    parser.add_argument("--email", required=True)
    parser.add_argument("--name")
    parser.add_argument("--team")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--status", action="store_true", help="Show the selected database and account state without changing credentials")
    modes.add_argument(
        "--reset-password",
        action="store_true",
        help="Local server administrator recovery; end sessions, revoke API tokens and withdraw unused invitations; preserve MFA, roles and evidence. "
        "The new password is temporary",
    )
    modes.add_argument(
        "--grant-admin",
        action="store_true",
        help="Make an existing active account its team's administrator, only while the team has no active administrator; ends its sessions",
    )
    modes.add_argument(
        "--reset-mfa",
        action="store_true",
        help="Local server administrator recovery for a lost authenticator and lost recovery codes: remove the account's MFA and recovery codes, "
        "end its sessions, revoke its API tokens and withdraw its unused invitations; the password must be changed at the next sign-in",
    )
    parser.add_argument("--generate-password-file", action="store_true", help="Development-only creation or recovery with a private local password file")
    options = parser.parse_args()
    if options.generate_password_file and (options.status or options.grant_admin or options.reset_mfa):
        parser.error("--generate-password-file cannot be combined with --status, --grant-admin or --reset-mfa")
    if not (options.status or options.reset_password or options.grant_admin or options.reset_mfa) and (not options.name or not options.team):
        parser.error("--name and --team are required when creating a team")
    try:
        load_checkout_environment(Path(__file__).resolve().parent.parent)
        app = create_app()
        print(f"Database: {Path(app.config['DATABASE']).resolve()}")
        if options.status:
            user = account_status(app, options.email)
            print(f"Account found (user_id={user['id']}, active={bool(user['is_active'])}, MFA={bool(user['mfa_enabled'])})")
            return
        if options.grant_admin:
            user_id = grant_administrator(app, options.email)
            print(f"Team administrator granted (user_id={user_id}); sessions ended, so the role applies at the next sign-in")
            return
        if options.reset_mfa:
            user_id = reset_mfa(app, options.email)
            print(f"MFA reset (user_id={user_id}); recovery codes removed, sessions ended, API tokens revoked, unused invitations withdrawn")
            print(
                "The password must be changed at the next sign-in. Where the server requires MFA of managers and administrators, "
                "the person sets it up again before anything else."
            )
            return
        if options.reset_password:
            target = recovery_account(app, options.email)
            print(f"Recovering existing account: {target['email']} (user_id={target['id']})")
            if options.generate_password_file:
                destination = generate_recovery_file(app, options.email)
                print(f"Recovery file: {destination}")
                print("Password reset; open the private file in your editor. Do not share its contents. MFA, roles and evidence preserved.")
                print(TEMPORARY)
                return
            user_id = reset_password(app, options.email, typed_password("كلمة المرور الجديدة: "))
            print(f"Password reset (user_id={user_id}); sessions revoked; MFA, roles and evidence preserved")
            print(TEMPORARY)
            return
        if options.generate_password_file:
            user_id, destination = generate_manager_file(app, options.email, options.name, options.team)
            print(f"Team administrator created (user_id={user_id}); existing users and evidence preserved")
            print(f"Recovery file: {destination}")
            print("Open the private file in your editor. Do not share its contents.")
            print(TEMPORARY)
            return
        # SOCIFY_BOOTSTRAP_PASSWORD lets automation create the first account without a terminal; unset it afterwards
        # (docs/operations.md). A typed password is asked twice.
        password = os.environ.get("SOCIFY_BOOTSTRAP_PASSWORD") or typed_password("كلمة مرور مسؤول الفريق المؤقتة: ")
        user_id = create_manager(app, options.email, options.name, options.team, password)
    except (ValueError, RuntimeError) as exc:
        parser.exit(2, f"{exc}\n")
    print(f"Team administrator created (user_id={user_id}); existing users and evidence preserved")
    print(TEMPORARY)


if __name__ == "__main__":
    main()
