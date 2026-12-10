"""Changes that hand out or take away management are confirmed with the acting person's password:
promoting a member to manager or administrator, demoting one, switching a
manager off or back on, and an administrator's MFA reset. A request without a password learns that one is needed and is
not counted as a guess; a wrong one is, and is told the password was wrong (REAUTHENTICATION_FAILED, so the interface
asks again rather than for the first time). A change that would leave the team without a manager is refused first."""

from tests.conftest import DEMO_LOGIN_VALUE

MANAGEMENT_MESSAGE = "تغيير يمس صلاحيات الإدارة: أدخل كلمة مرورك للمتابعة"
INCORRECT_REAUTH_MESSAGE = "كلمة المرور الحالية غير صحيحة"

WRONG = "Wrong-Sample-Value-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic value


def _failed_checks(database) -> int:
    return int(database.execute("SELECT COUNT(*) FROM login_attempts WHERE succeeded = 0").fetchone()[0])


def _code(answer):
    return answer.status_code, answer.json["error"]["code"]


def _wrong_password(answer):
    return answer.status_code, answer.json["error"]["code"], answer.json["error"]["message"]


REFUSED_PASSWORD = (403, "REAUTHENTICATION_FAILED", INCORRECT_REAUTH_MESSAGE)


def _another_manager(database, email: str) -> int:
    return int(
        database.execute(
            "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) "
            "VALUES (?, 'x', 'Another Manager', 'soc_manager', 'SOC', 1, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
            (email,),
        ).lastrowid
    )


def test_promoting_a_member_to_manager_needs_the_managers_password(client, database, login_as, user_ids):
    login_as("soc_manager")
    path = f"/api/team/members/{user_ids['analyst']}"
    before = _failed_checks(database)
    assert _code(client.patch(path, json={"role": "soc_manager"})) == (403, "REAUTHENTICATION_REQUIRED")
    assert _failed_checks(database) == before
    assert _wrong_password(client.patch(path, json={"role": "soc_manager", "current_password": WRONG})) == REFUSED_PASSWORD
    assert _failed_checks(database) == before + 1
    assert database.execute("SELECT role FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0] == "analyst"
    assert client.patch(path, json={"role": "soc_manager", "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    assert database.execute("SELECT role FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0] == "soc_manager"
    # A change that hands out no management needs no password.
    assert client.patch(f"/api/team/members/{user_ids['auditor']}", json={"role": "reviewer"}).status_code == 200


def test_switching_a_manager_off_needs_the_password_on_both_pages(client, database, login_as, user_ids):
    second = _another_manager(database, "second-manager@socify.local")
    login_as("soc_manager")
    path = f"/api/team/members/{second}/deactivate"
    assert _code(client.post(path, json={"reason": "Leaving the team"})) == (403, "REAUTHENTICATION_REQUIRED")
    assert database.execute("SELECT is_active FROM users WHERE id = ?", (second,)).fetchone()[0] == 1
    assert client.post(path, json={"reason": "Leaving the team", "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    third = _another_manager(database, "third-manager@socify.local")
    login_as("admin")
    target = f"/api/admin/users/{third}"
    assert _code(client.patch(target, json={"is_active": False})) == (403, "REAUTHENTICATION_REQUIRED")
    assert _code(client.patch(f"/api/admin/users/{user_ids['analyst']}", json={"role": "admin"})) == (403, "REAUTHENTICATION_REQUIRED")
    assert database.execute("SELECT role FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0] == "analyst"
    assert client.patch(target, json={"is_active": False, "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    assert client.patch(f"/api/admin/users/{user_ids['analyst']}", json={"role": "admin", "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    # Demoting or switching off a member who manages nothing needs no password.
    assert client.patch(f"/api/admin/users/{user_ids['auditor']}", json={"role": "reviewer"}).status_code == 200


def test_an_administrator_mfa_reset_needs_the_administrators_password(client, database, login_as, user_ids):
    login_as("admin")
    path = f"/api/admin/users/{user_ids['analyst']}/mfa"
    before = _failed_checks(database)
    assert _code(client.delete(path, json={"reason": "Verified recovery request"})) == (403, "REAUTHENTICATION_REQUIRED")
    assert _failed_checks(database) == before
    assert _wrong_password(client.delete(path, json={"reason": "Verified recovery request", "current_password": WRONG})) == REFUSED_PASSWORD
    assert client.delete(path, json={"reason": "Verified recovery request", "current_password": DEMO_LOGIN_VALUE}).status_code == 204


def test_switching_a_manager_back_on_needs_the_password(client, database, login_as, user_ids):
    login_as("admin")
    for role in ("soc_manager", "admin"):
        member = _another_manager(database, f"inactive-{role}@socify.local")
        database.execute("UPDATE users SET role = ?, is_active = 0 WHERE id = ?", (role, member))
        path = f"/api/admin/users/{member}"
        before = _failed_checks(database)
        answer = client.patch(path, json={"is_active": True})
        assert _code(answer) == (403, "REAUTHENTICATION_REQUIRED") and answer.json["error"]["message"] == MANAGEMENT_MESSAGE, role
        assert _failed_checks(database) == before
        assert _wrong_password(client.patch(path, json={"is_active": True, "current_password": WRONG})) == REFUSED_PASSWORD
        assert database.execute("SELECT is_active FROM users WHERE id = ?", (member,)).fetchone()[0] == 0
        assert client.patch(path, json={"is_active": True, "current_password": DEMO_LOGIN_VALUE}).status_code == 200
        assert database.execute("SELECT is_active FROM users WHERE id = ?", (member,)).fetchone()[0] == 1
    # Switching a member back on without management, or a former manager back on as an analyst, needs no password.
    database.execute("UPDATE users SET is_active = 0 WHERE id = ?", (user_ids["auditor"],))
    assert client.patch(f"/api/admin/users/{user_ids['auditor']}", json={"is_active": True}).status_code == 200
    former = _another_manager(database, "former-manager@socify.local")
    database.execute("UPDATE users SET is_active = 0 WHERE id = ?", (former,))
    assert client.patch(f"/api/admin/users/{former}", json={"is_active": True, "role": "l1_analyst"}).status_code == 200


def test_demoting_a_manager_needs_the_password_on_both_pages(client, database, login_as, user_ids):
    second = _another_manager(database, "demoted-manager@socify.local")
    login_as("soc_manager")
    path = f"/api/team/members/{second}"
    before = _failed_checks(database)
    answer = client.patch(path, json={"role": "l1_analyst"})
    assert _code(answer) == (403, "REAUTHENTICATION_REQUIRED") and answer.json["error"]["message"] == MANAGEMENT_MESSAGE
    assert _failed_checks(database) == before
    assert database.execute("SELECT role FROM users WHERE id = ?", (second,)).fetchone()[0] == "soc_manager"
    assert client.patch(path, json={"role": "l1_analyst", "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    assert database.execute("SELECT role FROM users WHERE id = ?", (second,)).fetchone()[0] == "l1_analyst"
    third = _another_manager(database, "demoted-admin@socify.local")
    login_as("admin")
    target = f"/api/admin/users/{third}"
    assert _code(client.patch(target, json={"role": "auditor"})) == (403, "REAUTHENTICATION_REQUIRED")
    assert database.execute("SELECT role FROM users WHERE id = ?", (third,)).fetchone()[0] == "soc_manager"
    assert client.patch(target, json={"role": "auditor", "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    assert database.execute("SELECT role FROM users WHERE id = ?", (third,)).fetchone()[0] == "auditor"
    # Removing the team's last manager is refused before any password is asked for.
    database.execute("UPDATE users SET is_active = 0 WHERE role IN ('soc_manager', 'admin') AND id != ?", (user_ids["soc_manager"],))
    login_as("soc_manager")
    assert _code(client.patch(f"/api/team/members/{user_ids['soc_manager']}", json={"role": "l1_analyst"})) == (409, "LAST_MANAGER")


def test_a_role_change_to_the_role_the_member_already_holds_changes_and_records_nothing(app, client, database, login_as, user_ids):
    from tests.conftest import issue_session

    second = _another_manager(database, "kept-manager@socify.local")
    database.commit()
    for member in (user_ids["analyst"], second):
        issue_session(app, member)
    login_as("soc_manager")

    def open_sessions(member):
        return database.execute("SELECT COUNT(*) FROM auth_sessions WHERE user_id = ? AND revoked_at IS NULL", (member,)).fetchone()[0]

    # A stale form: the member is an analyst already, and a manager kept a manager needs no password either.
    for member, role in ((user_ids["analyst"], "analyst"), (second, "soc_manager")):
        answer = client.patch(f"/api/team/members/{member}", json={"role": role})
        assert answer.status_code == 200 and answer.json == {"updated": False}, answer.json
        assert open_sessions(member) == 1
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'role_change'").fetchone()[0] == 0
    changed = client.patch(f"/api/team/members/{user_ids['analyst']}", json={"role": "reviewer"})
    assert changed.status_code == 200 and changed.json == {"updated": True} and open_sessions(user_ids["analyst"]) == 0
