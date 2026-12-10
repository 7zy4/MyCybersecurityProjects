import json
import secrets
import stat
from pathlib import Path

import bcrypt
import pytest

from scripts.bootstrap_team import create_manager, generate_manager_file, generate_recovery_file, reset_password
from socify.security import encrypt_secret, generate_totp_secret, totp_code
from tests.conftest import create_team, linux_only


def test_internal_bootstrap_preserves_existing_accounts_and_creates_private_team(app, database):
    original = [tuple(row) for row in database.execute("SELECT id, email, password_hash FROM users ORDER BY id")]
    password = secrets.token_urlsafe(24)
    user_id = create_manager(app, "manager@internal.example.test", "Team Owner", "Internal Response", password)
    user = database.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    # The first account is the team's administrator, and its password is temporary: the operator has seen it.
    assert (user["role"], user["must_change_password"]) == ("admin", 1)
    assert database.execute("SELECT role FROM workspace_memberships WHERE user_id = ?", (user_id,)).fetchone()[0] == "admin"
    assert user["workspace_id"] != 1
    assert bcrypt.checkpw(password.encode(), user["password_hash"].encode())
    assert database.execute("SELECT name FROM workspaces WHERE id = ?", (user["workspace_id"],)).fetchone()[0] == "Internal Response"
    assert [tuple(row) for row in database.execute("SELECT id, email, password_hash FROM users WHERE id != ? ORDER BY id", (user_id,))] == original
    with pytest.raises(ValueError, match="الحساب موجود"):
        create_manager(app, "manager@internal.example.test", "Replacement", "Replacement", password)


def test_internal_bootstrap_rejects_invalid_identity_and_weak_password(app):
    with pytest.raises(ValueError):
        create_manager(app, "invalid", "Manager", "Internal Team", secrets.token_urlsafe(24))
    with pytest.raises(ValueError):
        create_manager(app, "valid@example.test", "Manager", "Internal Team", "short")


def test_local_password_recovery_preserves_team_evidence_and_revokes_every_session(app, client, database):
    original = secrets.token_urlsafe(24)
    replacement = secrets.token_urlsafe(24)
    user_id = create_team(app, "recovery@example.test", "Recovery owner", "Retained team", original)
    credentials = {"email": "recovery@example.test", "password": original}
    assert client.post("/api/auth/login", json=credentials).status_code == 200
    second = app.test_client()
    assert second.post("/api/auth/login", json=credentials).status_code == 200
    case = client.post("/api/incidents", json={"title": "Evidence retained through recovery"})
    assert case.status_code == 201, case.json
    before = tuple(database.execute("SELECT id,email,role,team,workspace_id,is_active FROM users WHERE id=?", (user_id,)).fetchone())
    assert reset_password(app, "RECOVERY@example.test", replacement) == user_id
    assert tuple(database.execute("SELECT id,email,role,team,workspace_id,is_active FROM users WHERE id=?", (user_id,)).fetchone()) == before
    assert database.execute("SELECT 1 FROM incident_cases WHERE id=?", (case.json["id"],)).fetchone()
    assert client.get("/api/auth/me").status_code == 401
    assert second.get("/api/auth/me").status_code == 401
    assert app.test_client().post("/api/auth/login", json=credentials).status_code == 401
    # The operator has seen the new password, so it is temporary again: it works only to replace it.
    assert database.execute("SELECT must_change_password FROM users WHERE id=?", (user_id,)).fetchone()[0] == 1
    signed_in = app.test_client()
    assert signed_in.post("/api/auth/login", json={**credentials, "password": replacement}).status_code == 200
    assert signed_in.get("/api/auth/me").json["session_restriction"] == "password_change"
    audit = database.execute("SELECT * FROM security_audit_logs WHERE action='password_reset' AND resource_id=?", (str(user_id),)).fetchone()
    assert audit and audit["actor_id"] is None and audit["workspace_id"] == before[4]
    assert original not in audit["details"] and replacement not in audit["details"]


def test_local_password_recovery_ends_the_tokens_and_invitations_the_old_password_allowed(app, client, database):
    original = secrets.token_urlsafe(24)
    user_id = create_team(app, "compromised@example.test", "Compromised owner", "Recovered team", original)
    workspace = database.execute("SELECT workspace_id FROM users WHERE id = ?", (user_id,)).fetchone()[0]
    assert client.post("/api/auth/login", json={"email": "compromised@example.test", "password": original}).status_code == 200
    token = client.post("/api/tokens", json={"name": "SIEM integration", "scopes": ["cases:read"], "current_password": original})
    assert token.status_code == 201, token.json
    invitation = client.post("/api/team/invitations", json={"email": "invited@example.test", "role": "analyst"})
    assert invitation.status_code == 201, invitation.json
    bearer = {"Authorization": f"Bearer {token.json['token']}"}
    assert app.test_client().get("/api/cases", headers=bearer).status_code == 200
    reset_password(app, "compromised@example.test", secrets.token_urlsafe(24))
    assert app.test_client().get("/api/cases", headers=bearer).status_code == 401
    registered = app.test_client().post(
        "/api/auth/register",
        json={
            "email": "invited@example.test",
            "name": "Invited",
            "password": secrets.token_urlsafe(24),
            "invitation_token": invitation.json["invitation_token"],
        },
    )
    assert (registered.status_code, registered.json["error"]["code"]) == (422, "INVALID_INVITATION")
    reset = database.execute("SELECT details FROM security_audit_logs WHERE action = 'password_reset' AND resource_id = ?", (str(user_id),)).fetchone()
    assert json.loads(reset[0]) == {"origin": "local_server_administrator", "sessions_ended": 1, "tokens": 1, "invitations_withdrawn": 1}
    # The token revocation is recorded in the account's own team, with no signed-in actor behind it.
    revoked = database.execute(
        "SELECT workspace_id, actor_id FROM security_audit_logs WHERE action = 'revoke_all' AND resource_id = ?", (str(user_id),)
    ).fetchone()
    assert tuple(revoked) == (workspace, None)


def test_local_password_recovery_does_not_disable_or_replace_mfa(app, database):
    user_id = create_manager(app, "mfa-recovery@example.test", "MFA owner", "MFA team", secrets.token_urlsafe(24))
    secret = generate_totp_secret()
    with app.app_context():
        encrypted = encrypt_secret(secret)
    database.execute("INSERT INTO mfa_enrollments(user_id,secret_ciphertext,enabled,updated_at) VALUES (?,?,1,'2026-10-26T00:00:00Z')", (user_id, encrypted))
    retained = tuple(database.execute("SELECT * FROM mfa_enrollments WHERE user_id=?", (user_id,)).fetchone())
    replacement = secrets.token_urlsafe(24)
    reset_password(app, "mfa-recovery@example.test", replacement)
    assert tuple(database.execute("SELECT * FROM mfa_enrollments WHERE user_id=?", (user_id,)).fetchone()) == retained
    credentials = {"email": "mfa-recovery@example.test", "password": replacement}
    assert app.test_client().post("/api/auth/login", json=credentials).status_code == 428
    assert app.test_client().post("/api/auth/login", json={**credentials, "mfa_code": totp_code(secret)}).status_code == 200


@pytest.mark.parametrize("state", ["missing", "disabled", "weak"])
def test_local_password_recovery_rejects_invalid_requests_without_changing_accounts(app, database, state):
    user_id = create_manager(app, "guarded@example.test", "Guarded owner", "Guarded team", secrets.token_urlsafe(24))
    if state == "disabled":
        database.execute("UPDATE users SET is_active=0 WHERE id=?", (user_id,))
    before = [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")]
    with pytest.raises(ValueError):
        reset_password(app, "missing@example.test" if state == "missing" else "guarded@example.test", "short" if state == "weak" else secrets.token_urlsafe(24))
    assert [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")] == before
    assert not database.execute("SELECT 1 FROM security_audit_logs WHERE action='password_reset'").fetchone()


def test_local_account_status_never_requests_or_exposes_a_password(app, database, monkeypatch, capsys):
    from scripts import bootstrap_team

    password = secrets.token_urlsafe(24)
    create_manager(app, "status@example.test", "Status owner", "Status team", password)
    before = [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")]
    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setattr(bootstrap_team, "create_app", lambda: app)
    monkeypatch.setattr("sys.argv", ["bootstrap_team", "--email", "status@example.test", "--status"])
    monkeypatch.setattr(bootstrap_team.getpass, "getpass", lambda prompt: pytest.fail("Status must not prompt for credentials"))
    bootstrap_team.main()
    output = capsys.readouterr().out
    assert "Account found" in output and str(app.config["DATABASE"]) in output
    assert password not in output
    assert [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")] == before


def test_local_recovery_confirmation_mismatch_preserves_the_original_password(app, database, monkeypatch, capsys):
    from scripts import bootstrap_team

    user_id = create_manager(app, "confirm@example.test", "Confirmation owner", "Confirmation team", secrets.token_urlsafe(24))
    original = database.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0]
    values = iter((secrets.token_urlsafe(24), secrets.token_urlsafe(24)))
    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setattr(bootstrap_team, "create_app", lambda: app)
    monkeypatch.setattr("sys.argv", ["bootstrap_team", "--email", "confirm@example.test", "--reset-password"])
    monkeypatch.setattr(bootstrap_team.getpass, "getpass", lambda prompt: next(values))
    with pytest.raises(SystemExit) as rejected:
        bootstrap_team.main()
    assert rejected.value.code == 2
    assert database.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0] == original
    assert "غير متطابقتين" in capsys.readouterr().err


@linux_only
def test_generated_recovery_file_is_private_and_authenticates_the_existing_account(app, database):
    user_id = create_manager(app, "generated@example.test", "Generated recovery", "Existing team", secrets.token_urlsafe(24))
    original = tuple(database.execute("SELECT email,role,team,workspace_id FROM users WHERE id=?", (user_id,)).fetchone())
    destination = generate_recovery_file(app, "generated@example.test")
    password = destination.read_text().strip()
    assert len(password) >= 24
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert stat.S_IMODE(destination.parent.stat().st_mode) == 0o700
    assert tuple(database.execute("SELECT email,role,team,workspace_id FROM users WHERE id=?", (user_id,)).fetchone()) == original
    assert app.test_client().post("/api/auth/login", json={"email": "generated@example.test", "password": password}).status_code == 200


@linux_only
def test_generated_recovery_cli_prints_only_the_file_path(app, database, monkeypatch, capsys):
    from scripts import bootstrap_team

    user_id = create_manager(app, "file-cli@example.test", "File owner", "File team", secrets.token_urlsafe(24))
    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setattr(bootstrap_team, "create_app", lambda: app)
    monkeypatch.setattr("sys.argv", ["bootstrap_team", "--email", "file-cli@example.test", "--reset-password", "--generate-password-file"])
    monkeypatch.setattr(bootstrap_team.getpass, "getpass", lambda prompt: pytest.fail("Generated recovery does not prompt for a password"))
    bootstrap_team.main()
    output = capsys.readouterr()
    destination = next((Path(app.config["DATABASE"]).parent / ".account-recovery").glob(f"access-{user_id}-*.txt"))
    password = destination.read_text().strip()
    assert str(destination) in output.out
    assert password not in output.out + output.err


@linux_only
def test_failed_recovery_file_write_does_not_reset_the_password(app, database, monkeypatch):
    from scripts import bootstrap_team

    user_id = create_manager(app, "file-error@example.test", "File error owner", "Existing team", secrets.token_urlsafe(24))
    original = database.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0]

    def no_space(descriptor):
        raise OSError("Synthetic full disk")

    monkeypatch.setattr(bootstrap_team.os, "fsync", no_space)
    with pytest.raises(OSError, match="Synthetic full disk"):
        generate_recovery_file(app, "file-error@example.test")
    assert database.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0] == original
    assert not list((Path(app.config["DATABASE"]).parent / ".account-recovery").glob("*.txt"))


@linux_only
def test_generated_recovery_rejects_symbolic_directories(app, database, tmp_path):
    user_id = create_manager(app, "symlink@example.test", "Symlink owner", "Existing team", secrets.token_urlsafe(24))
    original = database.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0]
    directory = Path(app.config["DATABASE"]).parent / ".account-recovery"
    directory.symlink_to(tmp_path / "other-location", target_is_directory=True)
    with pytest.raises(ValueError, match="رمزي"):
        generate_recovery_file(app, "symlink@example.test")
    assert database.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0] == original


def test_generated_recovery_is_not_available_in_production(app, database):
    user_id = create_manager(app, "prod-recovery@example.test", "Production owner", "Existing team", secrets.token_urlsafe(24))
    original = database.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0]
    app.config["ENV_NAME"] = "production"
    with pytest.raises(ValueError, match="للتطوير"):
        generate_recovery_file(app, "prod-recovery@example.test")
    assert database.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0] == original


def test_recovery_rejects_unknown_email_before_prompting(app, monkeypatch, capsys):
    from scripts import bootstrap_team

    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setattr(bootstrap_team, "create_app", lambda: app)
    monkeypatch.setattr("sys.argv", ["bootstrap_team", "--email", "missing@example.test", "--reset-password"])
    monkeypatch.setattr(bootstrap_team.getpass, "getpass", lambda prompt: pytest.fail("Unknown account must not request credentials"))
    with pytest.raises(SystemExit) as rejected:
        bootstrap_team.main()
    assert rejected.value.code == 2
    assert "الحساب غير موجود" in capsys.readouterr().err


@linux_only
def test_generated_manager_creation_adds_one_user_and_preserves_all_existing_records(app, database):
    before = [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")]
    workspaces = database.execute("SELECT COUNT(*) FROM workspaces").fetchone()[0]
    user_id, destination = generate_manager_file(app, "owner@socify.local", "Owner", "Internal investigations")
    assert database.execute("SELECT COUNT(*) FROM users").fetchone()[0] == len(before) + 1
    assert database.execute("SELECT COUNT(*) FROM workspaces").fetchone()[0] == workspaces + 1
    assert [tuple(row) for row in database.execute("SELECT * FROM users WHERE id<>? ORDER BY id", (user_id,))] == before
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    password = destination.read_text().strip()
    client = app.test_client()
    assert client.post("/api/auth/login", json={"email": "owner@socify.local", "password": password}).status_code == 200
    me = client.get("/api/auth/me").json
    assert (me["user"]["role"], me["session_restriction"]) == ("admin", "password_change")
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action='bootstrap' AND actor_id=?", (user_id,)).fetchone()[0] == 1
    with pytest.raises(ValueError, match="الحساب موجود"):
        generate_manager_file(app, "OWNER@SOCIFY.LOCAL", "Other", "Other team")
    assert list(destination.parent.glob("*.txt")) == [destination]
    assert database.execute("SELECT COUNT(*) FROM users").fetchone()[0] == len(before) + 1


@linux_only
def test_generated_manager_cli_does_not_prompt_or_print_credentials(app, monkeypatch, capsys):
    from scripts import bootstrap_team

    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setattr(bootstrap_team, "create_app", lambda: app)
    monkeypatch.setattr(
        "sys.argv", ["bootstrap_team", "--email", "owner@socify.local", "--name", "Owner", "--team", "Internal team", "--generate-password-file"]
    )
    monkeypatch.setattr(bootstrap_team.getpass, "getpass", lambda prompt: pytest.fail("Generated creation must not prompt for credentials"))
    bootstrap_team.main()
    output = capsys.readouterr()
    destination = next((Path(app.config["DATABASE"]).parent / ".account-recovery").glob("new-manager-*.txt"))
    assert "Team administrator created" in output.out and str(destination) in output.out
    assert "The password is temporary" in output.out
    assert destination.read_text().strip() not in output.out + output.err


@linux_only
def test_failed_generated_manager_creation_preserves_existing_database(app, database, monkeypatch):
    from scripts import bootstrap_team

    before = [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")]

    def no_space(descriptor):
        raise OSError("Synthetic full disk")

    monkeypatch.setattr(bootstrap_team.os, "fsync", no_space)
    with pytest.raises(OSError, match="Synthetic full disk"):
        generate_manager_file(app, "owner@socify.local", "Owner", "Internal team")
    assert [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")] == before
    assert not list((Path(app.config["DATABASE"]).parent / ".account-recovery").glob("*.txt"))


@linux_only
def test_generated_manager_creation_rejects_production_and_mixed_case_duplicates(app, database):
    database.execute("UPDATE users SET email='Analyst@SOCify.Local' WHERE email='analyst@socify.local'")
    before = [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")]
    with pytest.raises(ValueError, match="الحساب موجود"):
        generate_manager_file(app, "analyst@socify.local", "Owner", "Internal team")
    app.config["ENV_NAME"] = "production"
    with pytest.raises(ValueError, match="للتطوير"):
        generate_manager_file(app, "owner@socify.local", "Owner", "Internal team")
    assert [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")] == before


@pytest.mark.parametrize(
    ("password", "account"),
    [
        ("Northwind-Responders-77", {"team": "Northwind Responders"}),
        ("blue-falcon-Quinlan-41", {"name": "Dana Quinlan"}),
        ("x9-dquinlan-river-pass", {"email": "dquinlan@example.test"}),
    ],
)
def test_the_first_password_is_checked_against_the_account_it_is_for(app, database, password, account):
    details = {"email": "owner@context.example.test", "name": "Team Owner", "team": "Context team", **account}
    with pytest.raises(ValueError, match="بريدك أو اسمك أو اسم فريقك"):
        create_manager(app, details["email"], details["name"], details["team"], password)
    assert not database.execute("SELECT 1 FROM users WHERE email = ?", (details["email"],)).fetchone()


def test_a_reset_password_is_checked_against_the_account_and_its_team(app, database):
    user_id = create_team(app, "context@example.test", "Context owner", "Harbourline Watch", secrets.token_urlsafe(24))
    original = database.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0]
    for password in ("Harbourline-Watch-2050", "context-river-stone-88"):
        with pytest.raises(ValueError, match="بريدك أو اسمك أو اسم فريقك"):
            reset_password(app, "context@example.test", password)
    assert database.execute("SELECT password_hash, must_change_password FROM users WHERE id=?", (user_id,)).fetchone()[:] == (original, 0)


def _run_cli(app, monkeypatch, arguments, typed=None):
    from scripts import bootstrap_team

    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setattr(bootstrap_team, "create_app", lambda: app)
    monkeypatch.setattr("sys.argv", ["bootstrap_team", *arguments])
    answers = iter(typed or ())
    monkeypatch.setattr(bootstrap_team.getpass, "getpass", lambda prompt: next(answers, None) or pytest.fail("not expected to prompt"))
    bootstrap_team.main()


def test_the_automation_password_creates_a_temporary_administrator_without_a_prompt(app, database, monkeypatch, capsys):
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("SOCIFY_BOOTSTRAP_PASSWORD", password)
    _run_cli(app, monkeypatch, ["--email", "owner@automation.example.test", "--name", "Owner", "--team", "Automation team"])
    output = capsys.readouterr().out
    assert "Team administrator created" in output and "The password is temporary" in output and password not in output
    row = database.execute("SELECT role, must_change_password, password_hash FROM users WHERE email = 'owner@automation.example.test'").fetchone()
    assert (row["role"], row["must_change_password"]) == ("admin", 1)
    assert bcrypt.checkpw(password.encode(), row["password_hash"].encode())


def test_a_typed_first_password_is_asked_twice_and_a_mismatch_creates_nothing(app, database, monkeypatch, capsys):
    monkeypatch.delenv("SOCIFY_BOOTSTRAP_PASSWORD", raising=False)
    arguments = ["--email", "owner@typed.example.test", "--name", "Owner", "--team", "Typed team"]
    with pytest.raises(SystemExit) as rejected:
        _run_cli(app, monkeypatch, arguments, typed=(secrets.token_urlsafe(24), secrets.token_urlsafe(24)))
    assert rejected.value.code == 2 and "غير متطابقتين" in capsys.readouterr().err
    assert not database.execute("SELECT 1 FROM users WHERE email = 'owner@typed.example.test'").fetchone()
    password = secrets.token_urlsafe(24)
    _run_cli(app, monkeypatch, arguments, typed=(password, password))
    assert database.execute("SELECT must_change_password FROM users WHERE email = 'owner@typed.example.test'").fetchone()[0] == 1


def test_the_operator_grants_the_administrator_role_to_a_team_without_one(app, database, monkeypatch, capsys):
    user_id = create_team(app, "lead@grant.example.test", "Grant lead", "Grant team", secrets.token_urlsafe(24))
    team = database.execute("SELECT workspace_id FROM users WHERE id = ?", (user_id,)).fetchone()[0]
    # A team whose first account was made a manager, as earlier releases did.
    database.execute("UPDATE users SET role = 'soc_manager' WHERE id = ?", (user_id,))
    database.execute("UPDATE workspace_memberships SET role = 'soc_manager' WHERE user_id = ? AND workspace_id = ?", (user_id, team))
    _run_cli(app, monkeypatch, ["--email", "lead@grant.example.test", "--grant-admin"])
    assert f"Team administrator granted (user_id={user_id})" in capsys.readouterr().out
    assert database.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()[0] == "admin"
    # A second grant while the team has an administrator is refused with the reason and a non-zero status.
    with pytest.raises(SystemExit) as refused:
        _run_cli(app, monkeypatch, ["--email", "lead@grant.example.test", "--grant-admin"])
    assert refused.value.code == 2 and capsys.readouterr().err.strip()


def test_the_server_mfa_reset_lets_a_sole_administrator_back_in_with_a_password_to_change(app, client, database, login_as, user_ids, monkeypatch, capsys):
    from scripts import bootstrap_team
    from tests.conftest import DEMO_LOGIN_VALUE

    admin = user_ids["admin"]
    database.execute(
        "INSERT INTO mfa_enrollments(user_id, secret_ciphertext, enabled, updated_at) VALUES (?, 'x', 1, '2026-11-22T00:00:00Z')",
        (admin,),
    )
    database.execute("INSERT INTO mfa_backup_codes(user_id, code_hash, created_at) VALUES (?, 'x', '2026-11-22T00:00:00Z')", (admin,))
    login_as("admin")
    assert client.get("/api/auth/me").status_code == 200
    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setattr(bootstrap_team, "create_app", lambda: app)
    monkeypatch.setattr("sys.argv", ["bootstrap_team", "--email", "admin@socify.local", "--reset-mfa"])
    monkeypatch.setattr(bootstrap_team.getpass, "getpass", lambda prompt: pytest.fail("An MFA reset asks for no password"))
    bootstrap_team.main()
    assert f"MFA reset (user_id={admin})" in capsys.readouterr().out
    assert database.execute("SELECT COUNT(*) FROM mfa_enrollments WHERE user_id = ?", (admin,)).fetchone()[0] == 0
    assert database.execute("SELECT COUNT(*) FROM mfa_backup_codes WHERE user_id = ?", (admin,)).fetchone()[0] == 0
    assert database.execute("SELECT must_change_password FROM users WHERE id = ?", (admin,)).fetchone()[0] == 1
    audit = database.execute("SELECT workspace_id, details FROM security_audit_logs WHERE action = 'mfa_reset' AND resource_id = ?", (str(admin),)).fetchone()
    details = json.loads(audit["details"])
    assert audit["workspace_id"] == 1 and details["origin"] == "local_server_administrator" and details["mfa_enabled"] is True
    assert details["sessions_ended"] >= 1
    # The session MFA guarded is over; the password alone signs in, to a session held to the password change.
    assert client.get("/api/auth/me").status_code == 401
    signed_in = app.test_client()
    assert signed_in.post("/api/auth/login", json={"email": "admin@socify.local", "password": DEMO_LOGIN_VALUE}).status_code == 200
    held = signed_in.get("/api/audit")
    assert (held.status_code, held.json["error"]["code"]) == (403, "PASSWORD_CHANGE_REQUIRED")


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["--email", "missing@example.test", "--reset-mfa"], "الحساب غير موجود"),
        (["--email", "admin@socify.local", "--reset-mfa", "--generate-password-file"], "--generate-password-file"),
        (["--email", "admin@socify.local", "--reset-mfa", "--reset-password"], "not allowed with"),
    ],
)
def test_the_server_mfa_reset_refuses_an_unknown_account_and_other_modes(app, database, monkeypatch, capsys, arguments, message):
    from scripts import bootstrap_team

    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setattr(bootstrap_team, "create_app", lambda: app)
    monkeypatch.setattr("sys.argv", ["bootstrap_team", *arguments])
    with pytest.raises(SystemExit) as refused:
        bootstrap_team.main()
    assert refused.value.code == 2
    assert message in capsys.readouterr().err
    assert not database.execute("SELECT 1 FROM security_audit_logs WHERE action = 'mfa_reset'").fetchone()


def test_the_server_mfa_reset_leaves_a_linked_account_to_its_provider_team(app, database, user_ids):
    from scripts.bootstrap_team import reset_mfa

    database.execute("UPDATE users SET delegate_of = ? WHERE id = ?", (user_ids["admin"], user_ids["analyst"]))
    with pytest.raises(ValueError, match="مرتبط بمزود"):
        reset_mfa(app, "analyst@socify.local")


def test_the_server_password_reset_leaves_a_linked_account_to_its_provider_team(app, database, user_ids, monkeypatch, capsys):
    from scripts import bootstrap_team

    database.execute("UPDATE users SET delegate_of = ? WHERE id = ?", (user_ids["admin"], user_ids["analyst"]))
    database.commit()
    before = [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")]
    sessions = database.execute("SELECT COUNT(*) FROM auth_sessions WHERE revoked_at IS NULL").fetchone()[0]
    with pytest.raises(ValueError, match="أعد ضبط كلمة مرور حسابه في فريق المزود"):
        reset_password(app, "analyst@socify.local", secrets.token_urlsafe(24))
    # The command refuses before it asks for a password.
    monkeypatch.setenv("SOCIFY_ENV", "production")
    monkeypatch.setattr(bootstrap_team, "create_app", lambda: app)
    monkeypatch.setattr("sys.argv", ["bootstrap_team", "--email", "analyst@socify.local", "--reset-password"])
    monkeypatch.setattr(bootstrap_team.getpass, "getpass", lambda prompt: pytest.fail("A linked account must be refused before any prompt"))
    with pytest.raises(SystemExit) as refused:
        bootstrap_team.main()
    assert refused.value.code == 2 and "فريق المزود" in capsys.readouterr().err
    assert [tuple(row) for row in database.execute("SELECT * FROM users ORDER BY id")] == before
    assert database.execute("SELECT COUNT(*) FROM auth_sessions WHERE revoked_at IS NULL").fetchone()[0] == sessions
    assert not database.execute("SELECT 1 FROM security_audit_logs WHERE action = 'password_reset'").fetchone()


@pytest.mark.parametrize(
    ("name", "team"),
    [("S", "Internal Team"), ("Sara\tQ", "Internal Team"), ("Sara‮Q", "Internal Team"), ("Sara​Q", "Internal Team"), ("Sara Q", "SOC\nTeam")],
)
def test_the_first_account_and_its_team_are_named_by_the_rules_the_application_names_them_by(app, database, name, team):
    before = database.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    with pytest.raises(ValueError, match="دون محارف تحكم أو اتجاه"):
        create_manager(app, "named@example.test", name, team, secrets.token_urlsafe(24))
    assert database.execute("SELECT COUNT(*) FROM users").fetchone()[0] == before
