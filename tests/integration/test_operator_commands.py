"""The operator's command-line tools: each opens the database the server uses (from a checkout, the settings the
checkout's server reads), never creates one at a mistyped path, and refuses in one line with exit status 2."""

import json
import os
import sqlite3
import subprocess  # nosec B404  # fixed commands of this repository, run as the operator runs them
import sys
from pathlib import Path

import pytest

from scripts import mssp as mssp_command
from scripts import rotate_credential_key as rotation
from socify.migrations import MIGRATIONS
from socify.security import fernet_for
from tests.conftest import create_team

ROOT = Path(__file__).resolve().parents[2]
NEWEST = MIGRATIONS[-1][0]


def _run(module: str, *arguments: str, env: dict | None = None) -> subprocess.CompletedProcess:
    # The command line is fixed here and runs this repository's own script.
    return subprocess.run([sys.executable, "-m", module, *arguments], cwd=ROOT, capture_output=True, text=True, check=False, env={**os.environ, **(env or {})})  # noqa: S603 # nosec B603


def _version(path: Path) -> int:
    connection = sqlite3.connect(path)
    try:
        return connection.execute("PRAGMA user_version").fetchone()[0]
    finally:
        connection.close()


def test_migrate_refuses_a_missing_database_and_creates_one_only_when_asked(tmp_path):
    database = tmp_path / "mistyped" / "socify.db"
    refused = _run("scripts.migrate", "--database", str(database))
    assert refused.returncode == 2 and refused.stdout == ""
    assert refused.stderr.startswith(f"migration refused: no database at {database.resolve()}") and refused.stderr.count("\n") == 1
    assert not database.exists() and not database.parent.exists()
    created = _run("scripts.migrate", "--database", str(database), "--create")
    assert created.returncode == 0, created.stderr
    assert json.loads(created.stdout) == {"status": "migrated", "database": str(database.resolve())}
    assert _version(database) == NEWEST
    # Run again on a current database: nothing to apply, the same answer.
    again = _run("scripts.migrate", "--database", str(database))
    assert again.returncode == 0 and _version(database) == NEWEST


def test_migrate_refuses_a_database_a_newer_release_upgraded_and_leaves_it_alone(tmp_path):
    database = tmp_path / "socify.db"
    assert _run("scripts.migrate", "--database", str(database), "--create").returncode == 0
    connection = sqlite3.connect(database)
    connection.execute(f"PRAGMA user_version = {NEWEST + 3}")
    connection.close()
    refused = _run("scripts.migrate", "--database", str(database))
    assert refused.returncode == 2 and refused.stderr.count("\n") == 1 and "Traceback" not in refused.stderr
    assert refused.stderr.startswith("migration failed and was rolled back:") and f"version {NEWEST + 3} is newer" in refused.stderr
    assert _version(database) == NEWEST + 3


def test_loading_a_catalogue_refuses_a_missing_database_without_creating_it(tmp_path):
    database = tmp_path / "missing" / "socify.db"
    refused = _run("scripts.load_attack_snapshot", "--activate-version", "20.0", "--database", str(database))
    # One line, as every other refusal of the command: not argparse's usage text.
    assert (refused.returncode, refused.stdout) == (2, "")
    assert refused.stderr == f"catalog refused: no database at {database.resolve()}; check --database or SOCIFY_DATABASE\n"
    assert not database.exists() and not database.parent.exists()


def _active_catalogue(path: Path) -> str:
    connection = sqlite3.connect(path)
    try:
        return connection.execute("SELECT version FROM attack_catalog_versions WHERE active = 1").fetchone()[0]
    finally:
        connection.close()


def test_loading_a_catalogue_loads_and_activates_it_and_refuses_a_bundle_without_a_version(tmp_path):
    database = tmp_path / "socify.db"
    assert _run("scripts.migrate", "--database", str(database), "--create").returncode == 0
    seeded = _active_catalogue(database)
    bundle = tmp_path / "attack.json"
    technique = {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactics": ["execution"],
        "source_url": "https://attack.mitre.org/techniques/T1059/",
    }
    bundle.write_text(json.dumps({"techniques": [technique]}), encoding="utf-8")
    loaded = _run("scripts.load_attack_snapshot", str(bundle), "--version", "operator-test", "--allow-partial", "--database", str(database))
    assert loaded.returncode == 0, loaded.stderr
    assert json.loads(loaded.stdout) == {"status": "loaded", "version": "operator-test", "techniques": 1, "database": str(database.resolve())}
    assert _active_catalogue(database) == "operator-test"
    activated = _run("scripts.load_attack_snapshot", "--activate-version", seeded, "--database", str(database))
    assert activated.returncode == 0, activated.stderr
    assert json.loads(activated.stdout) == {"status": "activated", "version": seeded, "changed": True, "database": str(database.resolve())}
    assert _active_catalogue(database) == seeded
    # A bundle needs its catalogue name: nothing is loaded without --version.
    refused = _run("scripts.load_attack_snapshot", str(bundle), "--database", str(database))
    assert refused.returncode == 2 and "stix_bundle and --version are required" in refused.stderr
    assert _active_catalogue(database) == seeded


def test_loading_a_catalogue_refuses_in_one_line_and_changes_nothing(tmp_path):
    database = tmp_path / "socify.db"
    assert _run("scripts.migrate", "--database", str(database), "--create").returncode == 0
    seeded = _active_catalogue(database)
    not_json = tmp_path / "attack.txt"
    not_json.write_text("not a bundle", encoding="utf-8")
    unidentified = tmp_path / "unidentified.json"
    without_identifier = {"name": "Command and Scripting Interpreter", "tactics": ["execution"], "source_url": "https://attack.mitre.org/"}
    unidentified.write_text(json.dumps({"techniques": [without_identifier]}), encoding="utf-8")
    refusals = (
        # A version never loaded, a mistyped bundle path, a file that is not JSON, a technique without its identifier.
        (("--activate-version", "99.9"), "catalog refused: ATT&CK catalog version does not exist\n"),
        ((str(tmp_path / "missing.json"), "--version", "20.1"), "catalog refused: [Errno 2] No such file or directory: "),
        ((str(not_json), "--version", "20.1"), "catalog refused: Expecting value: line 1 column 1 (char 0)\n"),
        ((str(unidentified), "--version", "20.1", "--allow-partial"), "catalog refused: compact ATT&CK techniques require technique_id, name and source_url\n"),
    )
    for arguments, refusal in refusals:
        refused = _run("scripts.load_attack_snapshot", *arguments, "--database", str(database))
        assert refused.returncode == 2 and refused.stdout == "", arguments
        assert refused.stderr.startswith(refusal) and refused.stderr.count("\n") == 1 and "Traceback" not in refused.stderr, refused.stderr
    assert _active_catalogue(database) == seeded


@pytest.fixture
def operator_app(app, monkeypatch):
    """The command sees the test application; the checkout settings it loads are recorded, not read."""
    loaded = []
    for command in (mssp_command, rotation):
        monkeypatch.setattr(command, "load_checkout_environment", loaded.append)
    monkeypatch.setattr(mssp_command, "create_app", lambda: app)
    return loaded


def _team(app, email):
    user = create_team(app, email, "Team Lead", email.split("@")[1], "A-long-unique-pass-2026!")  # pragma: allowlist secret
    connection = sqlite3.connect(app.config["DATABASE"])
    try:
        return connection.execute("SELECT workspace_id FROM users WHERE id = ?", (user,)).fetchone()[0]
    finally:
        connection.close()


def test_the_mssp_command_links_lists_and_unlinks_in_the_checkout_database(app, operator_app, database, capsys):
    provider, client = _team(app, "lead@provider.test"), _team(app, "lead@client.test")
    assert mssp_command.main(["link", "--provider", str(provider), "--tenant", str(client)]) == 0
    assert capsys.readouterr().out == f"team {client} is now served by team {provider}\n"
    assert operator_app == [ROOT]
    assert mssp_command.main(["list"]) == 0
    assert capsys.readouterr().out.startswith(f"provider {provider} -> client {client} (since ")
    assert mssp_command.main(["unlink", "--provider", str(provider), "--tenant", str(client)]) == 0
    assert capsys.readouterr().out == f"team {client} is no longer served by team {provider}; 0 grant(s) ended\n"
    assert not database.execute("SELECT 1 FROM mssp_tenants").fetchone()
    # Both teams' audit logs record the link and its end.
    recorded = database.execute(
        "SELECT action, workspace_id FROM security_audit_logs WHERE resource_type = 'mssp_tenant' AND resource_id = ?", (str(client),)
    ).fetchall()
    assert sorted(tuple(row) for row in recorded) == sorted([("link", provider), ("link", client), ("unlink", provider), ("unlink", client)])


@pytest.mark.parametrize("command", ["link", "unlink"])
def test_the_mssp_command_refuses_in_one_line_and_changes_nothing(app, operator_app, database, capsys, command):
    provider = _team(app, "lead@provider.test")
    # An unknown team for a link, a pair that is not linked for an unlink.
    tenant = 999999 if command == "link" else 1
    assert mssp_command.main([command, "--provider", str(provider), "--tenant", str(tenant)]) == 2
    error = capsys.readouterr().err
    assert error.startswith("mssp refused: ") and error.count("\n") == 1 and "Traceback" not in error
    assert not database.execute("SELECT 1 FROM mssp_tenants").fetchone()


OLD_KEY = "test-credential-key"  # pragma: allowlist secret - the test application's key (tests/conftest.py)
NEW_KEY = "rotated-credential-key-for-this-test-only-0123456789"  # pragma: allowlist secret - synthetic


@pytest.fixture
def rotation_environment(app, operator_app, monkeypatch):
    for name in ("SOCIFY_CREDENTIAL_KEY_FILE", "SOCIFY_CREDENTIAL_KEY_PREVIOUS_FILE", "SOCIFY_SECRET_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SOCIFY_ENV", "development")
    monkeypatch.setenv("SOCIFY_SECRET_KEY", "s" * 40)
    monkeypatch.setenv("SOCIFY_DATABASE", app.config["DATABASE"])
    monkeypatch.setenv("SOCIFY_CREDENTIAL_KEY", NEW_KEY)
    monkeypatch.setenv("SOCIFY_CREDENTIAL_KEY_PREVIOUS", OLD_KEY)
    connection = sqlite3.connect(app.config["DATABASE"])
    user = connection.execute("SELECT id FROM users WHERE email = 'analyst@socify.local'").fetchone()[0]
    secret = fernet_for(OLD_KEY).encrypt(b"JBSWY3DPEHPK3PXP").decode()
    connection.execute("DELETE FROM mfa_enrollments WHERE user_id = ?", (user,))
    connection.execute("INSERT INTO mfa_enrollments(user_id, secret_ciphertext, enabled, updated_at) VALUES (?, ?, 1, '2026-11-01T00:00:00Z')", (user, secret))
    connection.commit()
    connection.close()
    return {"user": user}


def _report(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


def test_rotation_reports_then_re_encrypts_every_value_under_the_new_key(app, database, rotation_environment, operator_app, capsys):
    assert rotation.main([]) == 0
    surveyed = _report(capsys)
    assert surveyed["previous_key_still_needed"] is True and surveyed["remaining"]["mfa_enrollments.secret_ciphertext"]["previous"] >= 1
    assert operator_app == [ROOT]
    assert rotation.main(["--apply"]) == 0
    applied = _report(capsys)
    assert applied["previous_key_still_needed"] is False and applied["database"] == str(Path(app.config["DATABASE"]).resolve())
    stored = database.execute("SELECT secret_ciphertext FROM mfa_enrollments WHERE user_id = ?", (rotation_environment["user"],)).fetchone()[0]
    assert fernet_for(NEW_KEY).decrypt(stored.encode()) == b"JBSWY3DPEHPK3PXP"


def test_rotation_refuses_without_an_explicit_current_key_and_changes_nothing(app, database, rotation_environment, monkeypatch, capsys):
    monkeypatch.delenv("SOCIFY_CREDENTIAL_KEY")
    before = database.execute("SELECT secret_ciphertext FROM mfa_enrollments").fetchall()
    # Outside production the configuration would otherwise invent a key that lives only in this process.
    assert rotation.main(["--apply"]) == 2
    assert capsys.readouterr().err.startswith("rotation refused: SOCIFY_CREDENTIAL_KEY is not set")
    assert database.execute("SELECT secret_ciphertext FROM mfa_enrollments").fetchall() == before


def test_rotation_refuses_to_apply_without_a_previous_key(rotation_environment, monkeypatch, capsys):
    monkeypatch.delenv("SOCIFY_CREDENTIAL_KEY_PREVIOUS")
    assert rotation.main(["--apply"]) == 2
    # One line with the prefix every other refusal of the command uses, no usage banner.
    assert capsys.readouterr().err == "rotation refused: SOCIFY_CREDENTIAL_KEY_PREVIOUS is not set; there is no previous key to rotate from\n"


def test_rotation_refuses_a_missing_database_without_creating_it(tmp_path, rotation_environment, monkeypatch, capsys):
    missing = tmp_path / "elsewhere" / "socify.db"
    monkeypatch.setenv("SOCIFY_DATABASE", str(missing))
    assert rotation.main([]) == 2
    assert capsys.readouterr().err.startswith(f"rotation refused: no database at {missing.resolve()}")
    assert not missing.exists()


def test_rotation_stops_at_a_value_neither_key_opens(app, database, rotation_environment, capsys):
    foreign = fernet_for("a-third-key-nobody-configured").encrypt(b"unreadable").decode()  # pragma: allowlist secret
    database.execute("UPDATE mfa_enrollments SET secret_ciphertext = ? WHERE user_id = ?", (foreign, rotation_environment["user"]))
    assert rotation.main(["--apply"]) == 2
    error = capsys.readouterr().err
    assert error.startswith("rotation refused: ") and "mfa_enrollments" in error
    assert database.execute("SELECT secret_ciphertext FROM mfa_enrollments WHERE user_id = ?", (rotation_environment["user"],)).fetchone()[0] == foreign
