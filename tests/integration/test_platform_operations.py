import json
import sqlite3
from collections.abc import Callable
from pathlib import Path

import pytest
from flask.testing import FlaskClient

from socify.attack_snapshot import load_stix_snapshot
from socify.operations import backup_database, migration_dry_run, restore_database, verify_database


def test_readiness_reports_the_migration_number_and_waits_for_an_upgrade(client: FlaskClient, database) -> None:
    from socify.migrations import MIGRATIONS

    ready = client.get("/health/ready")
    assert ready.status_code == 200 and ready.json["schema_version"] == ready.json["schema_newest"] == MIGRATIONS[-1][0]
    database.execute(f"PRAGMA user_version = {MIGRATIONS[-1][0] - 1}")
    behind = client.get("/health/ready")
    assert behind.status_code == 503 and behind.json["status"] == "not_ready" and behind.json["schema_version"] == MIGRATIONS[-1][0] - 1


def test_platform_read_models_and_ui_routes(client: FlaskClient, login_as: Callable[[str], None]) -> None:
    assert client.get("/health/live").json["status"] == "live"
    assert client.get("/health/ready").json["status"] == "ready"
    assert client.get("/test").status_code == 404  # the old redirect-only route was removed
    login_as("admin")
    for path in ("/cases", "/my-tasks", "/team", "/playbooks", "/analysis-library", "/audit", "/admin", "/profile", "/monitoring", "/reports"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert 'dir="rtl"' in response.text
    for path in ("/api/health", "/api/admin/role-matrix"):
        assert client.get(path).status_code == 200
    assert client.get("/api/audit?page=invalid").status_code == 422
    audit = client.get("/api/audit?page=1&page_size=10&action=login&resource=session")
    assert audit.status_code == 200
    assert audit.json["page_size"] == 10


def test_attack_snapshot_loads_compact_and_stix_formats(tmp_path: Path, database: sqlite3.Connection) -> None:
    compact = {
        "techniques": [
            {
                "technique_id": "T9999",
                "name": "Synthetic Technique",
                "tactics": ["discovery"],
                "description": "Sample fixture",
                "source_url": "https://attack.mitre.org/",
                "is_subtechnique": False,
            }
        ]
    }
    compact_path = tmp_path / "compact.json"
    compact_path.write_text(json.dumps(compact), encoding="utf-8")
    assert load_stix_snapshot(database, str(compact_path), "test", allow_partial=True) == 1
    assert database.execute("SELECT name FROM attack_techniques WHERE technique_id = 'T9999'").fetchone()[0] == "Synthetic Technique"
    stix = {
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Synthetic Sub-technique",
                "description": "Fixture",
                "x_mitre_is_subtechnique": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T9999.001"}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
            },
            {"type": "identity", "name": "ignored"},
        ]
    }
    stix_path = tmp_path / "stix.json"
    stix_path.write_text(json.dumps(stix), encoding="utf-8")
    assert load_stix_snapshot(database, str(stix_path), "test-2", allow_partial=True) == 1
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        load_stix_snapshot(database, str(invalid), "bad")


def test_backup_restore_and_migration_drill(app, tmp_path: Path) -> None:
    source = Path(app.config["DATABASE"])
    backup = tmp_path / "backup.db"
    restored = tmp_path / "restored.db"
    assert verify_database(str(source))["integrity"] == "ok"
    assert backup_database(str(source), str(backup))["foreign_key_violations"] == 0
    assert restore_database(str(backup), str(restored))["integrity"] == "ok"
    assert migration_dry_run(str(restored))["schema_version"] == "2"
    with pytest.raises(ValueError):
        backup_database(str(tmp_path / "missing.db"), str(backup))
    with pytest.raises(ValueError):
        restore_database(str(tmp_path / "missing.db"), str(restored))
    with pytest.raises(ValueError):
        migration_dry_run(str(tmp_path / "missing.db"))


def test_the_migration_dry_run_stages_its_copy_beside_the_database_and_removes_it(app, tmp_path: Path, monkeypatch) -> None:
    from socify import operations

    database = tmp_path / "data" / "socify.db"
    backup_database(str(app.config["DATABASE"]), str(database))
    seen = []
    apply = operations.ensure_schema

    def watched(connection):
        # Where the copy lives while the migrations run on it.
        seen.extend(path for path in database.parent.iterdir() if path.name.startswith(operations.DRY_RUN_PREFIX))
        return apply(connection)

    monkeypatch.setattr(operations, "ensure_schema", watched)
    assert migration_dry_run(str(database))["schema_version"] == "2"
    # Beside the source, never in the system temporary directory, under a name no backup or restore takes for its own.
    assert seen and all(path.parent == database.parent and path.name.endswith(operations.DRY_RUN_SUFFIX) for path in seen)
    assert sorted(path.name for path in database.parent.iterdir()) == ["socify.db"]

    def failing(connection):
        seen.extend(path for path in database.parent.iterdir() if path.name.startswith(operations.DRY_RUN_PREFIX))
        raise RuntimeError("migration failed")

    seen.clear()
    monkeypatch.setattr(operations, "ensure_schema", failing)
    with pytest.raises(RuntimeError, match="migration failed"):
        migration_dry_run(str(database))
    assert seen and sorted(path.name for path in database.parent.iterdir()) == ["socify.db"]


def test_the_migration_dry_run_refuses_when_there_is_no_room_beside_the_database(app, tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace

    from socify import operations

    database = tmp_path / "data" / "socify.db"
    backup_database(str(app.config["DATABASE"]), str(database))
    monkeypatch.setattr(operations.shutil, "disk_usage", lambda path: SimpleNamespace(total=10**9, used=10**9, free=1024))
    with pytest.raises(RuntimeError, match="not enough free space"):
        migration_dry_run(str(database))
    assert sorted(path.name for path in database.parent.iterdir()) == ["socify.db"]


def test_the_migration_dry_run_command_refuses_a_folder_it_cannot_write_in_one_line(app, tmp_path: Path, monkeypatch, capsys) -> None:
    import sys

    from scripts import migrate
    from socify import operations

    database = tmp_path / "data" / "socify.db"
    backup_database(str(app.config["DATABASE"]), str(database))

    def refused(**_arguments):
        # What creating the copy beside the database raises in a folder the account cannot write.
        raise PermissionError(13, "Permission denied", str(database.parent))

    monkeypatch.setattr(operations.tempfile, "mkstemp", refused)
    monkeypatch.setattr(sys, "argv", ["migrate", "--database", str(database), "--dry-run"])
    with pytest.raises(SystemExit) as stopped:
        migrate.main()
    assert stopped.value.code == 2
    assert capsys.readouterr().err == f"migration dry run refused: [Errno 13] Permission denied: '{database.parent}'\n"
    assert sorted(path.name for path in database.parent.iterdir()) == ["socify.db"]


@pytest.mark.documentation
def test_the_guide_states_the_room_the_dry_run_checks_for() -> None:
    from socify import operations

    guide = (Path(__file__).resolve().parents[2] / "docs" / "operations.md").read_text(encoding="utf-8")
    bullet = next(line for line in guide.splitlines() if "--dry-run</code> يطبق الترحيلات" in line)
    # Twice the database with its sidecars: the copy, and as much again for what the migrations write while they run.
    assert operations.DRY_RUN_HEADROOM == 2.0
    assert "قدر حجمها مرتين مع ملفاتها الجانبية" in bullet and "قليلًا" not in bullet


def _wal_database(path: Path, value: str) -> sqlite3.Connection:
    connection = sqlite3.connect(str(path), isolation_level=None)
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA wal_autocheckpoint = 0")
    connection.execute("CREATE TABLE IF NOT EXISTS marker(value TEXT)")
    connection.execute("INSERT INTO marker(value) VALUES (?)", (value,))
    return connection


def test_restore_never_replays_the_replaced_database_write_ahead_log(app, tmp_path: Path) -> None:
    backup = tmp_path / "backup.db"
    backup_database(str(app.config["DATABASE"]), str(backup))
    destination = tmp_path / "live.db"
    # The database being replaced holds committed rows only in its -wal file.
    holder = _wal_database(destination, "from the replaced database")
    stale = destination.with_name(destination.name + "-wal")
    assert stale.stat().st_size > 0
    # While it is open elsewhere the restore refuses, and nothing beside it changes.
    with pytest.raises(RuntimeError, match="in use"):
        restore_database(str(backup), str(destination))
    assert stale.exists()
    holder.close()
    # A -wal left by a process that ended without closing is folded in or removed, never applied to the restored file.
    leftover = _wal_database(destination, "left behind")
    wal = stale.read_bytes()
    leftover.close()
    stale.write_bytes(wal)
    result = restore_database(str(backup), str(destination))
    assert result["integrity"] == "ok"
    for suffix in ("-wal", "-shm", "-journal"):
        assert not destination.with_name(destination.name + suffix).exists(), suffix
    restored = sqlite3.connect(str(destination))
    try:
        assert restored.execute("SELECT name FROM sqlite_master WHERE name = 'marker'").fetchone() is None
        assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert restored.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone()[0] == "2"
    finally:
        restored.close()
    assert not list(tmp_path.glob("socify-restore-*"))


def _outbox_copy(path: Path) -> Path:
    from socify.outbox import connect_outbox

    live = connect_outbox(str(path.with_name("live-outbox.db")))
    rows = [
        ("containment", "pending"),
        ("containment", "sending"),
        ("containment", "sent"),
        ("webhook", "pending"),
        ("webhook", "sending"),
        ("email", "pending"),
    ]
    for kind, status in rows:
        live.execute(
            "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, lease_expires_at, created_at, updated_at) "
            "VALUES (1, ?, 'ops', '{}', ?, 'x', 'x', 'x', 'x')",
            (kind, status),
        )
    live.close()
    backup_database(str(path.with_name("live-outbox.db")), str(path), "outbox")
    return path


def test_a_restore_refuses_the_other_kind_of_database_in_both_directions(app, tmp_path: Path) -> None:
    case_backup = tmp_path / "socify-20260101T000000Z.db"
    backup_database(str(app.config["DATABASE"]), str(case_backup))
    outbox_backup = _outbox_copy(tmp_path / "outbox-20260101T000000Z.db")
    destination = tmp_path / "live" / "socify.db"
    with pytest.raises(ValueError, match=r"expected the case database .*, but the file is an outbox database .*pass --outbox"):
        restore_database(str(outbox_backup), str(destination))
    assert not destination.exists()
    with pytest.raises(ValueError, match=r"expected an outbox database .*, but the file is the case database"):
        restore_database(str(case_backup), str(tmp_path / "live" / "outbox.db"), "outbox")
    assert not (tmp_path / "live" / "outbox.db").exists()
    # A backup of the outbox is refused as a case backup too, so no case backup is ever taken of the wrong file.
    with pytest.raises(ValueError, match="outbox database"):
        backup_database(str(outbox_backup), str(tmp_path / "copy.db"))
    # The matching kinds still restore.
    assert restore_database(str(case_backup), str(destination))["schema_version"] == "2"
    assert restore_database(str(outbox_backup), str(tmp_path / "live" / "outbox.db"), "outbox")["kind"] == "outbox"


def test_an_outbox_restore_fails_unsent_containment_orders_and_keeps_other_messages(tmp_path: Path) -> None:
    outbox_backup = _outbox_copy(tmp_path / "outbox-20260101T000000Z.db")
    destination = tmp_path / "live" / "outbox.db"
    result = restore_database(str(outbox_backup), str(destination), "outbox")
    assert result["containment_failed"] == 2 and result["integrity"] == "ok"
    restored = sqlite3.connect(str(destination))
    try:
        states = restored.execute("SELECT kind, status, last_error FROM outbox_messages ORDER BY id").fetchall()
        assert states == [
            ("containment", "failed", "CONTAINMENT_OUTCOME_UNKNOWN"),
            ("containment", "failed", "CONTAINMENT_OUTCOME_UNKNOWN"),
            ("containment", "sent", None),
            ("webhook", "pending", None),
            ("webhook", "sending", None),
            ("email", "pending", None),
        ]
        results = restored.execute("SELECT message_id, outcome, error FROM outbox_results ORDER BY message_id").fetchall()
        assert results == [(1, "failed", "CONTAINMENT_OUTCOME_UNKNOWN"), (2, "failed", "CONTAINMENT_OUTCOME_UNKNOWN")]
    finally:
        restored.close()
    # The backup file itself is left as it was.
    original = sqlite3.connect(str(outbox_backup))
    try:
        assert original.execute("SELECT COUNT(*) FROM outbox_messages WHERE status = 'failed'").fetchone()[0] == 0
    finally:
        original.close()


def test_the_restore_command_needs_outbox_for_an_outbox_copy(app, tmp_path: Path) -> None:
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[2]
    outbox_backup = _outbox_copy(tmp_path / "outbox-20260101T000000Z.db")
    destination = tmp_path / "live" / "socify.db"
    command = [sys.executable, "-m", "scripts.restore", str(outbox_backup), str(destination), "--confirm", "RESTORE"]
    # The restore command line is fixed here and runs this repository's own script.
    refused = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)  # noqa: S603
    assert refused.returncode == 2 and "pass --outbox" in refused.stderr and not destination.exists()
    outbox_command = [*command[:4], str(tmp_path / "live" / "outbox.db"), "--confirm", "RESTORE", "--outbox"]
    restored = subprocess.run(outbox_command, cwd=root, capture_output=True, text=True, check=False)  # noqa: S603
    assert restored.returncode == 0, restored.stderr
    assert json.loads(restored.stdout)["containment_failed"] == 2


def test_the_backup_command_copies_the_outbox_with_outbox_only(tmp_path: Path) -> None:
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[2]
    live = _outbox_copy(tmp_path / "live" / "outbox.db")
    command = [sys.executable, "-m", "scripts.backup", str(tmp_path / "keep" / "outbox-before-restore.db"), "--source", str(live)]
    # The backup command line is fixed here and runs this repository's own script.
    refused = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)  # noqa: S603
    assert refused.returncode != 0 and "outbox database" in refused.stderr
    copied = subprocess.run([*command, "--outbox"], cwd=root, capture_output=True, text=True, check=False)  # noqa: S603
    assert copied.returncode == 0, copied.stderr
    assert json.loads(copied.stdout)["kind"] == "outbox"
    assert verify_database(str(tmp_path / "keep" / "outbox-before-restore.db"), "outbox")["integrity"] == "ok"


def _script(module: str, *arguments: str, env: dict | None = None):
    import os
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[2]
    environment = {**os.environ, **(env or {})}
    # The command line is fixed here and runs this repository's own script.
    return subprocess.run([sys.executable, "-m", module, *arguments], cwd=root, capture_output=True, text=True, check=False, env=environment)  # noqa: S603


def test_a_refused_backup_is_one_line_and_leaves_no_file(tmp_path: Path) -> None:
    destination = tmp_path / "keep" / "socify-before-restore.db"
    missing = _script("scripts.backup", str(destination), "--source", str(tmp_path / "missing.db"))
    assert missing.returncode == 2 and missing.stderr.startswith("backup refused:") and "Traceback" not in missing.stderr
    assert len(missing.stderr.strip().splitlines()) == 1
    # The other kind of database: refused after it was copied, and the copy is gone.
    live = _outbox_copy(tmp_path / "live" / "outbox.db")
    wrong = _script("scripts.backup", str(destination), "--source", str(live))
    assert wrong.returncode == 2 and "outbox database" in wrong.stderr and "Traceback" not in wrong.stderr
    assert not destination.parent.exists() or list(destination.parent.iterdir()) == []
    with pytest.raises(ValueError):
        backup_database(str(live), str(destination))
    assert list(destination.parent.iterdir()) == []


@pytest.mark.parametrize("command", ["backup", "restore"])
@pytest.mark.parametrize("problem", ["missing", "unreadable file"])
def test_a_backup_key_problem_is_refused_in_the_commands_own_line(tmp_path: Path, command: str, problem: str) -> None:
    from socify.backup_crypto import MINIMUM_KEY_LENGTH

    key_file = tmp_path / "absent-key"
    env = {"SOCIFY_BACKUP_KEY": "", "SOCIFY_BACKUP_KEY_FILE": ""} if problem == "missing" else {"SOCIFY_BACKUP_KEY_FILE": str(key_file)}
    if command == "backup":
        answer = _script("scripts.backup", str(tmp_path / "keep" / "case.db.enc"), "--encrypt", env=env)
        reason = f"--encrypt reads the key from SOCIFY_BACKUP_KEY (or the file SOCIFY_BACKUP_KEY_FILE names), at least {MINIMUM_KEY_LENGTH} characters"
    else:
        answer = _script("scripts.restore", str(tmp_path / "case.db.enc"), str(tmp_path / "keep" / "socify.db"), "--confirm", "RESTORE", "--decrypt", env=env)
        reason = "--decrypt reads the key from SOCIFY_BACKUP_KEY or SOCIFY_BACKUP_KEY_FILE, which is not set"
    if problem == "unreadable file":
        reason = f"SOCIFY_BACKUP_KEY_FILE names a file that cannot be read: {key_file}"
    # The command's own refusal line, as for every other problem, not the usage banner of a mistyped option.
    assert (answer.returncode, answer.stdout, answer.stderr) == (2, "", f"{command} refused: {reason}\n")
    assert not (tmp_path / "keep").exists()


def test_the_backup_command_finds_the_outbox_by_itself_and_encrypts_when_asked(app, tmp_path: Path) -> None:
    from socify.backup_crypto import decrypt_file

    live = _outbox_copy(tmp_path / "live" / "outbox.db")
    plain = _script("scripts.backup", str(tmp_path / "keep" / "outbox.db"), "--outbox", env={"SOCIFY_OUTBOX_DATABASE": str(live)})
    assert plain.returncode == 0, plain.stderr
    assert json.loads(plain.stdout)["kind"] == "outbox" and json.loads(plain.stdout)["encrypted"] is False
    key = "k" * 40
    without_key = _script("scripts.backup", str(tmp_path / "keep" / "case.db.enc"), "--encrypt", env={"SOCIFY_BACKUP_KEY": ""})
    assert without_key.returncode == 2 and "SOCIFY_BACKUP_KEY" in without_key.stderr
    sealed = _script(
        "scripts.backup", str(tmp_path / "keep" / "case.db.enc"), "--encrypt", env={"SOCIFY_BACKUP_KEY": key, "SOCIFY_DATABASE": str(app.config["DATABASE"])}
    )
    assert sealed.returncode == 0, sealed.stderr
    assert json.loads(sealed.stdout)["encrypted"] is True
    # Only the encrypted file is left; it opens with the key and holds the case database.
    assert sorted(path.name for path in (tmp_path / "keep").iterdir()) == ["case.db.enc", "outbox.db"]
    assert (tmp_path / "keep" / "case.db.enc").read_bytes()[:9] == b"SOCIFYBK1"
    decrypt_file(tmp_path / "keep" / "case.db.enc", tmp_path / "opened.db", key)
    assert verify_database(str(tmp_path / "opened.db"))["integrity"] == "ok"


def test_an_encrypted_backup_onto_its_own_source_is_refused_before_anything_is_written(app, tmp_path: Path) -> None:
    live = tmp_path / "data" / "socify.db"
    backup_database(str(app.config["DATABASE"]), str(live))
    before = live.read_bytes()
    key = {"SOCIFY_BACKUP_KEY": "k" * 40}
    link = tmp_path / "data" / "link.db"
    link.symlink_to(live)
    for arguments, environment in (
        ((str(live), "--source", str(live), "--encrypt"), key),
        # The source defaults to SOCIFY_DATABASE: naming the live database as the destination is the same mistake.
        ((str(live), "--encrypt"), {**key, "SOCIFY_DATABASE": str(live)}),
        ((str(link), "--source", str(live), "--encrypt"), key),
    ):
        refused = _script("scripts.backup", *arguments, env=environment)
        assert refused.returncode == 2 and refused.stderr.startswith("backup refused:") and "Traceback" not in refused.stderr, refused.stderr
        assert live.read_bytes() == before
        assert sorted(path.name for path in live.parent.iterdir()) == ["link.db", "socify.db"]
    assert verify_database(str(live))["integrity"] == "ok"


def test_every_copy_a_backup_writes_is_staged_under_a_name_the_scheduler_cleans_up(app, tmp_path: Path, monkeypatch) -> None:
    from scripts import backup as command
    from socify import operations

    staged = []
    verify = operations.verify_database

    def watched(path, kind="case"):
        staged.append(Path(path))
        return verify(path, kind)

    monkeypatch.setattr(operations, "verify_database", watched)
    backup_database(str(app.config["DATABASE"]), str(tmp_path / "plain" / "socify-manual.db"))
    copied = command.backup_database

    def encrypted_staging(source, destination, kind="case"):
        staged.append(Path(destination))
        return copied(source, destination, kind)

    monkeypatch.setattr(command, "backup_database", encrypted_staging)
    command._encrypted_copy(str(app.config["DATABASE"]), tmp_path / "sealed" / "manual.db.enc", "case", "k" * 40)
    # The plain copy being verified, the plain copy staged for encryption and the copy staged inside it: each is hidden,
    # beside its destination, and a name the scheduler's clean-up removes if the run is killed.
    assert len(staged) == 3 and all(path.name.startswith(".") and operations.STAGED_COPY.fullmatch(path.name) for path in staged), staged
    assert [path.name for path in (tmp_path / "plain").iterdir()] == ["socify-manual.db"]
    assert [path.name for path in (tmp_path / "sealed").iterdir()] == ["manual.db.enc"]


def test_a_failing_migration_is_one_line_with_its_reason(tmp_path: Path) -> None:
    damaged = tmp_path / "socify.db"
    damaged.write_bytes(b"this is not a database at all" * 64)
    failed = _script("scripts.migrate", "--database", str(damaged))
    assert failed.returncode == 2 and failed.stderr.startswith("migration failed and was rolled back:") and "Traceback" not in failed.stderr


def test_source_crud_validation_and_explicit_connector_status(client: FlaskClient, login_as: Callable[[str], None]) -> None:
    login_as("admin")
    assert client.post("/api/sources", json={}).status_code == 422
    assert client.post("/api/sources", json={"name": "x", "type": "unknown"}).status_code == 422
    created = client.post("/api/sources", json={"name": "Sample file", "type": "file", "credential": "temporary-secret"})
    assert created.status_code == 201
    source_id = created.json["id"]
    listed = client.get("/api/sources")
    source = next(item for item in listed.json if item["id"] == source_id)
    assert source["credentials_stored"] is True
    assert "credential_ciphertext" not in source
    assert client.patch(f"/api/sources/{source_id}", json={}).status_code == 422
    updated = client.patch(f"/api/sources/{source_id}", json={"name": "Sample file updated", "credential": None})
    assert updated.status_code == 200
    assert updated.json["credentials_stored"] is False
    tested = client.post(f"/api/sources/{source_id}/test")
    assert tested.status_code == 200
    assert tested.json["status"] == "connected"
    assert client.delete(f"/api/sources/{source_id}").status_code == 204
    resumed = client.patch(f"/api/sources/{source_id}", json={"is_active": True})
    assert resumed.json["is_active"] == 1 and resumed.json["status"] == "not_tested"
    stopped = client.patch(f"/api/sources/{source_id}", json={"is_active": False})
    assert stopped.json["is_active"] == 0 and stopped.json["status"] == "disabled"
    assert client.patch("/api/sources/999999", json={"name": "Missing"}).status_code == 404


def test_auth_profile_session_and_admin_validation(client: FlaskClient, login_as: Callable[[str], None], user_ids: dict[str, int]) -> None:
    assert client.get("/login").status_code == 200
    assert client.get("/register").status_code == 200
    assert client.post("/api/auth/login", json={}).status_code == 401
    assert client.post("/api/auth/register", json={}).status_code == 403
    login_as("admin")
    assert client.get("/api/auth/me").status_code == 200
    assert client.get("/api/auth/sessions").status_code == 200
    assert client.delete("/api/auth/sessions/999999").status_code == 404
    users = client.get("/api/admin/users")
    assert users.status_code == 200
    analyst_id = user_ids["analyst"]
    assert client.patch(f"/api/admin/users/{analyst_id}", json={}).status_code == 422
    assert client.patch(f"/api/admin/users/{analyst_id}", json={"role": "invalid"}).status_code == 422
    assert client.patch("/api/admin/users/999999", json={"is_active": True}).status_code == 404
    assert client.delete("/api/admin/users/999999/mfa").status_code == 422
