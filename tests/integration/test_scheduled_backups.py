"""The backup scheduler takes verified backups, encrypts them when configured, keeps N files and survives failures."""

import dataclasses
import json
import os
import sqlite3
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from scripts import backup, backup_scheduler
from socify.config import BackupSettings, backup_settings
from socify.db import connect_path
from socify.timeutils import utc_now

KEY = "b" * 40
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def settings(app, tmp_path):
    return BackupSettings(database=app.config["DATABASE"], directory=str(tmp_path / "backups"), interval_hours=24.0, keep=3, key=None)


@pytest.fixture
def connection(settings):
    opened = connect_path(settings.database)
    yield opened
    opened.close()


def _files(settings):
    # The lock file the runs share (scripts/backup.py backup_lock) is not a backup.
    return sorted(entry.name for entry in Path(settings.directory).iterdir() if entry.name != backup.LOCK_NAME)


def test_a_run_writes_a_verified_named_backup_and_records_it(settings, connection):
    assert backup_scheduler.run_once(connection, settings)
    names = _files(settings)
    assert len(names) == 1 and backup_scheduler.BACKUP_NAME.fullmatch(names[0]) and names[0].endswith(".db")
    restored = sqlite3.connect(Path(settings.directory) / names[0])
    assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert restored.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0
    restored.close()
    run = connection.execute("SELECT status, file_name, size_bytes, sha256, encrypted, error FROM backup_runs").fetchone()
    assert run["status"] == "succeeded" and run["file_name"] == names[0] and run["size_bytes"] > 0 and len(run["sha256"]) == 64
    assert run["encrypted"] == 0 and run["error"] is None


def test_an_encrypted_backup_restores_with_the_backup_key_only(settings, connection, tmp_path, monkeypatch):
    encrypted = dataclasses.replace(settings, key=KEY)
    assert backup_scheduler.run_once(connection, encrypted)
    [name] = _files(settings)
    assert name.endswith(".db.enc") and not (Path(settings.directory) / name).read_bytes().startswith(b"SQLite format 3")
    destination = tmp_path / "restored" / "socify.db"
    command = [sys.executable, "-m", "scripts.restore", str(Path(settings.directory) / name), str(destination), "--confirm", "RESTORE", "--decrypt"]
    # The restore command line is fixed here and runs this repository's own script.
    refused = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, env={**os.environ, "SOCIFY_BACKUP_KEY": "w" * 40}, check=False)  # noqa: S603
    # The wrong key is one clean refusal line, not a traceback.
    assert refused.returncode == 2 and not destination.exists()
    assert refused.stderr.startswith("restore refused: ") and "Traceback" not in refused.stderr
    restored = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, env={**os.environ, "SOCIFY_BACKUP_KEY": KEY}, check=False)  # noqa: S603
    assert restored.returncode == 0, restored.stderr
    assert json.loads(restored.stdout)["integrity"] == "ok"
    check = sqlite3.connect(destination)
    assert check.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0
    check.close()
    assert sorted(entry.name for entry in destination.parent.iterdir()) == ["socify.db"]


def test_a_restore_that_fails_verification_is_refused_in_one_line(monkeypatch, capsys, tmp_path):
    from scripts import restore

    def failed_verification(*_arguments):
        raise RuntimeError("restored database verification failed")

    monkeypatch.setattr(restore, "restore_database", failed_verification)
    monkeypatch.setattr(sys, "argv", ["restore", str(tmp_path / "socify-20260101T000000Z.db"), str(tmp_path / "socify.db"), "--confirm", "RESTORE"])
    with pytest.raises(SystemExit) as stopped:
        restore.main()
    assert stopped.value.code == 2
    assert capsys.readouterr().err == "restore refused: restored database verification failed\n"


def test_retention_keeps_the_newest_backups_and_leaves_other_files(settings, connection):
    directory = Path(settings.directory)
    directory.mkdir(parents=True)
    for day in range(1, 6):
        (directory / f"socify-202601{day:02d}T000000Z.db").write_bytes(b"old")
    (directory / "operator-notes.txt").write_text("keep me", encoding="utf-8")
    assert backup_scheduler.run_once(connection, settings)
    names = _files(settings)
    assert "operator-notes.txt" in names
    kept = [name for name in names if name.startswith("socify-")]
    assert len(kept) == 3 and "socify-20260105T000000Z.db" in kept and "socify-20260101T000000Z.db" not in kept


def test_a_failed_run_is_recorded_and_the_scheduler_carries_on(settings, connection, monkeypatch):
    broken = dataclasses.replace(settings, database=str(Path(settings.directory) / "missing.db"))
    assert backup_scheduler.run_once(connection, broken) is False
    failed = connection.execute("SELECT status, error, file_name FROM backup_runs").fetchone()
    assert failed["status"] == "failed" and failed["error"] == "ValueError" and failed["file_name"] is None
    assert not list(Path(settings.directory).glob(".*partial"))
    assert backup_scheduler.run_once(connection, settings)


def test_the_schedule_waits_for_the_interval_after_a_success(settings, connection):
    assert backup_scheduler.seconds_until_due(connection, 24) == 0
    backup_scheduler.run_once(connection, settings)
    assert 23 * 3600 < backup_scheduler.seconds_until_due(connection, 24) <= 24 * 3600
    stale = (utc_now() - timedelta(hours=25)).isoformat().replace("+00:00", "Z")
    connection.execute("UPDATE backup_runs SET finished_at = ?", (stale,))
    assert backup_scheduler.seconds_until_due(connection, 24) == 0


def test_serve_beats_and_runs_once(settings, connection):
    backup_scheduler.serve(settings, once=True, sleep=lambda _seconds: None)
    beat = connection.execute("SELECT state FROM worker_heartbeats WHERE name = 'backup'").fetchone()
    assert beat["state"] == "idle" and len(_files(settings)) == 1


def test_metrics_report_the_age_of_the_last_successful_backup(app, client, settings, connection):
    app.config.update(METRICS_TOKEN="m" * 32)
    headers = {"Authorization": "Bearer " + "m" * 32}
    assert "socify_backup_last_success_age_seconds" not in client.get("/health/metrics", headers=headers).get_data(as_text=True)
    backup_scheduler.run_once(connection, settings)
    metrics = client.get("/health/metrics", headers=headers).get_data(as_text=True)
    line = next(line for line in metrics.splitlines() if line.startswith("socify_backup_last_success_age_seconds "))
    assert float(line.split()[1]) < 60
    # Whether the latest successful backup is encrypted: a plain file now, an encrypted one after a run with the key.
    assert "socify_backup_last_success_encrypted 0" in metrics.splitlines()
    backup_scheduler.run_once(connection, dataclasses.replace(settings, key=KEY))
    assert "socify_backup_last_success_encrypted 1" in client.get("/health/metrics", headers=headers).get_data(as_text=True).splitlines()


def test_production_without_a_backup_key_warns_at_start_and_still_backs_up(settings, connection, monkeypatch, caplog):
    monkeypatch.setenv("SOCIFY_ENV", "production")
    with caplog.at_level("WARNING", logger="socify.backup"):
        assert backup_scheduler.warn_if_unencrypted(settings) is True
    assert any("SOCIFY_BACKUP_KEY is not set" in record.getMessage() for record in caplog.records)
    assert backup_scheduler.run_once(connection, settings)
    # With the key, or outside production, nothing is said.
    caplog.clear()
    assert backup_scheduler.warn_if_unencrypted(dataclasses.replace(settings, key=KEY)) is False
    monkeypatch.setenv("SOCIFY_ENV", "development")
    assert backup_scheduler.warn_if_unencrypted(settings) is False
    assert not caplog.records


def test_the_example_environment_names_the_backup_key_empty():
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    assert "SOCIFY_BACKUP_KEY=" in lines
    comment = " ".join(lines[: lines.index("SOCIFY_BACKUP_KEY=")][-4:])
    assert "32 characters" in comment and "SOCIFY_CREDENTIAL_KEY" in comment


@pytest.mark.parametrize(
    ("variables", "message"),
    [
        ({"SOCIFY_BACKUP_INTERVAL_HOURS": "0"}, "SOCIFY_BACKUP_INTERVAL_HOURS"),
        ({"SOCIFY_BACKUP_INTERVAL_HOURS": "800"}, "SOCIFY_BACKUP_INTERVAL_HOURS"),
        # Whole hours in ASCII digits only, as every numeric setting is read.
        ({"SOCIFY_BACKUP_INTERVAL_HOURS": "1.5"}, "SOCIFY_BACKUP_INTERVAL_HOURS must be a whole number"),
        ({"SOCIFY_BACKUP_INTERVAL_HOURS": "1e1"}, "SOCIFY_BACKUP_INTERVAL_HOURS must be a whole number"),
        ({"SOCIFY_BACKUP_INTERVAL_HOURS": "٢٤"}, "SOCIFY_BACKUP_INTERVAL_HOURS must be a whole number"),
        ({"SOCIFY_BACKUP_KEEP": "0"}, "SOCIFY_BACKUP_KEEP"),
        ({"SOCIFY_BACKUP_KEY": "short"}, "SOCIFY_BACKUP_KEY"),
    ],
)
def test_backup_settings_are_validated(monkeypatch, variables, message):
    monkeypatch.setenv("SOCIFY_DATABASE", "/data/socify.db")
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError, match=message):
        backup_settings()


def test_backup_settings_defaults(monkeypatch):
    for name in ("SOCIFY_BACKUP_INTERVAL_HOURS", "SOCIFY_BACKUP_KEEP", "SOCIFY_BACKUP_KEY", "SOCIFY_BACKUP_DIR", "SOCIFY_OUTBOX_DATABASE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SOCIFY_DATABASE", "/data/socify.db")
    # Without the variable the outbox is the one the application writes: outbox.db next to the case database.
    assert backup_settings() == BackupSettings(
        database="/data/socify.db", directory="/backups", interval_hours=24.0, keep=14, key=None, outbox=str(Path("/data/socify.db").with_name("outbox.db"))
    )
    monkeypatch.setenv("SOCIFY_OUTBOX_DATABASE", "/outbox/outbox.db")
    assert backup_settings().outbox == "/outbox/outbox.db"
    # An empty value means the default, as for every other setting (outside Compose nothing turns it into 24).
    monkeypatch.setenv("SOCIFY_BACKUP_INTERVAL_HOURS", "")
    assert backup_settings().interval_hours == 24.0
    monkeypatch.setenv("SOCIFY_BACKUP_INTERVAL_HOURS", " 6 ")
    assert backup_settings().interval_hours == 6.0


def test_without_the_outbox_variable_the_backup_takes_the_outbox_beside_the_database(tmp_path, monkeypatch):
    from socify.outbox import connect_outbox

    database = tmp_path / "socify.db"
    with sqlite3.connect(database) as created:
        created.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT)")
    created.close()
    connect_outbox(str(tmp_path / "outbox.db")).close()
    monkeypatch.delenv("SOCIFY_OUTBOX_DATABASE", raising=False)
    monkeypatch.setenv("SOCIFY_DATABASE", str(database))
    monkeypatch.setenv("SOCIFY_BACKUP_DIR", str(tmp_path / "backups"))
    configured = backup_settings()
    details = backup_scheduler.run_backup(configured.database, Path(configured.directory), configured.keep, configured.key, configured.outbox)
    assert details["outbox_file"] and backup_scheduler.OUTBOX_NAME.fullmatch(str(details["outbox_file"]))


def test_a_staging_copy_left_by_a_killed_run_is_removed(settings, connection):
    directory = Path(settings.directory)
    directory.mkdir(parents=True)
    for name in (".socify-20260101T000000Z.db.partial", ".socify-20260101T000000Z.db.partial-wal", "socify-20260101T000000Z.db.enc.partial"):
        (directory / name).write_bytes(b"plaintext left behind")
    assert backup_scheduler.run_once(connection, settings)
    assert not [entry.name for entry in directory.iterdir() if "partial" in entry.name]


def test_staging_copies_left_by_killed_backup_commands_are_removed_and_other_files_kept(settings, connection):
    directory = Path(settings.directory)
    directory.mkdir(parents=True)
    leftovers = (
        # scripts/backup.py --encrypt: the plain copy staged before it is encrypted, and the copy staged inside it.
        ".manual.db.enc.k3j_x9a.partial",
        "..manual.db.enc.k3j_x9a.partial.q8w2e1r.partial",
        "..manual.db.enc.k3j_x9a.partial.q8w2e1r.partial-wal",
        # scripts/backup.py without --encrypt, and the unhidden name earlier releases staged a plain copy under.
        ".before-restore-socify.db.zz81mq0.partial",
        "socify-manual.db.zz81mq0.partial",
    )
    kept = ("operator-notes.txt", "before-restore-socify.db", "before-restore-socify.db.enc", "notes.partial.txt")
    for name in (*leftovers, *kept):
        (directory / name).write_bytes(b"plaintext left behind")
    assert backup_scheduler.run_once(connection, settings)
    names = set(_files(settings))
    assert not names & set(leftovers) and set(kept) <= names


def test_restore_reads_the_key_without_surrounding_spaces_and_refuses_a_full_disk_in_one_line(settings, connection, tmp_path, monkeypatch, capsys):
    from scripts import restore

    assert backup_scheduler.run_once(connection, dataclasses.replace(settings, key=KEY))
    [name] = _files(settings)
    destination = tmp_path / "restored" / "socify.db"
    command = [sys.executable, "-m", "scripts.restore", str(Path(settings.directory) / name), str(destination), "--confirm", "RESTORE", "--decrypt"]
    # A key file or variable written with a line end opens the backup, as scripts/backup.py writes with the key stripped.
    # The restore command line is fixed here and runs this repository's own script.
    padded = {**os.environ, "SOCIFY_BACKUP_KEY": f"  {KEY}\n"}
    restored = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, env=padded, check=False)  # noqa: S603
    assert restored.returncode == 0, restored.stderr

    def no_room(*_arguments):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(restore, "decrypt_file", no_room)
    monkeypatch.setenv("SOCIFY_BACKUP_KEY", KEY)
    monkeypatch.setattr(
        sys, "argv", ["restore", str(Path(settings.directory) / name), str(tmp_path / "again" / "socify.db"), "--confirm", "RESTORE", "--decrypt"]
    )
    with pytest.raises(SystemExit) as stopped:
        restore.main()
    assert stopped.value.code == 2
    assert capsys.readouterr().err == "restore refused: [Errno 28] No space left on device\n"
    assert not (tmp_path / "again" / "socify.db").exists()


@pytest.fixture
def with_outbox(settings, tmp_path):
    from socify.outbox import connect_outbox

    path = tmp_path / "outbox" / "outbox.db"
    outbox = connect_outbox(str(path))
    outbox.execute(
        "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, created_at, updated_at) "
        "VALUES (1, 'webhook', 'ops', '{}', 'pending', 'x', 'x', 'x')"
    )
    outbox.close()
    return dataclasses.replace(settings, outbox=str(path))


def test_a_run_also_copies_the_outbox_with_the_same_stamp(with_outbox, connection):
    assert backup_scheduler.run_once(connection, with_outbox)
    outbox, database = _files(with_outbox)
    assert backup_scheduler.OUTBOX_NAME.fullmatch(outbox) and backup_scheduler.BACKUP_NAME.fullmatch(database)
    assert outbox.removeprefix("outbox-") == database.removeprefix("socify-")
    copied = sqlite3.connect(Path(with_outbox.directory) / outbox)
    assert copied.execute("SELECT target FROM outbox_messages").fetchone()[0] == "ops"
    copied.close()
    assert connection.execute("SELECT status, file_name FROM backup_runs").fetchone()[:] == ("succeeded", database)


def test_an_encrypted_run_encrypts_the_outbox_copy_too(with_outbox, connection):
    assert backup_scheduler.run_once(connection, dataclasses.replace(with_outbox, key=KEY))
    names = _files(with_outbox)
    assert len(names) == 2 and all(name.endswith(".db.enc") for name in names)
    assert not any((Path(with_outbox.directory) / name).read_bytes().startswith(b"SQLite format 3") for name in names)


def test_a_missing_outbox_is_skipped_not_failed(settings, connection, tmp_path):
    absent = dataclasses.replace(settings, outbox=str(tmp_path / "never-created" / "outbox.db"))
    assert backup_scheduler.run_once(connection, absent)
    [name] = _files(settings)
    assert name.startswith("socify-") and connection.execute("SELECT status FROM backup_runs").fetchone()[0] == "succeeded"


def test_retention_counts_each_kind_apart(with_outbox, connection):
    directory = Path(with_outbox.directory)
    directory.mkdir(parents=True)
    # Many old outbox copies must not push the database backups out, nor the other way round.
    for day in range(1, 8):
        (directory / f"outbox-202601{day:02d}T000000Z.db").write_bytes(b"old")
    (directory / "socify-20260101T000000Z.db").write_bytes(b"old")
    (directory / "outbox-notes.txt").write_text("keep me", encoding="utf-8")
    assert backup_scheduler.run_once(connection, with_outbox)
    names = _files(with_outbox)
    databases = [name for name in names if backup_scheduler.BACKUP_NAME.fullmatch(name)]
    outboxes = [name for name in names if backup_scheduler.OUTBOX_NAME.fullmatch(name)]
    assert len(databases) == 2 and "socify-20260101T000000Z.db" in databases
    assert len(outboxes) == 3 and "outbox-20260107T000000Z.db" in outboxes and "outbox-20260105T000000Z.db" not in outboxes
    assert "outbox-notes.txt" in names


def test_a_failed_outbox_copy_keeps_the_database_backup_and_fails_the_run_naming_the_outbox(with_outbox, connection, monkeypatch):
    original = backup_scheduler.backup_database

    def outbox_breaks(source, destination, kind="case"):
        if Path(source).name == "outbox.db":
            raise sqlite3.DatabaseError("file is not a database")
        return original(source, destination, kind)

    monkeypatch.setattr(backup_scheduler, "backup_database", outbox_breaks)
    assert backup_scheduler.run_once(connection, with_outbox) is False
    [name] = _files(with_outbox)
    assert backup_scheduler.BACKUP_NAME.fullmatch(name)
    run = connection.execute("SELECT status, file_name, sha256, error FROM backup_runs").fetchone()
    assert run["status"] == "failed" and run["file_name"] == name and len(run["sha256"]) == 64 and run["error"] == "outbox: DatabaseError"
    assert not list(Path(with_outbox.directory).glob(".*partial*"))


@pytest.mark.parametrize(
    ("failures", "interval", "expected"), [(1, 24.0, 900), (2, 24.0, 3600), (3, 24.0, 86400), (9, 24.0, 86400), (1, 1.0, 900), (2, 1.0, 3600), (3, 1.0, 3600)]
)
def test_a_failed_run_is_retried_after_15_minutes_then_an_hour_then_the_interval(failures, interval, expected):
    assert backup_scheduler.retry_seconds(failures, interval) == expected


def test_the_scheduler_backs_off_after_failures_and_starts_again_after_a_success(settings, connection, monkeypatch):
    clock = [0.0]
    attempts: list[float] = []
    outcomes = iter([False, False, False, True, False])
    stop = backup_scheduler.StopRequest()

    def run_once(_connection, _settings):
        attempts.append(clock[0])
        outcome = next(outcomes, None)
        if outcome is None:
            stop.requested = True
            return True
        return outcome

    def sleep(seconds):
        clock[0] += seconds

    monkeypatch.setattr(backup_scheduler, "run_once", run_once)
    monkeypatch.setattr(backup_scheduler.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(backup_scheduler, "seconds_until_due", lambda *_: 0.0)
    backup_scheduler.serve(settings, sleep=sleep, stop=stop)
    gaps = [round(later - earlier) for earlier, later in zip(attempts, attempts[1:], strict=False)]
    # Three failures: 15 minutes, an hour, then the interval. The success waits until the next run is due (made due at
    # once here, so the shortest wait, a second), and the failure after it waits 15 minutes again.
    assert gaps == [900, 3600, 86400, 1, 900]
    assert connection.execute("SELECT state FROM worker_heartbeats WHERE name = 'backup'").fetchone()["state"] == "stopped"


def test_a_long_run_keeps_beating_from_its_own_thread(settings, connection, monkeypatch):
    seen: list[tuple[str, str]] = []

    def slow_run(own, _settings):
        import time as clock

        for _ in range(3):
            clock.sleep(0.25)
            row = own.execute("SELECT state, last_beat_at FROM worker_heartbeats WHERE name = 'backup'").fetchone()
            seen.append((row["state"], row["last_beat_at"]))
        return True

    monkeypatch.setattr(backup_scheduler, "RUN_HEARTBEAT_SECONDS", 0.05)
    monkeypatch.setattr(backup_scheduler, "run_once", slow_run)
    backup_scheduler.serve(settings, once=True, sleep=lambda _seconds: None)
    # Every look during the run finds the state active and a newer beat than the one before.
    assert [state for state, _ in seen] == ["active"] * 3
    assert len({beat for _, beat in seen}) == 3
    assert connection.execute("SELECT state FROM worker_heartbeats WHERE name = 'backup'").fetchone()["state"] == "idle"


def test_a_run_never_starts_while_another_backup_holds_the_directory(settings, connection, capsys, monkeypatch):
    directory = Path(settings.directory)
    with backup.backup_lock(directory):
        (directory / ".manual.db.abc123.partial").write_bytes(b"a manual backup still being written")
        with pytest.raises(backup.BackupBusyError, match="another backup is running"):
            backup_scheduler.run_once(connection, settings)
        # The manual copy in progress is not deleted, nothing is written and nothing is recorded.
        assert _files(settings) == [".manual.db.abc123.partial"]
        assert connection.execute("SELECT COUNT(*) FROM backup_runs").fetchone()[0] == 0
        # The documented "backup now" command says so in one line.
        for name, value in {"SOCIFY_DATABASE": settings.database, "SOCIFY_BACKUP_DIR": settings.directory, "SOCIFY_ENV": "development"}.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(sys, "argv", ["backup_scheduler", "--once"])
        with pytest.raises(SystemExit) as stopped:
            backup_scheduler.main()
        assert stopped.value.code == 2 and capsys.readouterr().err.startswith("backup refused: another backup is running in ")
        # A manual copy into the same directory is refused the same way, by a separate process.
        refused = subprocess.run(  # noqa: S603 - a fixed command running this repository's own script
            [sys.executable, "-m", "scripts.backup", str(directory / "manual.db")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "SOCIFY_DATABASE": settings.database, "SOCIFY_BACKUP_DIR": settings.directory},
        )
        assert refused.returncode == 2 and refused.stderr.startswith("backup refused: another backup is running in "), refused.stderr
    assert backup_scheduler.run_once(connection, settings)


@pytest.mark.parametrize("arguments", [["--once"], []])
def test_the_scheduler_refuses_a_database_that_is_not_there_and_creates_none(tmp_path, monkeypatch, capsys, arguments):
    missing = tmp_path / "data" / "socify.db"
    for name, value in {"SOCIFY_DATABASE": str(missing), "SOCIFY_BACKUP_DIR": str(tmp_path / "backups"), "SOCIFY_ENV": "development"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sys, "argv", ["backup_scheduler", *arguments])
    # The service as well as the "backup now" command: neither reaches the loop or the run.
    monkeypatch.setattr(backup_scheduler, "serve", lambda *_args, **_kwargs: pytest.fail("the service started"))
    with pytest.raises(SystemExit) as stopped:
        backup_scheduler.main()
    assert stopped.value.code == 2
    assert capsys.readouterr().err == f"backup refused: no database at {missing}; set SOCIFY_DATABASE to the application's database\n"
    assert not missing.exists() and not missing.parent.exists()


def test_a_scheduled_run_that_finds_the_directory_busy_tries_again_shortly(settings, connection, monkeypatch, caplog):
    waits: list[float] = []
    stop = backup_scheduler.StopRequest()

    def busy(_connection, _settings):
        raise backup.BackupBusyError("another backup is running in /backups; try again when it ends")

    def wait(seconds, _sleep):
        waits.append(seconds)
        stop.requested = True

    monkeypatch.setattr(backup_scheduler, "run_once", busy)
    monkeypatch.setattr(stop, "wait", wait)
    backup_scheduler.serve(settings, stop=stop)
    assert waits == [backup_scheduler.BUSY_RETRY_SECONDS] and "backup_skipped" in caplog.text
