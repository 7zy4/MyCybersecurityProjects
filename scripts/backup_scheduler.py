"""Scheduled online backups of the SOCify database and its outbox.

Every SOCIFY_BACKUP_INTERVAL_HOURS the scheduler takes an online backup with its integrity check, names it
socify-YYYYMMDDTHHMMSSZ.db (or .db.enc when SOCIFY_BACKUP_KEY is set), does the same for the outbox database
(SOCIFY_OUTBOX_DATABASE, once egress has created it) as outbox-<same stamp>.db, keeps the newest SOCIFY_BACKUP_KEEP
files of each kind, and records each run in backup_runs. It writes a worker heartbeat while it waits and, from a thread
of its own, while a run lasts, so the container health check and /health/metrics can tell when it stops. A failed run
is recorded and retried after 15 minutes, then after an hour, then at the normal interval until one succeeds; it never
stops the scheduler. A run holds the backup directory (scripts/backup.py backup_lock), so a manual backup and a
scheduled one never write there at once. The service needs no credential key and no network.
"""

import argparse
import hashlib
import logging
import os
import re
import sqlite3
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

from scripts.backup import BackupBusyError, backup_lock
from socify.backup_crypto import encrypt_file
from socify.config import BackupSettings, backup_settings
from socify.db import connect_path
from socify.operations import STAGED_COPY, backup_database
from socify.timeutils import iso_now, parse_timestamp, utc_now
from socify.worker_health import Heartbeat, StopRequest

BACKUP_NAME = re.compile(r"socify-\d{8}T\d{6}Z\.db(?:\.enc)?")
# The outbox copy taken in the same run, with the same stamp: the two are restored together (docs/operations.md).
OUTBOX_NAME = re.compile(r"outbox-\d{8}T\d{6}Z\.db(?:\.enc)?")
RUN_HISTORY = 200
# After a failed run: retry after 15 minutes, then after an hour, then at the normal interval (never later than it), so
# a passing fault costs minutes and a lasting one is not hammered.
RETRY_SECONDS = (15 * 60, 60 * 60)
# A scheduled run that finds another backup in the directory tries again after this long.
BUSY_RETRY_SECONDS = 60
# How often the run's own thread beats while a run lasts: well inside the health check's 120 s.
RUN_HEARTBEAT_SECONDS = 30.0
log = logging.getLogger("socify.backup")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def prune_backups(directory: Path, keep: int) -> list[str]:
    """Delete all but the newest `keep` finished backups of each kind (database and outbox, counted apart); other files
    in the directory are never touched."""
    removed: list[Path] = []
    for pattern in (BACKUP_NAME, OUTBOX_NAME):
        finished = sorted((entry for entry in directory.iterdir() if entry.is_file() and pattern.fullmatch(entry.name)), key=lambda entry: entry.name)
        removed += finished[:-keep] if keep > 0 else []
    for entry in removed:
        entry.unlink()
    return [entry.name for entry in removed]


class OutboxBackupFailed(RuntimeError):
    """The database backup finished and the outbox copy did not. The finished backup is kept (``details``) and the run is
    recorded as failed, naming the outbox."""

    def __init__(self, details: dict[str, object], cause: BaseException):
        super().__init__("outbox backup failed")
        self.details = details
        self.cause = cause


def _copy(source: str, directory: Path, name: str, key: str | None, kind: str = "case") -> tuple[Path, dict[str, object]]:
    """One verified online backup of ``source`` as ``name`` (encrypted when a key is configured), staged under a
    temporary name so an unfinished copy never carries the final one."""
    staged = directory / f".{name}.partial"
    try:
        verification = backup_database(source, str(staged), kind)
        if key:
            target = directory / f"{name}.enc"
            encrypt_file(staged, target, key)
        else:
            target = directory / name
            staged.replace(target)
    finally:
        staged.unlink(missing_ok=True)
    return target, verification


def run_backup(database: str, directory: Path, keep: int, key: str | None, outbox: str | None = None) -> dict[str, object]:
    """Take one verified backup, and of the outbox when its file exists, encrypt them when a key is configured, and
    apply retention. No outbox file (outbound delivery never turned on) is skipped, not a failure."""
    with backup_lock(directory):
        # A run that was killed mid-way, this scheduler's or a backup command's (scripts/backup.py, plain or --encrypt),
        # leaves its unencrypted staging copy; never let it outlive the next run. Under the lock no other run is
        # writing one now.
        for leftover in directory.iterdir():
            if leftover.is_file() and STAGED_COPY.fullmatch(leftover.name):
                leftover.unlink(missing_ok=True)
        stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
        target, verification = _copy(database, directory, f"socify-{stamp}.db", key)
        outbox_file = None
        if outbox and Path(outbox).is_file():
            try:
                outbox_file = _copy(outbox, directory, f"outbox-{stamp}.db", key, "outbox")[0].name
            except (OSError, sqlite3.Error, RuntimeError, ValueError) as error:
                details = _details(target, key, verification, prune_backups(directory, keep))
                raise OutboxBackupFailed(details, error) from error
        return {**_details(target, key, verification, prune_backups(directory, keep)), "outbox_file": outbox_file}


def _details(target: Path, key: str | None, verification: dict[str, object], removed: list[str]) -> dict[str, object]:
    return {
        "file_name": target.name,
        "size": target.stat().st_size,
        "sha256": _sha256(target),
        "encrypted": bool(key),
        "integrity": verification["integrity"],
        "removed": removed,
    }


def record_run(connection: sqlite3.Connection, started_at: str, status: str, details: dict[str, object] | None = None, error: str | None = None) -> None:
    details = details or {}
    connection.execute(
        "INSERT INTO backup_runs (started_at, finished_at, status, file_name, size_bytes, sha256, encrypted, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (started_at, iso_now(), status, details.get("file_name"), details.get("size"), details.get("sha256"), 1 if details.get("encrypted") else 0, error),
    )
    connection.execute("DELETE FROM backup_runs WHERE id NOT IN (SELECT id FROM backup_runs ORDER BY id DESC LIMIT ?)", (RUN_HISTORY,))


def last_success(connection: sqlite3.Connection) -> str | None:
    row = connection.execute("SELECT MAX(finished_at) FROM backup_runs WHERE status = 'succeeded'").fetchone()
    return row[0] if row and row[0] else None


def run_once(connection: sqlite3.Connection, settings: BackupSettings) -> bool:
    """One scheduled run; the outcome is recorded either way and a failure is reported by type, never raised. Another
    backup holding the directory (BackupBusyError) is raised: nothing ran, so nothing is recorded."""
    started = iso_now()
    try:
        details = run_backup(settings.database, Path(settings.directory), settings.keep, settings.key, settings.outbox)
    except BackupBusyError:
        raise
    except OutboxBackupFailed as failure:
        # The database backup is finished and kept; the run is failed so the missing outbox copy is seen and retried.
        log.error("backup_failed part=outbox error_type=%s file=%s", type(failure.cause).__name__, failure.details["file_name"])
        record_run(connection, started, "failed", failure.details, error="outbox: " + type(failure.cause).__name__)
        return False
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as error:
        log.error("backup_failed error_type=%s", type(error).__name__)
        record_run(connection, started, "failed", error=type(error).__name__)
        return False
    record_run(connection, started, "succeeded", details)
    log.info("backup_succeeded file=%s outbox=%s size=%s removed=%s", details["file_name"], details["outbox_file"], details["size"], details["removed"])
    return True


def seconds_until_due(connection: sqlite3.Connection, interval_hours: float) -> float:
    latest = last_success(connection)
    if latest is None:
        return 0.0
    return max((parse_timestamp(latest) + timedelta(hours=interval_hours) - utc_now()).total_seconds(), 0.0)


def retry_seconds(failures: int, interval_hours: float) -> float:
    """How long to wait after the given number of failed runs in a row before trying again."""
    interval = interval_hours * 3600
    return min(RETRY_SECONDS[failures - 1], interval) if failures <= len(RETRY_SECONDS) else interval


@contextmanager
def beating(database: str, heartbeat: Heartbeat, every: float = RUN_HEARTBEAT_SECONDS) -> Iterator[None]:
    """Beat `active` from a thread with its own connection while a run lasts: copying, checking and encrypting a large
    database takes longer than the health check allows between beats."""
    done = threading.Event()

    def beat() -> None:
        connection = connect_path(database)
        try:
            while not done.wait(every):
                heartbeat.beat(connection, "active", force=True)
        except sqlite3.Error as error:
            # The run itself reports a database it cannot use; this thread only stops beating.
            log.warning("backup_heartbeat_stopped error_type=%s", type(error).__name__)
        finally:
            connection.close()

    thread = threading.Thread(target=beat, name="backup-heartbeat", daemon=True)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join()


def serve(settings: BackupSettings, once: bool = False, sleep=time.sleep, stop: StopRequest | None = None) -> None:
    """Take a backup whenever one is due until stopped; a stop request ends the loop after the backup in hand, never
    in the middle of one (socify.worker_health.StopRequest)."""
    stop = stop or StopRequest()
    connection = connect_path(settings.database)
    heartbeat = Heartbeat("backup")
    failures = 0
    try:
        heartbeat.beat(connection, "ready", force=True)
        while not stop():
            if seconds_until_due(connection, settings.interval_hours) <= 0:
                heartbeat.beat(connection, "active", force=True)
                try:
                    with beating(settings.database, heartbeat, RUN_HEARTBEAT_SECONDS):
                        succeeded = run_once(connection, settings)
                except BackupBusyError as busy:
                    # A manual backup is writing into the directory: nothing ran; try again shortly.
                    log.warning("backup_skipped reason=%s", busy)
                    heartbeat.beat(connection, "idle", force=True)
                    if once:
                        return
                    stop.wait(BUSY_RETRY_SECONDS, sleep)
                    continue
                heartbeat.beat(connection, "idle" if succeeded else "failed", force=True)
                if once:
                    return
                if not succeeded:
                    failures += 1
                    deadline = time.monotonic() + retry_seconds(failures, settings.interval_hours)
                    while time.monotonic() < deadline and not stop():
                        heartbeat.beat(connection, "failed")
                        stop.wait(min(30.0, max(deadline - time.monotonic(), 0.0)), sleep)
                    continue
                failures = 0
            heartbeat.beat(connection, "idle")
            stop.wait(min(30.0, max(seconds_until_due(connection, settings.interval_hours), 1.0)), sleep)
        heartbeat.beat(connection, "stopped", force=True)
    finally:
        connection.close()


def warn_if_unencrypted(settings: BackupSettings) -> bool:
    """Log a warning when a production deployment backs up without SOCIFY_BACKUP_KEY; True when it did. The service keeps
    running either way: a deployment that never set the key must not lose its backups on an upgrade."""
    if settings.key is not None or os.environ.get("SOCIFY_ENV", "development").strip().lower() != "production":
        return False
    log.warning("backup_unencrypted: SOCIFY_BACKUP_KEY is not set, so the case database and outbox copies are written as plain files")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Run scheduled SOCify database backups.")
    parser.add_argument("--once", action="store_true", help="take one backup now and exit")
    arguments = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = backup_settings()
    # Opening a database that is not there creates an empty one (socify.db.connect_path): the run would then fail on
    # its missing tables and leave a stray file that later commands could take for the application's database.
    if not Path(settings.database).is_file():
        print(f"backup refused: no database at {settings.database}; set SOCIFY_DATABASE to the application's database", file=sys.stderr)
        raise SystemExit(2)
    warn_if_unencrypted(settings)
    if arguments.once:
        connection = connect_path(settings.database)
        try:
            raise SystemExit(0 if run_once(connection, settings) else 1)
        except BackupBusyError as busy:
            print(f"backup refused: {busy}", file=sys.stderr)
            raise SystemExit(2) from busy
        finally:
            connection.close()
    serve(settings, stop=StopRequest().install())


if __name__ == "__main__":
    main()
