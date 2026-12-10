import argparse
import json
import os
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from pathlib import Path
from typing import NoReturn

try:
    import fcntl
except ImportError:  # pragma: no cover - the backup service and its commands run on Linux
    fcntl = None  # type: ignore[assignment]

from socify.backup_crypto import MINIMUM_KEY_LENGTH, encrypt_file
from socify.config import outbox_database_path, secret_setting
from socify.operations import backup_database, same_file, staging_file

LOCK_NAME = ".backup.lock"


class BackupBusyError(RuntimeError):
    """Another backup is writing into the same directory."""


@contextmanager
def backup_lock(directory: Path) -> Iterator[None]:
    """Hold the backup directory for one run, or refuse at once when another run holds it. A scheduled run begins by
    deleting the staging copies killed runs left behind (scripts/backup_scheduler.py); under this lock it never deletes
    the copy of a backup still being written, a manual one (this command, or the scheduler's --once) included."""
    directory.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(directory / LOCK_NAME, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        if fcntl is not None:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise BackupBusyError(f"another backup is running in {directory}; try again when it ends") from error
        yield
    finally:
        os.close(descriptor)


# Every way a backup is refused: a missing source or the other kind of database (ValueError), a copy that fails its
# checks or another backup writing into the same directory (RuntimeError), a file SQLite cannot read, or a destination
# that cannot be written. Each is one line for the operator, not a traceback, and none leaves a file at the destination.
REFUSALS = (ValueError, RuntimeError, sqlite3.Error, OSError)


def _refuse(error: object) -> NoReturn:
    print(f"backup refused: {error}", file=sys.stderr)
    sys.exit(2)


def _encrypted_copy(source: str, destination: Path, kind: str, key: str) -> dict[str, object]:
    """A verified plain copy staged beside the destination under a temporary name, encrypted to the destination, then
    removed: the plain copy never carries the final name, and never outlives the run (a killed run leaves a name the
    scheduler's clean-up recognises, socify.operations.STAGED_COPY)."""
    # Checked before anything is staged. The copy below goes to the temporary file, so backup_database compares the
    # source with that file, and only the encryption writes the destination: without this check
    # `backup.py /data/socify.db --encrypt` (the source defaults to SOCIFY_DATABASE) would replace the live database
    # with its own ciphertext.
    if same_file(source, destination):
        raise ValueError("source must be an existing database distinct from destination")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staged = staging_file(destination)
    try:
        result = backup_database(source, str(staged), kind)
        encrypt_file(staged, destination, key)
        return result
    finally:
        staged.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("destination")
    parser.add_argument("--source", help="the database to copy; by default SOCIFY_DATABASE, or with --outbox the outbox it uses")
    # The outbox database is checked as its own kind (socify.operations.verify_database), as scripts/restore.py does.
    parser.add_argument("--outbox", action="store_true", help="the source is an outbox database (SOCIFY_OUTBOX_DATABASE), not the case database")
    parser.add_argument(
        "--encrypt",
        action="store_true",
        help="write the copy encrypted with SOCIFY_BACKUP_KEY or SOCIFY_BACKUP_KEY_FILE (restore it with scripts/restore.py --decrypt)",
    )
    arguments = parser.parse_args()
    database = os.environ.get("SOCIFY_DATABASE", "socify.db")
    source = arguments.source or (outbox_database_path(database) if arguments.outbox else database)
    kind = "outbox" if arguments.outbox else "case"
    # A key that is missing, too short or in a file that cannot be read is refused in one line, as every other problem.
    try:
        key = ((secret_setting("SOCIFY_BACKUP_KEY") if arguments.encrypt else None) or "").strip()
    except RuntimeError as error:
        _refuse(error)
    if arguments.encrypt and len(key) < MINIMUM_KEY_LENGTH:
        _refuse(f"--encrypt reads the key from SOCIFY_BACKUP_KEY (or the file SOCIFY_BACKUP_KEY_FILE names), at least {MINIMUM_KEY_LENGTH} characters")
    destination = Path(arguments.destination).resolve()
    # Only the scheduler's directory is shared with runs that delete staging copies, so only a copy written there takes
    # the lock (and leaves its lock file).
    scheduled = os.environ.get("SOCIFY_BACKUP_DIR", "").strip()
    lock: AbstractContextManager[None] = backup_lock(destination.parent) if scheduled and same_file(destination.parent, scheduled) else nullcontext()
    try:
        with lock:
            if arguments.encrypt:
                result = {**_encrypted_copy(source, destination, kind, key), "encrypted": True}
            else:
                result = {**backup_database(source, str(destination), kind), "encrypted": False}
    except REFUSALS as error:
        _refuse(error)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
