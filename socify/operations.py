import os
import re
import shutil
import sqlite3
import tempfile
from pathlib import Path

from .db import connect_path, connect_readonly
from .outbox import fail_unsent_containment
from .schema import ensure_schema

# The files SQLite keeps beside a database. A -wal left from an earlier file is replayed into whatever database next
# opens under that name, so a restored file must never meet one.
SIDECARS = ("-wal", "-shm", "-journal")

# Every copy being written, by the backup command or the scheduler, plain or before it is encrypted, is staged beside
# its destination as a hidden file named after it and ending in ".partial" (staging_file). A run killed mid-way then
# leaves only names the scheduler's clean-up recognises in the backup directory (scripts/backup_scheduler.py): a
# hidden name with ".partial" in it (SQLite's sidecars included), or the unhidden names earlier releases staged under.
STAGED_COPY = re.compile(r"(?:\..+|(?:socify|outbox)-.+)\.partial(?:-wal|-shm|-journal)?")


def staging_file(destination: Path) -> Path:
    """A new empty file beside ``destination`` for a copy being written (0600, mkstemp's mode); see STAGED_COPY."""
    descriptor, name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".partial", dir=destination.parent)
    os.close(descriptor)
    return Path(name)


def same_file(first: str | Path, second: str | Path) -> bool:
    """Whether two paths name one file: the same path once resolved (symbolic links followed) or two names of one file
    (a hard link). A copy written over its own source would destroy it."""
    one, other = Path(first).resolve(), Path(second).resolve()
    if one == other:
        return True
    try:
        return one.exists() and other.exists() and os.path.samefile(one, other)
    except OSError:
        return False


# What a file must be to be backed up or restored as each kind: the case database carries schema_meta, the outbox
# database (socify.outbox) carries outbox_messages and no schema_meta. Both pass the same integrity checks, so without
# this an outbox copy restored over the case database (or the other way round) would succeed.
DATABASE_KINDS = ("case", "outbox")


def _database_kind(connection: sqlite3.Connection) -> str | None:
    tables = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if "schema_meta" in tables:
        return "case"
    if "outbox_messages" in tables:
        return "outbox"
    return None


def verify_database(path: str, kind: str = "case") -> dict[str, object]:
    """Check a database file and that it is the ``kind`` expected; raises ValueError for the other kind (or neither)."""
    if kind not in DATABASE_KINDS:
        raise ValueError("unknown database kind")
    connection = connect_readonly(path)
    try:
        found = _database_kind(connection)
        if found != kind:
            expected = "the case database (it has a schema_meta table)" if kind == "case" else "an outbox database (it has an outbox_messages table)"
            actual = {"case": "the case database", "outbox": "an outbox database"}.get(found or "", "neither the case database nor an outbox database")
            hint = " (pass --outbox to restore an outbox copy)" if found == "outbox" else ""
            raise ValueError(f"expected {expected}, but the file is {actual}{hint}")
        integrity = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
        foreign_keys = list(connection.execute("PRAGMA foreign_key_check").fetchall())
        version = connection.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone() if kind == "case" else None
        return {
            "kind": kind,
            "integrity": integrity,
            "foreign_key_violations": len(foreign_keys),
            "schema_version": version["value"] if version else None,
            "migration_version": int(connection.execute("PRAGMA user_version").fetchone()[0]),
        }
    finally:
        connection.close()


def backup_database(source: str, destination: str, kind: str = "case") -> dict[str, object]:
    """Copy ``source`` online to ``destination`` and verify the copy is a sound database of ``kind``. The copy is written
    under a temporary name beside the destination and takes the destination's name only once verified, so a refused
    copy (the other kind of database, or a damaged one) leaves no file behind, and a file already there is replaced
    only by a good one. The temporary name is a hidden one made from the destination's (staging_file), so a run killed
    mid-copy into the backup directory leaves a file the scheduler's clean-up recognises (scripts/backup_scheduler.py)."""
    source_path = Path(source).resolve()
    destination_path = Path(destination).resolve()
    if not source_path.is_file() or same_file(source_path, destination_path):
        raise ValueError("source must be an existing database distinct from destination")
    if kind not in DATABASE_KINDS:
        raise ValueError("unknown database kind")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    # A backup holds every team's data: the file is its owner's alone (0600, mkstemp's mode) before a page is written.
    staged = staging_file(destination_path)
    try:
        os.chmod(staged, 0o600)
        source_connection = connect_readonly(str(source_path))
        destination_connection = sqlite3.connect(str(staged))
        try:
            source_connection.backup(destination_connection)
            # A backup is one self-contained file: the copy leaves WAL mode, so no -wal or -shm file is needed beside it.
            destination_connection.execute("PRAGMA journal_mode = DELETE")
        finally:
            destination_connection.close()
            source_connection.close()
        result = verify_database(str(staged), kind)
        if result["integrity"] != "ok" or result["foreign_key_violations"]:
            raise RuntimeError("backup verification failed")
        os.replace(staged, destination_path)
        return result
    finally:
        for leftover in (staged, *_sidecars(staged)):
            leftover.unlink(missing_ok=True)


def _sidecars(path: Path) -> list[Path]:
    return [path.with_name(path.name + suffix) for suffix in SIDECARS]


def _retire_destination(path: Path) -> None:
    """Fold the database being replaced into its own file and remove its sidecars. A database still open elsewhere
    (the application running) refuses the switch out of WAL mode, and the restore stops before anything changes."""
    if path.is_file():
        try:
            connection = sqlite3.connect(str(path), timeout=5)
        except sqlite3.DatabaseError as exc:
            raise RuntimeError("destination database cannot be opened; move it aside before restoring") from exc
        try:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            mode = str(connection.execute("PRAGMA journal_mode = DELETE").fetchone()[0]).lower()
        except sqlite3.OperationalError as exc:
            raise RuntimeError("destination database is in use; stop the application before restoring") from exc
        except sqlite3.DatabaseError:
            # A damaged file is being replaced anyway; only its sidecars must not survive it.
            mode = "delete"
        finally:
            connection.close()
        if mode != "delete":
            raise RuntimeError("destination database is in use; stop the application before restoring")
    for sidecar in _sidecars(path):
        sidecar.unlink(missing_ok=True)


def restore_database(backup: str, destination: str, kind: str = "case") -> dict[str, object]:
    """Replace ``destination`` with a verified copy of ``backup``, which must be the ``kind`` of database expected. An
    outbox copy has its unsent containment orders failed before it is put in place (socify.outbox.fail_unsent_containment)."""
    backup_path = Path(backup).resolve()
    destination_path = Path(destination).resolve()
    if not backup_path.is_file() or same_file(backup_path, destination_path):
        raise ValueError("backup must be an existing database distinct from destination")
    source_result = verify_database(str(backup_path), kind)
    if source_result["integrity"] != "ok" or source_result["foreign_key_violations"]:
        raise RuntimeError("backup is not safe to restore")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix="socify-restore-", suffix=".db", dir=destination_path.parent)
    os.close(descriptor)
    try:
        backup_connection = connect_readonly(str(backup_path))
        restored_connection = sqlite3.connect(temporary_name, isolation_level=None)
        failed_orders = None
        try:
            backup_connection.backup(restored_connection)
            if kind == "outbox":
                # Done here, on the copy, before it replaces anything: egress can never see one of these orders as due.
                failed_orders = fail_unsent_containment(restored_connection)
            # The restored copy is one self-contained file, as a backup is; the application turns WAL on when it opens it.
            restored_connection.execute("PRAGMA journal_mode = DELETE")
        finally:
            restored_connection.close()
            backup_connection.close()
        result = verify_database(temporary_name, kind)
        if result["integrity"] != "ok" or result["foreign_key_violations"]:
            raise RuntimeError("restored database verification failed")
        _retire_destination(destination_path)
        os.replace(temporary_name, destination_path)
        return {**result, "containment_failed": failed_orders} if kind == "outbox" else result
    finally:
        for leftover in (Path(temporary_name), *_sidecars(Path(temporary_name))):
            leftover.unlink(missing_ok=True)


# The dry run's working copy sits next to the database it copies, under a hidden name that ends in neither .db nor
# .enc: the containers' /tmp is a small tmpfs that cannot hold a real database, and a copy left by a killed run is
# never taken for a database or a backup (scripts/backup_scheduler.py names those socify-<stamp>.db[.enc]).
DRY_RUN_PREFIX = ".socify-migration-dry-run-"
DRY_RUN_SUFFIX = ".tmp"
# Room the copy needs, as a multiple of the database's own size (with its WAL): the copy itself, and as much again for
# the rollback journal and WAL the migrations write while they change it.
DRY_RUN_HEADROOM = 2.0


def migration_dry_run(source: str) -> dict[str, object]:
    """Apply the migrations to a copy of ``source`` staged beside it, report the result and remove the copy."""
    source_path = Path(source).resolve()
    if not source_path.is_file():
        raise ValueError("source database does not exist")
    needed = int(sum(path.stat().st_size for path in (source_path, *_sidecars(source_path)) if path.is_file()) * DRY_RUN_HEADROOM)
    free = shutil.disk_usage(source_path.parent).free
    if free < needed:
        raise RuntimeError(f"not enough free space beside {source_path} for the dry-run copy: {needed} bytes needed, {free} free")
    descriptor, temporary_name = tempfile.mkstemp(prefix=DRY_RUN_PREFIX, suffix=DRY_RUN_SUFFIX, dir=source_path.parent)
    os.close(descriptor)
    try:
        backup_database(str(source_path), temporary_name)
        connection = connect_path(temporary_name, True)
        try:
            ensure_schema(connection)
        finally:
            connection.close()
        return verify_database(temporary_name)
    finally:
        for leftover in (Path(temporary_name), *_sidecars(Path(temporary_name))):
            leftover.unlink(missing_ok=True)
