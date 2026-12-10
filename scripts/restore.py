import argparse
import json
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

from socify.backup_crypto import BackupDecryptionError, decrypt_file
from socify.config import secret_setting
from socify.operations import restore_database

# Every way a restore is refused before the destination changes: a wrong or damaged file or the other kind (ValueError),
# a failed verification or a destination still in use (RuntimeError), a file SQLite cannot read, a backup the key
# does not open, and a disk that is full or a path that cannot be read or written (OSError). Each is one line for the
# operator, not a traceback.
REFUSALS = (ValueError, RuntimeError, sqlite3.DatabaseError, BackupDecryptionError, OSError)


def _refuse(error: Exception) -> NoReturn:
    print(f"restore refused: {error}", file=sys.stderr)
    sys.exit(2)


def _restore(backup: str, destination: str, kind: str) -> None:
    try:
        result = restore_database(backup, destination, kind)
    except REFUSALS as error:
        _refuse(error)
    print(json.dumps(result, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("backup")
    parser.add_argument("destination")
    parser.add_argument("--confirm", required=True, choices=["RESTORE"])
    parser.add_argument("--decrypt", action="store_true", help="the backup is a .db.enc file; the key is read from SOCIFY_BACKUP_KEY or SOCIFY_BACKUP_KEY_FILE")
    parser.add_argument(
        "--outbox",
        action="store_true",
        help="the backup is an outbox copy (outbox-<stamp>.db) restored to SOCIFY_OUTBOX_DATABASE; its unsent containment orders are failed",
    )
    arguments = parser.parse_args()
    # Without --outbox only the case database is accepted, and with it only an outbox copy: the two pass the same
    # integrity checks, and one restored in place of the other would replace the data without a word.
    kind = "outbox" if arguments.outbox else "case"
    if not arguments.decrypt:
        _restore(arguments.backup, arguments.destination, kind)
        return
    # A key that is missing or in a file that cannot be read is refused in one line, as every other problem.
    try:
        # Used without surrounding spaces or line ends, as scripts/backup.py encrypts with it.
        key = (secret_setting("SOCIFY_BACKUP_KEY") or "").strip()
    except RuntimeError as error:
        _refuse(error)
    if not key:
        _refuse(RuntimeError("--decrypt reads the key from SOCIFY_BACKUP_KEY or SOCIFY_BACKUP_KEY_FILE, which is not set"))
    destination = Path(arguments.destination).resolve()
    # The decrypted copy is checked and restored like any backup, then removed.
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="socify-decrypt-", dir=destination.parent) as staging:
            plain = Path(staging) / "backup.db"
            decrypt_file(arguments.backup, plain, key)
            _restore(str(plain), str(destination), kind)
    except REFUSALS as error:
        _refuse(error)


if __name__ == "__main__":
    main()
