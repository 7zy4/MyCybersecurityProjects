"""Re-encrypt every stored ciphertext with the current credential key.

Rotation: set SOCIFY_CREDENTIAL_KEY to the new key and SOCIFY_CREDENTIAL_KEY_PREVIOUS to the old one, restart, run
``python -m scripts.rotate_credential_key`` and, once it reports nothing left under the previous key, remove
SOCIFY_CREDENTIAL_KEY_PREVIOUS. The plaintext of evidence never changes; only the key that protects it does.
"""

import sqlite3

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from .security import BINARY_MARKER, fernet_for

# Every column that holds a Fernet token; these fixed names are the only identifiers interpolated into SQL below. tests/security/test_key_rotation.py fails when the schema gains one that is not listed.
ENCRYPTED_COLUMNS: tuple[tuple[str, str], ...] = (
    ("mfa_enrollments", "secret_ciphertext"),
    ("event_sources", "credential_ciphertext"),
    ("case_evidence_content", "ciphertext"),
    ("ingestion_jobs", "evidence_ciphertext"),
    ("autopsy_samples", "ciphertext"),
    ("autopsy_report_files", "content"),
    ("autopsy_capsule_archives", "ciphertext"),
    ("intake_integrations", "hmac_secret_ciphertext"),
    ("intake_alerts", "raw_ciphertext"),
    ("ai_triage_runs", "pack_ciphertext"),
)


class RotationError(RuntimeError):
    """A stored value could not be decrypted with either key; its page was left unchanged."""


def _token(value: str | bytes) -> tuple[bytes, str]:
    """Split a stored value into its Fernet token and the marker to keep in front of the re-encrypted token."""
    raw = value.encode() if isinstance(value, str) else bytes(value)
    marker = BINARY_MARKER.encode()
    return (raw[len(marker) :], BINARY_MARKER) if raw.startswith(marker) else (raw, "")


def _stored(original: str | bytes, marker: str, token: bytes) -> str | bytes:
    return marker + token.decode() if isinstance(original, str) else marker.encode() + token


def _uses_current(current: Fernet, token: bytes) -> bool:
    try:
        current.decrypt(token)
    except InvalidToken:
        return False
    return True


def survey(connection: sqlite3.Connection, current_key: str | bytes) -> dict[str, dict[str, int]]:
    """Count, per column, the values already under the current key and the values that still need the previous one."""
    current = fernet_for(current_key)
    report = {}
    for table, column in ENCRYPTED_COLUMNS:
        counts = {"current": 0, "previous": 0}
        for (value,) in connection.execute(f"SELECT {column} FROM {table} WHERE {column} IS NOT NULL AND {column} <> ''"):  # nosec B608
            counts["current" if _uses_current(current, _token(value)[0]) else "previous"] += 1
        report[f"{table}.{column}"] = counts
    return report


# Rows read, re-encrypted and committed together. Each page is its own short write transaction, so the rest of the
# platform waits for one page at a time, never for the whole store, and only one page of values is held in memory. A
# page also ends once its values reach ROTATION_BATCH_BYTES, so a column of large evidence keeps each page short too
# (well within the 15-second busy timeout the other services wait with, socify.db).
ROTATION_BATCH_ROWS = 100
ROTATION_BATCH_BYTES = 16 * 1024 * 1024


def rotate(
    connection: sqlite3.Connection, current_key: str | bytes, previous_key: str | bytes, batch_rows: int = ROTATION_BATCH_ROWS
) -> dict[str, dict[str, int]]:
    """Re-encrypt values held under the previous key, page by page, verifying each plaintext is unchanged.

    Each column is read in pages of ``batch_rows`` rows (or ROTATION_BATCH_BYTES of values) in rowid order, and each
    page is re-encrypted and committed in its own ``BEGIN IMMEDIATE`` transaction. Evidence tables refuse updates
    through triggers: those are lifted inside that transaction only and restored before it commits. A failure rolls
    back the current page (triggers included) and stops the run; earlier pages stay committed. Values already under
    the current key are skipped, so running the command again resumes where it stopped.
    """
    if type(batch_rows) is not int or batch_rows < 1:
        raise ValueError("batch_rows must be a positive integer")
    current, previous = fernet_for(current_key), fernet_for(previous_key)
    both = MultiFernet([current, previous])
    report: dict[str, dict[str, int]] = {}
    for table, column in ENCRYPTED_COLUMNS:
        counts = {"rotated": 0, "already_current": 0}
        after = 0
        while True:
            connection.execute("BEGIN IMMEDIATE")
            try:
                rows = connection.execute(
                    f"SELECT rowid, {column} FROM {table} WHERE rowid > ? AND {column} IS NOT NULL AND {column} <> '' ORDER BY rowid LIMIT ?",  # nosec B608
                    (after, batch_rows),
                )
                page: list[tuple[int, str | bytes]] = []
                size = 0
                for row in rows:
                    page.append(row)
                    size += len(row[1])
                    if size >= ROTATION_BATCH_BYTES:
                        break
                rows.close()
                updates = []
                for rowid, value in page:
                    token, marker = _token(value)
                    if _uses_current(current, token):
                        counts["already_current"] += 1
                        continue
                    try:
                        plaintext = both.decrypt(token)
                    except InvalidToken as exc:
                        raise RotationError(f"{table}.{column} row {rowid} cannot be decrypted with the current or the previous key") from exc
                    replacement = current.encrypt(plaintext)
                    if current.decrypt(replacement) != plaintext:
                        raise RotationError(f"{table}.{column} row {rowid} did not survive re-encryption")
                    updates.append((_stored(value, marker, replacement), rowid))
                if updates:
                    guards = connection.execute(
                        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? AND sql LIKE '%BEFORE UPDATE%'", (table,)
                    ).fetchall()
                    for name, _sql in guards:
                        connection.execute(f'DROP TRIGGER "{name}"')
                    connection.executemany(f"UPDATE {table} SET {column} = ? WHERE rowid = ?", updates)  # nosec B608
                    for _name, sql in guards:
                        connection.execute(sql)
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
            counts["rotated"] += len(updates)
            if len(page) < batch_rows and size < ROTATION_BATCH_BYTES:
                break
            after = int(page[-1][0])
        report[f"{table}.{column}"] = counts
    return report
