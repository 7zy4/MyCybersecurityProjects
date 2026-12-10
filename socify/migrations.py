"""Numbered schema migrations. SQLite's ``user_version`` records the last one applied to a database.

Adding a migration:
- Append ``(number, description, function)`` with the next number. Never renumber, reorder or edit a step that
  has shipped; correct it with a new step.
- Every step runs inside the start-up write transaction (``BEGIN IMMEDIATE`` in ``socify.schema.ensure_schema``),
  so a failure leaves neither a partial schema nor an advanced ``user_version``, and concurrent processes wait
  for the first one instead of migrating twice.
- Step 1 is the baseline: the idempotent set-up of the whole schema. It also
  reconciles data on each start (expired import leases, built-in rules for every workspace, column fills),
  so it keeps running on every start; later steps run once. A later step that drops or renames something the
  baseline creates must change the baseline in the same commit, or the next start would create it again.
"""

import sqlite3
from collections.abc import Callable

Step = Callable[[sqlite3.Connection], None]


class SchemaVersionError(RuntimeError):
    """The database was migrated by a newer release than the running code."""


def _baseline(connection: sqlite3.Connection) -> None:
    from .schema import baseline_schema

    baseline_schema(connection)


def _team_case_references(connection: sqlite3.Connection) -> None:
    from .schema import number_case_references_per_team

    number_case_references_per_team(connection)


def _unique_account_emails(connection: sqlite3.Connection) -> None:
    from .schema import unique_account_emails

    unique_account_emails(connection)


def _linked_account_setup(connection: sqlite3.Connection) -> None:
    from .mssp import retire_linked_account_setup

    retire_linked_account_setup(connection)


def _job_links_and_lookup_indexes(connection: sqlite3.Connection) -> None:
    from .schema import job_links_and_lookup_indexes

    job_links_and_lookup_indexes(connection)


def _reviews_owners_and_rule_evaluations(connection: sqlite3.Connection) -> None:
    from .schema import reviews_owners_and_rule_evaluations

    reviews_owners_and_rule_evaluations(connection)


def _temporary_passwords_and_retirements(connection: sqlite3.Connection) -> None:
    from .schema import temporary_passwords_and_retirements

    temporary_passwords_and_retirements(connection)


def _excluded_response_time_and_case_members(connection: sqlite3.Connection) -> None:
    from .schema import excluded_response_time_and_case_members

    excluded_response_time_and_case_members(connection)


def _rule_hashes_and_techniques(connection: sqlite3.Connection) -> None:
    from .schema import rule_hashes_and_techniques

    rule_hashes_and_techniques(connection)


MIGRATIONS: list[tuple[int, str, Step]] = [
    (1, "Baseline schema and start-up reconciliation", _baseline),
    (2, "Number case references per team", _team_case_references),
    (3, "Retire ingest keys and intake integrations set up by linked accounts", _linked_account_setup),
    (4, "One account per email address, whatever its letter case", _unique_account_emails),
    (5, "Team imports remember their events; task and sign-in lookup indexes; wrong MFA codes in a row", _job_links_and_lookup_indexes),
    (6, "Task reviewers kept apart from completers; alert reviews per case; one owner per case; rule evaluation counts", _reviews_owners_and_rule_evaluations),
    (7, "Temporary operator-set passwords; retired sources and intake integrations; grants withdrawn by the client", _temporary_passwords_and_retirements),
    (8, "Response time excluded while a case was closed; no case member recorded as analyst", _excluded_response_time_and_case_members),
    (
        9,
        "Rule conditions on labelled file hashes compare the hashes field; the built-in audit log clearing rule's ATT&CK technique; "
        "the kind of each sign-in limiter attempt",
        _rule_hashes_and_techniques,
    ),
]


def schema_version(connection: sqlite3.Connection) -> int:
    return int(connection.execute("PRAGMA user_version").fetchone()[0])


def apply_migrations(connection: sqlite3.Connection) -> tuple[int, int]:
    """Bring the database to the newest version and return (version found, version now).

    The caller must already hold the write transaction.
    """
    found = schema_version(connection)
    newest = MIGRATIONS[-1][0]
    if found > newest:
        raise SchemaVersionError(
            f"Database schema version {found} is newer than this SOCify release supports ({newest}). "
            "A newer release has upgraded this database: run that release again, or restore the backup taken before the upgrade."
        )
    for number, _description, step in MIGRATIONS:
        if number == 1 or number > found:
            step(connection)
        if number > found:
            connection.execute(f"PRAGMA user_version = {int(number)}")
    return found, newest
