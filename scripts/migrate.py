import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from socify.db import connect_path
from socify.operations import migration_dry_run
from socify.schema import ensure_schema


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--database", default=os.environ.get("SOCIFY_DATABASE", "socify.db"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--create", action="store_true", help="create the database when the file does not exist yet")
    arguments = parser.parse_args()
    database = Path(arguments.database).resolve()
    if arguments.dry_run:
        # The copy is staged beside the database (socify.operations.migration_dry_run): a missing file, too little free
        # space or a folder the account cannot write there is one line for the operator, not a traceback.
        try:
            result = migration_dry_run(str(database))
        except (ValueError, RuntimeError, OSError, sqlite3.Error) as error:
            print(f"migration dry run refused: {error}", file=sys.stderr)
            sys.exit(2)
        print(json.dumps(result, sort_keys=True))
        return
    # A mistyped path, or the default relative to another folder, would otherwise create an empty database there, migrate
    # it and report success while the real one is untouched.
    if not database.is_file() and not arguments.create:
        print(f"migration refused: no database at {database}; check --database or SOCIFY_DATABASE, or pass --create for a new one", file=sys.stderr)
        sys.exit(2)
    # A migration that fails rolls back whole (socify.migrations); the operator gets the reason (SQLite's, or a step's
    # own such as two accounts that differ only in letter case, or a database newer than this release) in one line.
    try:
        connection = connect_path(str(database))
        try:
            ensure_schema(connection)
        finally:
            connection.close()
    except (sqlite3.Error, RuntimeError) as error:
        print(f"migration failed and was rolled back: {error}", file=sys.stderr)
        sys.exit(2)
    print(json.dumps({"status": "migrated", "database": str(database)}, sort_keys=True))


if __name__ == "__main__":
    main()
