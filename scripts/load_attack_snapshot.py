import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from socify.attack_snapshot import activate_attack_version, load_stix_snapshot
from socify.db import connect_path
from socify.schema import ensure_schema

# Every way a load or an activation is refused: a bundle that is not JSON or not a complete, well-formed catalog, a
# version that is invalid, unknown, or loaded before with other content (ValueError), a bundle that cannot be read
# (OSError), a database newer than this release (RuntimeError) or one SQLite cannot use. Each is one line for the
# operator, as the other operator commands give, not a traceback; nothing is loaded or activated.
REFUSALS = (ValueError, OSError, RuntimeError, sqlite3.Error)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("stix_bundle", nargs="?")
    parser.add_argument("--version")
    parser.add_argument("--activate-version")
    parser.add_argument("--database", default=os.environ.get("SOCIFY_DATABASE", "socify.db"))
    parser.add_argument("--allow-partial", action="store_true")
    arguments = parser.parse_args()
    if not arguments.activate_version and (not arguments.stix_bundle or not arguments.version):
        parser.error("stix_bundle and --version are required unless --activate-version is used")
    # The catalogue goes into the application's database: a mistyped path, or the default relative to another folder,
    # would otherwise create an empty database there and load the catalogue into it.
    database = Path(arguments.database).resolve()
    if not database.is_file():
        print(f"catalog refused: no database at {database}; check --database or SOCIFY_DATABASE", file=sys.stderr)
        sys.exit(2)
    try:
        connection = connect_path(str(database))
        try:
            ensure_schema(connection)
            if arguments.activate_version:
                changed = activate_attack_version(connection, arguments.activate_version)
                result = {"status": "activated", "version": arguments.activate_version, "changed": changed}
            else:
                count = load_stix_snapshot(connection, arguments.stix_bundle, arguments.version, arguments.allow_partial)
                result = {"status": "loaded", "version": arguments.version, "techniques": count}
        finally:
            connection.close()
    except REFUSALS as error:
        print(f"catalog refused: {error}", file=sys.stderr)
        sys.exit(2)
    print(json.dumps({**result, "database": str(database)}, sort_keys=True))


if __name__ == "__main__":
    main()
