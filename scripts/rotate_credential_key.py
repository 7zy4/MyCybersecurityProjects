"""Re-encrypt stored secrets and evidence with SOCIFY_CREDENTIAL_KEY; see docs/operations.md before running.

Without --apply the command only reports how many values still depend on SOCIFY_CREDENTIAL_KEY_PREVIOUS.
"""

import argparse
import json
import sys
from pathlib import Path

from scripts.environment import load_checkout_environment
from socify.config import build_config, secret_setting
from socify.db import connect_path
from socify.key_rotation import RotationError, rotate, survey

ROOT = Path(__file__).resolve().parent.parent


def refuse(message: str) -> int:
    print(f"rotation refused: {message}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="re-encrypt values held under the previous key")
    arguments = parser.parse_args(argv)
    try:
        # From a checkout, the keys and database the checkout's server uses (instance/codespaces.env).
        load_checkout_environment(ROOT)
        # The current key must be one the operator set. Without it the configuration falls back to the session key or,
        # outside production, to a random key that lives only in this process: values re-encrypted under that could
        # never be read again.
        if not secret_setting("SOCIFY_CREDENTIAL_KEY"):
            return refuse("SOCIFY_CREDENTIAL_KEY is not set; set it to the new key the application uses")
        config = build_config()
    except RuntimeError as error:
        return refuse(str(error))
    current, previous = str(config["CREDENTIAL_KEY"]), config.get("CREDENTIAL_KEY_PREVIOUS")
    if arguments.apply and not previous:
        return refuse("SOCIFY_CREDENTIAL_KEY_PREVIOUS is not set; there is no previous key to rotate from")
    # Opening a missing file would create an empty database and report nothing left to rotate.
    database = Path(str(config["DATABASE"])).resolve()
    if not database.is_file():
        return refuse(f"no database at {database}; set SOCIFY_DATABASE to the application's database")
    connection = connect_path(str(database))
    try:
        result: dict[str, object] = {"database": str(database)}
        if arguments.apply:
            try:
                result["rotated"] = rotate(connection, current, str(previous))
            except RotationError as error:
                # Earlier pages stay committed under the current key; the page with this value is unchanged.
                return refuse(str(error))
        remaining = survey(connection, current)
        result["remaining"] = remaining
        result["previous_key_still_needed"] = any(counts["previous"] for counts in remaining.values())
        print(json.dumps(result, indent=2, sort_keys=True))
        return 1 if arguments.apply and result["previous_key_still_needed"] else 0
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
