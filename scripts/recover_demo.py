"""Reset a synthetic demo account in its explicit database and refresh its accounts file."""

import argparse
import json
import os
import secrets
import sys
from pathlib import Path
from typing import NoReturn

from scripts.bootstrap_team import reset_mfa, reset_password
from socify import create_app
from socify.db import get_db


def _refuse(message: str) -> NoReturn:
    # One line and exit status 2, as the other operator commands refuse, never a traceback.
    print(f"demo recovery refused: {message}", file=sys.stderr)
    sys.exit(2)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("instance/demo"))
    parser.add_argument("--email", default="manager@socify.test")
    args = parser.parse_args(argv)
    if os.environ.get("SOCIFY_ENV", "development") != "development":
        _refuse("demo recovery is restricted to development")
    directory = args.directory.resolve()
    accounts_path = directory / "accounts.json"
    # A directory that is not a demo, or a demo whose files cannot be read, is named in the refusal.
    try:
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or manifest.get("synthetic") is not True:
            _refuse(f"{directory} is not a synthetic demo directory")
        accounts = json.loads(accounts_path.read_text(encoding="utf-8"))
        keys = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines() if "=" in line)
    except (OSError, ValueError) as error:
        _refuse(f"cannot read the demo in {directory}: {error}")
    account = next((item for item in accounts if isinstance(item, dict) and item.get("email") == args.email), None)
    if account is None:
        known = ", ".join(str(item.get("email")) for item in accounts if isinstance(item, dict))
        _refuse(f"no account {args.email} in {accounts_path}; the demo's accounts are: {known}")
    if not keys.get("SOCIFY_SECRET_KEY") or not keys.get("SOCIFY_CREDENTIAL_KEY"):
        _refuse(f"the keys are missing from {directory / 'runtime.env'}")
    app = create_app({"DATABASE": str(directory / "socify.db"), "SECRET_KEY": keys["SOCIFY_SECRET_KEY"], "CREDENTIAL_KEY": keys["SOCIFY_CREDENTIAL_KEY"]})
    with app.app_context():
        enrolled = (
            get_db()
            .execute("SELECT 1 FROM users u JOIN mfa_enrollments m ON m.user_id = u.id AND m.enabled = 1 WHERE lower(u.email) = lower(?)", (args.email,))
            .fetchone()
            is not None
        )
    replacement = secrets.token_urlsafe(24) + "!7aA"
    try:
        # An account that enrolled MFA in the demo asks for its code at sign-in, and the demo's role switch refuses it:
        # its MFA goes first. The MFA reset holds the account to a password change, so the password is set after it.
        if enrolled:
            reset_mfa(app, args.email)
        # Not a temporary password: the demo signs in with what accounts.json holds, so the account must work with it as
        # it is, and start_demo must find it unchanged at the next start.
        reset_password(app, args.email, replacement, temporary=False)
    except ValueError as error:
        _refuse(f"{args.email}: {error}")
    account["password"] = replacement
    try:
        temporary = directory / (".accounts-" + secrets.token_hex(8))
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as output:
            json.dump(accounts, output, ensure_ascii=False, indent=2)
            output.write("\n")
        os.replace(temporary, accounts_path)
    except OSError as error:
        _refuse(f"the account was reset but {accounts_path} could not be written ({error}); run the command again")
    removed = "\nMFA removed" if enrolled else ""
    print(f"Account recovered: {args.email}{removed}\nDatabase: {directory / 'socify.db'}\nOpen updated credentials privately: {accounts_path}")


if __name__ == "__main__":
    main()
