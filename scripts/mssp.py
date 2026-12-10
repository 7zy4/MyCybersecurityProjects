"""Operator commands for MSSP links: python -m scripts.mssp link|unlink --provider <team id> --tenant <team id>, or list.

Linking lets the provider team's manager grant provider staff a role in the client team; unlinking ends every grant
and the link. Both are operator decisions taken outside the web interface, recorded in the audit log of both teams.
In Compose run it inside the web service: docker compose exec socify python -m scripts.mssp ...
"""

import argparse
import sys
from pathlib import Path

from scripts.environment import load_checkout_environment
from socify import create_app
from socify.db import get_db, transaction
from socify.mssp import link, unlink


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Link a client team to an MSSP provider team, or end that link.")
    commands = parser.add_subparsers(dest="command", required=True)
    linking = commands.add_parser("link", help="let a provider team serve a client team")
    unlinking = commands.add_parser("unlink", help="end every grant of a provider team in a client team, then the link")
    for command in (linking, unlinking):
        command.add_argument("--provider", type=int, required=True)
        command.add_argument("--tenant", type=int, required=True)
    commands.add_parser("list", help="list provider and client links")
    arguments = parser.parse_args(argv)
    # From a checkout, the database and keys the checkout's server uses, never a new socify.db in the current folder.
    try:
        load_checkout_environment(Path(__file__).resolve().parent.parent)
        app = create_app()
        with app.app_context():
            if arguments.command == "link":
                with transaction():
                    link(get_db(), arguments.provider, arguments.tenant)
                print(f"team {arguments.tenant} is now served by team {arguments.provider}")
            elif arguments.command == "unlink":
                with transaction():
                    revoked = unlink(arguments.provider, arguments.tenant)
                print(f"team {arguments.tenant} is no longer served by team {arguments.provider}; {revoked} grant(s) ended")
            else:
                for row in get_db().execute("SELECT provider_workspace_id, tenant_workspace_id, linked_at FROM mssp_tenants ORDER BY 1, 2"):
                    print(f"provider {row[0]} -> client {row[1]} (since {row[2]})")
    except (ValueError, RuntimeError) as error:
        # An unknown or inactive team, a pair that is not linked, or settings the server would refuse: one line.
        print(f"mssp refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
