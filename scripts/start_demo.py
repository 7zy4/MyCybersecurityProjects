"""One entry point for an isolated, verified demo and its matching accounts."""

import argparse
import base64
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess  # nosec B404
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows compatibility
    fcntl = None  # type: ignore[assignment]

from scripts import analysis_image
from scripts.prepare_demo import TEAM, provision
from socify import create_app
from socify.autopsy_worker import compute_artifacts

ROOT = Path(__file__).resolve().parents[1]


def analysis_container() -> str:
    """The container scripts/start_analysis.sh starts, under the same setting it reads."""
    return os.environ.get("SOCIFY_ANALYSIS_CONTAINER_NAME", "socify-local-analysis")


def start_analysis() -> str:
    """Start (or find) the analysis service and return the socket it listens on. scripts/start_analysis.sh prints that
    path last, and honours SOCIFY_ANALYSIS_IPC_DIRECTORY, so the demo never assumes one; its progress goes to stderr."""
    started = subprocess.run(["bash", "scripts/start_analysis.sh"], cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE)  # noqa: S603,S607 # nosec B603, B607
    lines = started.stdout.strip().splitlines()
    path = lines[-1] if lines else ""
    if not path.startswith("/") or not path.endswith("/analysis.sock"):
        raise RuntimeError("scripts/start_analysis.sh did not report the analysis socket")
    return path


def command(arguments, *, capture=False):
    return subprocess.run(arguments, cwd=ROOT, check=True, text=True, capture_output=capture)  # noqa: S603 # nosec B603


def ensure_analysis():
    command(["docker", "info"], capture=True)
    # Rebuilt when any file the image is made from changed since its last build (scripts/analysis_image.py).
    analysis_image.ensure()
    os.environ["SOCIFY_ANALYSIS_SOCKET"] = start_analysis()
    preflight_analysis()


def preflight_analysis():
    """Verify real child computation before writing any demo credentials."""
    fixture = b"SOCIFY-STARTUP-PROBE"
    payload = {
        "rules": 'rule SOCify_Startup { strings: $a = "SOCIFY-STARTUP-PROBE" condition: $a }',
        "fixtures": {"positive": [base64.b64encode(fixture).decode()], "negative": [base64.b64encode(b"ordinary fixture").decode()]},
    }
    result = json.loads(compute_artifacts(payload, "yara_validation", ["validation"], 30)["validation"])
    if not result.get("valid"):
        raise RuntimeError("The isolated YARA startup fixture failed")
    print("Isolated YARA computation verified.", flush=True)


def incomplete_demo(directory):
    """Recognize the old failed synthetic seeder without claiming arbitrary data."""
    try:
        accounts = json.loads((directory / "accounts.json").read_text(encoding="utf-8"))
        saved = {account["email"] for account in accounts}
        team = {f"{handle}@socify.test" for handle, _name, _name_en, _role in TEAM}
        # A seeder from before the team administrator joined the demo made the other four accounts only.
        if saved not in (team, team - {"admin@socify.test"}) or not (directory / "runtime.env").is_file():
            return False
        with closing(sqlite3.connect((directory / "socify.db").as_uri() + "?mode=ro", uri=True)) as database:
            actual = {row[0] for row in database.execute("SELECT u.email FROM demo_accounts d JOIN users u ON u.id=d.user_id")}
            all_users = {row[0] for row in database.execute("SELECT email FROM users")}
        return actual == saved == all_users
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        return False


def prepare(directory):
    if directory.exists():
        if (directory / "manifest.json").is_file():
            if json.loads((directory / "manifest.json").read_text(encoding="utf-8")).get("synthetic") is not True:
                raise RuntimeError("The existing directory is not a synthetic demo")
            return
        if not incomplete_demo(directory):
            raise RuntimeError(f"Unrecognized existing directory preserved: {directory}")
        backup = directory.with_name(directory.name + ".incomplete-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3))
        directory.rename(backup)
        print(f"Previous incomplete demo preserved: {backup}", flush=True)
    staging = directory.with_name("." + directory.name + ".preparing-" + secrets.token_hex(6))
    try:
        provision(staging)
        staging.rename(directory)
    except Exception:
        print(f"Incomplete setup preserved for diagnosis: {staging}", file=sys.stderr)
        raise


def verify_accounts(directory):
    keys = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines() if "=" in line)
    accounts = json.loads((directory / "accounts.json").read_text(encoding="utf-8"))
    app = create_app(
        {
            "DATABASE": str(directory / "socify.db"),
            "ENV_NAME": "development",
            "DEMO_MODE": True,
            # As in scripts/run_demo.py: the demo's saved accounts sign in without the server-wide MFA requirement.
            "REQUIRE_MFA_FOR_MANAGERS": False,
            "SECRET_KEY": keys["SOCIFY_SECRET_KEY"],
            "CREDENTIAL_KEY": keys["SOCIFY_CREDENTIAL_KEY"],
        }
    )
    for account in accounts:
        client = app.test_client()
        page = client.get("/login")
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
        if not token:
            raise RuntimeError("Login page did not provide a CSRF token")
        response = client.post("/login", data={"email": account["email"], "password": account["password"], "csrf_token": token[1]})
        # The account asks for its MFA code: the password step passed, so the saved password is right. Someone trying
        # the demo enrolled MFA on it, which is no fault; its session cannot be opened here without the code, so the
        # demo starts and says how to take MFA off it again.
        if response.status_code == 302 and response.location == "/login?mfa=1":
            print(
                f"MFA is enrolled on {account['email']}: sign-in asks for its code and the account menu cannot switch to it. "
                f"To remove MFA: python -m scripts.recover_demo --email {account['email']}",
                flush=True,
            )
            continue
        identity = client.get("/api/auth/me")
        # A session held to the profile page (a temporary password) signs in but can do nothing else in the demo.
        if response.status_code != 302 or response.location != "/cases" or identity.status_code != 200 or identity.get_json().get("session_restriction"):
            raise RuntimeError(f"Saved credentials did not pass real login: {account['email']}. Use scripts.recover_demo for this directory.")
        token = client.get("/api/auth/csrf").get_json()["csrf_token"]
        client.post("/api/auth/logout", headers={"X-CSRFToken": token})
    print(f"Verified real login for {len(accounts)} saved demo accounts.", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("instance/codespace-login"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SOCIFY_PORT", "5001")))
    args = parser.parse_args(argv)
    if os.environ.get("SOCIFY_ENV", "development").strip().lower() != "development":
        raise RuntimeError("Synthetic demos are restricted to development")
    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535")
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", args.port)) == 0:
            raise RuntimeError(f"Port {args.port} is in use. Stop its existing server with Ctrl+C first.")
    directory = args.directory.resolve()
    directory.parent.mkdir(parents=True, exist_ok=True)
    os.environ["SOCIFY_PORT"] = str(args.port)
    lock = directory.with_name("." + directory.name + ".startup.lock")
    with lock.open("a") as guard:
        if fcntl is not None:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            ensure_analysis()
        except Exception:
            container = analysis_container()
            subprocess.run(["docker", "logs", "--tail", "20", container], check=False)  # nosec B603, B607 # noqa: S603,S607
            raise
        prepare(directory)
        verify_accounts(directory)
    public = os.environ.get("CODESPACE_NAME")
    url = f"https://{public}-{args.port}.app.github.dev/login" if public else f"http://127.0.0.1:{args.port}/login"
    print(
        f"\nLogin URL: {url}\nAccounts: {directory / 'accounts.json'}\nOpen credentials in the Codespaces editor: code {directory / 'accounts.json'}\nKeep this terminal open. Ctrl+C stops the app.\n",
        flush=True,
    )
    from scripts.run_demo import run

    run(directory, os.environ.get("SOCIFY_HOST", "127.0.0.1"), args.port)


if __name__ == "__main__":
    main()
