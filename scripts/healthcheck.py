"""Container health checks for every SOCify service.

    python -m scripts.healthcheck worker --name import-worker --max-age 120
    python -m scripts.healthcheck analysis
    python /app/scripts/healthcheck.py http http://127.0.0.1:5000/health/ready

`worker` reads the worker's heartbeat from the database named by SOCIFY_DATABASE without writing anything; a worker
busy with a long job counts as healthy while it holds an unexpired lease on that job. `analysis` sends a ping to the
isolated analysis service, which answers with its version and does no work. `http` asks a local readiness URL and
needs only the standard library, so the ingress image (NGINX and this file, no application code) can run it too.
Exit status 0 is healthy, 1 is not.
"""

import argparse
import os
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_ANALYSIS_SOCKET = "/analysis-ipc/analysis.sock"
# Kept here rather than imported, so the ingress image can parse its arguments without the application package.
WORKER_CHOICES = ("import-worker", "autopsy-worker", "backup", "egress", "ai-worker")
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


def check_worker(database: str, name: str, max_age: float) -> bool:
    from socify.worker_health import worker_healthy

    # A plain read-only connection: the check must stay well inside Docker's five-second timeout.
    try:
        connection = sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=3)
        connection.execute("PRAGMA query_only = ON")
    except sqlite3.Error:
        return False
    try:
        return worker_healthy(connection, name, max_age)
    except sqlite3.Error:
        return False
    finally:
        connection.close()


def check_http(url: str, timeout: float) -> bool:
    """Healthy only on a 2xx answer from a loopback http:// URL (the check never leaves the container)."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname not in LOCAL_HOSTS or parsed.username is not None:
        return False
    # No proxy handler: the default opener sends the request to a proxy named in http_proxy (which Docker passes from
    # the client's settings into every container) unless no_proxy lists the address, and from an internal network
    # that proxy cannot be reached, so a healthy service would read as down.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as response:
            response.read(4096)
            return 200 <= response.status < 300
    except (OSError, ValueError, urllib.error.URLError):
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    checks = parser.add_subparsers(dest="check", required=True)
    worker = checks.add_parser("worker")
    worker.add_argument("--name", required=True, choices=WORKER_CHOICES)
    worker.add_argument("--max-age", type=float, default=120.0)
    worker.add_argument("--database", default=os.environ.get("SOCIFY_DATABASE", ""), help="the egress service keeps its heartbeat in the outbox database")
    analysis = checks.add_parser("analysis")
    analysis.add_argument("--socket", default=os.environ.get("SOCIFY_ANALYSIS_SOCKET", DEFAULT_ANALYSIS_SOCKET))
    analysis.add_argument("--timeout", type=float, default=4.0)
    http = checks.add_parser("http")
    http.add_argument("url")
    http.add_argument("--timeout", type=float, default=3.0)
    arguments = parser.parse_args(argv)
    if arguments.check == "worker":
        database = arguments.database
        if not database or not 10 <= arguments.max_age <= 3600:
            parser.error("set SOCIFY_DATABASE and a --max-age between 10 and 3600 seconds")
        healthy = check_worker(database, arguments.name, arguments.max_age)
    elif arguments.check == "http":
        healthy = check_http(arguments.url, arguments.timeout)
    else:
        from socify.analysis_transport import ping

        healthy = ping(arguments.socket, arguments.timeout) is not None
    return 0 if healthy else 1


if __name__ == "__main__":
    sys.exit(main())
