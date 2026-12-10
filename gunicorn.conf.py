import os
import re


def _setting(name: str, default: int, low: int, high: int) -> int:
    """A bounded whole number; unset or empty keeps the default, anything else out of range stops start-up by name."""
    value = os.environ.get(name, "").strip()
    if not value:
        return default
    if not re.fullmatch(r"[0-9]{1,9}", value) or not low <= int(value) <= high:
        raise RuntimeError(f"{name} must be a whole number between {low} and {high}")
    return int(value)


bind = f"{os.environ.get('SOCIFY_HOST', '127.0.0.1')}:{_setting('SOCIFY_PORT', 5000, 1, 65535)}"
workers = _setting("SOCIFY_WORKERS", 2, 1, 64)
threads = _setting("SOCIFY_THREADS", 4, 1, 64)
# The ingress lets four downloads and two streamed uploads (downloads_total and large_streams_total in
# deploy/nginx.conf) hold an application thread each for as long as a slow client takes, and two more threads keep the
# health check, sign-in and every other request answering. A smaller host is a legitimate set-up, so fewer threads is
# said at start, not refused; its operator lowers the two totals with it (docs/operations.md).
SLOW_TRANSFER_THREADS = 4 + 2 + 2
# The kernel counts every thread against a container's process limit (pids_limit in docker-compose.yml): each worker
# process and the threads of its pool, which grow one by one as requests arrive, so nothing fails at start. Eight more
# cover the init process, the Gunicorn master, the health check and an operator's `docker compose exec`. Past the
# limit, under load, a worker cannot start a thread, the master cannot replace a worker, and the health check cannot
# run. Said at start, not refused: the same settings are valid where no such limit applies.
PROCESS_MARGIN = 8
PIDS_MAX = "/sys/fs/cgroup/pids.max"


def _process_limit() -> int | None:
    """The container's process limit as cgroup v2 states it, or None when there is none to read ("max", no file)."""
    try:
        with open(PIDS_MAX, encoding="ascii") as handle:
            value = handle.read().strip()
    except (OSError, UnicodeDecodeError):
        return None
    return int(value) if value.isdigit() else None


def on_starting(server) -> None:
    if workers * threads < SLOW_TRANSFER_THREADS:
        server.log.warning(
            "SOCIFY_WORKERS x SOCIFY_THREADS is %d, below %d: four slow downloads and two slow streamed uploads at once "
            "(downloads_total and large_streams_total in deploy/nginx.conf) can hold every application thread; lower those "
            "two totals with the thread count (docs/operations.md)",
            workers * threads,
            SLOW_TRANSFER_THREADS,
        )
    tasks = workers * (threads + 1) + PROCESS_MARGIN
    limit = _process_limit()
    if limit is not None and tasks > limit:
        server.log.warning(
            "SOCIFY_WORKERS x (SOCIFY_THREADS + 1) + 8 is %d, above the container's process limit of %d (pids_limit): "
            "under load the service cannot start a thread and requests fail; lower the two settings or raise pids_limit "
            "(docs/operations.md)",
            tasks,
            limit,
        )


# With more than one thread (the default) Gunicorn runs the gthread worker: this timeout restarts a worker process that
# stopped answering Gunicorn's heartbeat, and does not bound one slow request, which the application's own limits end.
# With SOCIFY_THREADS=1 the sync worker cuts a request that runs past it. A report waits for the isolated analysis
# service up to SOCIFY_ANALYSIS_TIMEOUT_SECONDS (the same bounds and default as socify/autopsy_worker.py), so the timeout
# is never shorter than that plus 15 s and such a request is not cut before its answer can arrive. NGINX's
# proxy_read_timeout (deploy/nginx.conf) is longer than the largest value here (900 s).
timeout = max(_setting("SOCIFY_REQUEST_TIMEOUT", 60, 10, 900), _setting("SOCIFY_ANALYSIS_TIMEOUT_SECONDS", 120, 20, 600) + 15)
graceful_timeout = 30
# The application, and with it the start-up migration (socify.create_app), loads once in the master process before the
# workers are forked. Loaded in each worker instead, a second worker would wait for the first one's migration only as
# long as SQLite's busy timeout (15 s) and then fail to boot, which stops the whole server, and a worker still loading
# after `timeout` would be killed with its migration rolled back. create_app closes its database connection before
# returning, so no connection is shared across the fork.
preload_app = True
keepalive = 5
# The application logs one line per request without the query string (socify/__init__.py); Gunicorn's access
# line would repeat it with the full query string and the ingress address instead of the client's.
accesslog = None
errorlog = "-"
capture_output = True
# Process management uses the container supervisor; the root filesystem is read-only.
control_socket_disable = True
