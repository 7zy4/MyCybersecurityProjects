"""The isolated analysis service: one job at a time in a sandboxed process, requests queued by an accept thread.

The main thread alone starts, runs and stops analysis processes and clears scratch storage after every job, so no
file of one case is present while the next runs. A daemon thread accepts connections: it answers the health check's
ping at once, also while a job runs, queues up to QUEUE_SIZE requests and tells the next one the service is busy.
"""

import base64
import ctypes
import os
import queue
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import traceback
from collections.abc import Callable, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows compatibility
    fcntl = None  # type: ignore[assignment]

from socify.analysis_transport import BUSY, MAX_REQUEST, MAX_RESPONSE, receive_body, receive_size, send
from socify.autopsy_report_render import FORMATS
from socify.autopsy_worker import ANALYSIS_LIMITS, ANALYSIS_OPERATIONS, AnalysisChild, analysis_limit, compute_artifacts, report_timeout
from socify.version import VERSION

# The directories of the services that hold case data: the image removes them from this one (Dockerfile, analysis-base),
# so any of them present is a volume mounted here by mistake.
PRIVATE_DIRECTORIES = ("/data", "/outbox", "/backups")
# Settings that name a database or carry a secret, by rule rather than by list, so a secret added to the application
# later is refused too: an application key or one held during a rotation, a token, a password, any other secret, and
# the file form of any of them. KEY is matched only in SOCify's names because the Python base image sets GPG_KEY.
SECRET_WORDS = ("TOKEN", "PASSWORD", "SECRET")
DATABASES = ("SOCIFY_DATABASE", "SOCIFY_OUTBOX_DATABASE")


def forbidden_settings(environment: Mapping[str, str]) -> list[str]:
    """The names (never the values) of the settings in this environment that the analysis container must not have."""
    return sorted(
        name
        for name in environment
        if name.upper() in DATABASES
        or (name.upper().startswith("SOCIFY_") and "KEY" in name.upper())
        or any(word in name.upper() for word in SECRET_WORDS)
        or name.upper().endswith("_FILE")
    )


def verify_container(
    environment: Mapping[str, str] = os.environ,
    *,
    read: Callable[[str], str] = lambda path: Path(path).read_text(),
    exists: Callable[[str], bool] = os.path.lexists,
    uid: Callable[[], int] = os.getuid,
    temporary: Callable[[], str] = tempfile.gettempdir,
):
    """Refuse to start outside the dedicated container: the readers default to the real ones and tests pass fakes."""
    if environment.get("SOCIFY_ISOLATED_ANALYSIS_CONTAINER") != "1":
        raise RuntimeError("Analysis service requires a dedicated credential-free container")
    forbidden = forbidden_settings(environment)
    if forbidden:
        raise RuntimeError(f"Analysis service requires a dedicated credential-free container; remove {', '.join(forbidden)}")
    if uid() == 0:
        raise RuntimeError("Analysis service must be unprivileged and have no data mount")
    mounted = [directory for directory in PRIVATE_DIRECTORIES if exists(directory)]
    if mounted:
        raise RuntimeError(f"Analysis service must be unprivileged and have no data mount; remove {', '.join(mounted)}")
    mounts = read("/proc/self/mountinfo").splitlines()
    if not any(line.split()[4] == "/" and "ro" in line.split()[5].split(",") for line in mounts):
        raise RuntimeError("Analysis service requires a read-only root filesystem")
    routes = read("/proc/net/route").splitlines()[1:]
    if any(line.split()[1] == "00000000" for line in routes if len(line.split()) > 2):
        raise RuntimeError("Analysis service must have no default network route")
    scratch_roots = (Path(temporary()), Path("/dev") / "shm")
    if scratch_roots[0] != Path("/") / "tmp":
        raise RuntimeError("Analysis service requires its dedicated temporary mount")
    for root in scratch_roots:
        records = [line.split() for line in mounts if line.split()[4] == root.as_posix()]
        if (
            len(records) != 1
            or records[0][3] != "/"
            or records[0][records[0].index("-") + 1] != "tmpfs"
            or not {"noexec", "nosuid", "nodev"} <= set(records[0][5].split(","))
        ):
            raise RuntimeError("Analysis scratch storage must use dedicated hardened tmpfs mounts")
    return scratch_roots


def verify_ipc_directory(directory: Path) -> None:
    """The socket's directory: a real directory (never a link to somewhere else), owned by this service or shared with
    one of its groups by the operator who started it, and never open to other users."""
    metadata = os.lstat(directory)
    if not stat.S_ISDIR(metadata.st_mode):
        raise RuntimeError("Analysis IPC storage must be a directory, not a link or another file")
    if metadata.st_uid == os.getuid():
        return  # The service sets its own directory's mode below: 0770 while binding, then 0550.
    if metadata.st_gid not in os.getgroups():
        raise RuntimeError("Analysis IPC storage must belong to this service or share its group")
    if metadata.st_mode & 0o007:
        raise RuntimeError("Analysis IPC storage must not be accessible to other users")


@contextmanager
def singleton(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size or metadata.st_mode & 0o222 or metadata.st_uid != os.getuid():
            raise RuntimeError("Analysis lease must be an empty immutable-access regular file")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


# Requests that may wait while one job runs; the next one is told the service is busy. A queued request costs no
# memory here: a large body stays unread in its socket until the job thread takes it.
QUEUE_SIZE = 4
# A requester sends its message as soon as it connects; one that has not sent the length by then is dropped.
SIZE_SECONDS = 2.0
# Messages up to this size (a ping is 33 bytes) are read and parsed on the accept thread.
SMALL_MESSAGE = 256
# A requester waits for its job's budget plus 5 s (socify.analysis_transport.remote_artifacts); later, nobody is
# waiting for the answer.
STALE_MARGIN_SECONDS = 5
# A job running this long past the report budget is stuck: pings go unanswered so the health check reports it.
OVERRUN_MARGIN_SECONDS = 30


@dataclass
class Request:
    stream: socket.socket
    size: int
    arrived: float
    # The parsed message when it was small enough to read on the accept thread; None while the body is still unread.
    message: Any = None


class JobClock:
    """When the running job started (time.monotonic()), None between jobs; written by the job thread only."""

    def __init__(self) -> None:
        self.started: float | None = None

    def overrun(self) -> bool:
        started = self.started
        return started is not None and time.monotonic() - started > report_timeout() + OVERRUN_MARGIN_SECONDS


def _is_ping(message: Any) -> bool:
    return isinstance(message, dict) and message.get("operation") == "ping"


def _drain(stream: socket.socket, size: int, deadline: float) -> bool:
    """Read and discard a body the service will not run, so the requester finishes sending and reads the answer."""
    remaining = size
    while remaining:
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        stream.settimeout(left)
        chunk = stream.recv(min(65536, remaining))
        if not chunk:
            return False
        remaining -= len(chunk)
    return True


def admit(stream: socket.socket, jobs: queue.Queue, clock: JobClock) -> None:
    """One connection on the accept thread: answer a ping, queue a request, or say the service is busy."""
    queued = False
    try:
        stream.settimeout(SIZE_SECONDS)
        arrived = time.monotonic()
        size = receive_size(stream, MAX_REQUEST)
        message = receive_body(stream, size) if size <= SMALL_MESSAGE else None
        if _is_ping(message):
            if message != {"operation": "ping", "payload": {}}:
                raise ValueError("Invalid analysis ping")
            # The health check: answer with the version and touch no file or scratch storage; a stuck job stays silent.
            if not clock.overrun():
                send(stream, {"version": VERSION}, MAX_RESPONSE)
            return
        try:
            jobs.put_nowait(Request(stream, size, arrived, message))
            queued = True
        except queue.Full:
            if message is not None or _drain(stream, size, arrived + SIZE_SECONDS):
                send(stream, {"error": BUSY}, MAX_RESPONSE)
    except (ValueError, TypeError, OSError, TimeoutError, RecursionError):
        with suppress(OSError):
            send(stream, {"error": "ISOLATED_ANALYSIS_FAILED"}, MAX_RESPONSE)
    finally:
        if not queued:
            with suppress(OSError):
                stream.close()


def crash(error: BaseException) -> None:
    """End the process when the accept thread fails: a service that runs but can no longer be reached would otherwise
    look alive. Compose restarts the container."""
    traceback.print_exception(error, file=sys.stderr)
    sys.stderr.flush()
    os._exit(70)


def accept_loop(server: socket.socket, jobs: queue.Queue, clock: JobClock, on_crash: Callable[[BaseException], None] = crash) -> None:
    try:
        while True:
            stream, _ = server.accept()
            admit(stream, jobs, clock)
    except BaseException as error:
        # Whatever stopped the loop, the service can no longer be reached, so the process ends.
        on_crash(error)


def run_request(request: Request, clock: JobClock, scratch_roots, waiting):
    """Run one queued request on the job thread; returns the report process prepared for the next one."""
    with request.stream as stream:
        stream.settimeout(report_timeout() + 10)
        try:
            message = request.message if request.message is not None else receive_body(stream, request.size)
            if not isinstance(message, dict) or set(message) != {"operation", "payload"} or not isinstance(message["operation"], str):
                raise ValueError("Invalid analysis operation")
            operation = message["operation"]
            if operation not in ANALYSIS_OPERATIONS:
                raise ValueError("Unknown analysis operation")
            budget = report_timeout() if operation == "report" else 30
            if time.monotonic() - request.arrived >= budget + STALE_MARGIN_SECONDS:
                # The requester has given up (its socket timeout has passed): run nothing for nobody.
                return waiting
            formats = (
                list(FORMATS)
                if operation == "report"
                else [{"sample": "analysis", "probe": "probe", "yara_validation": "validation", "triage": "triage"}[operation]]
            )
            # A report takes the waiting process; any other job stops it, since scratch storage is cleared after
            # every job and the waiting process keeps its directory there.
            if operation == "report":
                child, waiting = waiting, None
            else:
                child, waiting = None, stop_process(waiting)
            clock.started = time.monotonic()
            try:
                files = compute_artifacts(message["payload"], operation, formats, budget, isolated_container=True, child=child)
            finally:
                clock.started = None
                stop_process(child)
                clear_scratch(scratch_roots)
                waiting = prepared_report_process()
            send(stream, {"files": {kind: base64.b64encode(content).decode() for kind, content in files.items()}}, MAX_RESPONSE)
        except (ValueError, TypeError, OSError, TimeoutError, RecursionError):
            with suppress(OSError):
                send(stream, {"error": "ISOLATED_ANALYSIS_FAILED"}, MAX_RESPONSE)
    return waiting


def serve_jobs(jobs: queue.Queue, clock: JobClock, scratch_roots) -> None:
    waiting = prepared_report_process()
    while True:
        waiting = run_request(jobs.get(), clock, scratch_roots, waiting)


def main():
    # A budget that is not a whole number within its bounds stops the service here, naming the variable.
    for name in ANALYSIS_LIMITS:
        analysis_limit(name)
    scratch_roots = verify_container()
    if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:
        raise RuntimeError("Unable to protect analysis coordinator memory")
    path = Path("/analysis-ipc/analysis.sock")
    verify_ipc_directory(path.parent)
    os.umask(0o007)
    with singleton(path.parent / "analysis.lock"), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        if any(entry.name not in {"analysis.sock", "analysis.lock"} for entry in path.parent.iterdir()):
            raise RuntimeError("Unexpected files in analysis IPC storage; refusing to expose them to analysis jobs")
        with suppress(PermissionError):
            path.parent.chmod(0o770)
        path.unlink(missing_ok=True)
        server.bind(str(path))
        path.chmod(0o660)
        server.listen(8)
        with suppress(PermissionError):
            path.parent.chmod(0o550)
        deadline = time.monotonic() + 30
        while os.access(path.parent, os.W_OK):
            if time.monotonic() >= deadline:
                raise RuntimeError("Analysis IPC directory must be read-only before accepting work")
            time.sleep(0.05)
        clear_scratch(scratch_roots)
        jobs: queue.Queue = queue.Queue(maxsize=QUEUE_SIZE)
        clock = JobClock()
        threading.Thread(target=accept_loop, args=(server, jobs, clock), name="analysis-accept", daemon=True).start()
        serve_jobs(jobs, clock, scratch_roots)


def prepared_report_process():
    """Start the next report's isolated process ahead of its request (it imports its engine, then waits on stdin with no
    request, limit or privilege beyond its own scratch directory). None when it cannot start; the request then starts
    its own process as before."""
    try:
        return AnalysisChild("report", isolated_container=True)
    except OSError:
        return None


def stop_process(child):
    """Stop a waiting or finished analysis process and remove its scratch directory; always None."""
    if child is not None:
        with suppress(OSError):
            child.close()
    return None


def clear_scratch(scratch_roots):
    try:
        for scratch in scratch_roots:
            for entry in scratch.iterdir():
                if entry.is_dir() and not entry.is_symlink():
                    entry.chmod(0o700)
                    for root_path, directories, _files in os.walk(entry, followlinks=False):
                        for name in directories:
                            child = Path(root_path) / name
                            if not child.is_symlink():
                                child.chmod(0o700)
                    shutil.rmtree(entry)
                else:
                    entry.unlink()
    except OSError as exc:
        raise RuntimeError("Scratch isolation could not be restored; refusing subsequent cases") from exc


if __name__ == "__main__":
    main()
