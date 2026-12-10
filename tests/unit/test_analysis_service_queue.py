"""The analysis service's start-up guard, and its accept thread: pings answered during a job, a bounded queue with an
honest busy answer, stale requests dropped, a stuck job reported and a failed accept thread ending the process."""

import base64
import queue
import socket
import subprocess  # nosec B404  # a fixed Python child, to watch the process end
import sys
import threading
import time
from pathlib import Path

import pytest

from scripts import run_analysis_service as service
from socify.analysis_transport import BUSY, MAX_REQUEST, MAX_RESPONSE, AnalysisUnavailableError, ping, receive, remote_artifacts, send
from socify.version import VERSION
from tests.conftest import linux_only

ROOT = Path(__file__).parents[2]

# The environment of the analysis container as Compose and the image give it.
CONTAINER = {
    "PATH": "/venv/bin:/usr/local/bin:/usr/bin:/bin",
    "HOME": "/nonexistent",
    "HOSTNAME": "analysis",
    "LANG": "C.UTF-8",
    "GPG_KEY": "7169605F62C751356D054A26A821E680E5FA6305",  # pragma: allowlist secret - the base image's public signing key id
    "PYTHON_VERSION": "3.12.11",
    "PYTHON_SHA256": "c30bb24b7f1e9a19b11b55a546434f74e739bb4c271a3e3a80ff4380d49f7adb",  # pragma: allowlist secret - a published checksum
    "SOCIFY_ENV": "production",
    "SOCIFY_HOST": "0.0.0.0",  # noqa: S104 - the image's value, read here as text
    "SOCIFY_PORT": "5000",
    "SOCIFY_ISOLATED_ANALYSIS_CONTAINER": "1",
    "SOCIFY_ANALYSIS_TIMEOUT_SECONDS": "50",
    "SOCIFY_ANALYSIS_CPU_SECONDS": "40",
}
MOUNTINFO = "\n".join(
    [
        "1 0 0:1 / / ro,relatime - overlay overlay ro",
        "2 1 0:2 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=131072k",
        "3 1 0:3 / /dev/shm rw,nosuid,nodev,noexec - tmpfs shm rw,size=65536k",
        "4 1 0:4 / /analysis-ipc rw,relatime - ext4 /dev/sda1 rw",
    ]
)
ROUTES = "Iface\tDestination\tGateway\tFlags\n"


def _verify(environment=None, *, files=None, existing=(), uid=10001, temporary="/tmp"):  # noqa: S108 - the container's path, never opened
    readers = {"/proc/self/mountinfo": MOUNTINFO, "/proc/net/route": ROUTES, **(files or {})}
    return service.verify_container(
        CONTAINER if environment is None else environment,
        read=readers.__getitem__,
        exists=lambda path: path in existing,
        uid=lambda: uid,
        temporary=lambda: temporary,
    )


def test_the_container_as_compose_starts_it_is_accepted():
    assert [root.as_posix() for root in _verify()] == ["/tmp", "/dev/shm"]  # noqa: S108 - the container's mount points, compared as text


@pytest.mark.parametrize(
    "name",
    [
        "SOCIFY_SECRET_KEY",
        "SOCIFY_SECRET_KEY_FILE",
        "SOCIFY_CREDENTIAL_KEY",
        "SOCIFY_CREDENTIAL_KEY_FILE",
        "SOCIFY_CREDENTIAL_KEY_PREVIOUS",
        "SOCIFY_CREDENTIAL_KEY_PREVIOUS_FILE",
        "SOCIFY_BACKUP_KEY",
        "SOCIFY_BACKUP_KEY_FILE",
        "SOCIFY_METRICS_TOKEN",
        "SOCIFY_AI_API_KEY",
        "SOCIFY_SMTP_PASSWORD",
        "SOCIFY_EGRESS_WEBHOOK_SECRET_PAGER",
        "SOCIFY_CONNECTOR_EDR_CLIENT_SECRET",
        "SOCIFY_ENRICH_VIRUSTOTAL_KEY",
        "SOCIFY_DATABASE",
        "SOCIFY_OUTBOX_DATABASE",
        "GITHUB_TOKEN",
        "PGPASSWORD",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        # The file form of a setting whose name carries none of the words above, such as one added later.
        "SOCIFY_CONNECTOR_CERTIFICATE_FILE",
        "socify_secret_key",
    ],
)
def test_every_secret_or_database_setting_is_refused_by_name(name):
    with pytest.raises(RuntimeError, match=f"credential-free container; remove {name}$"):
        _verify({**CONTAINER, name: "x"})


def test_the_container_flag_is_required():
    environment = dict(CONTAINER)
    del environment["SOCIFY_ISOLATED_ANALYSIS_CONTAINER"]
    with pytest.raises(RuntimeError, match="dedicated credential-free container$"):
        _verify(environment)


@pytest.mark.parametrize("directory", ["/data", "/outbox", "/backups"])
def test_a_database_outbox_or_backup_mount_is_refused(directory):
    with pytest.raises(RuntimeError, match=f"no data mount; remove {directory}$"):
        _verify(existing={directory})


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"uid": 0}, "must be unprivileged"),
        ({"files": {"/proc/self/mountinfo": MOUNTINFO.replace("/ / ro,relatime", "/ / rw,relatime")}}, "read-only root filesystem"),
        ({"files": {"/proc/net/route": ROUTES + "eth0\t00000000\t0100A8C0\t0003\n"}}, "no default network route"),
        ({"temporary": "/var/tmp"}, "dedicated temporary mount"),  # noqa: S108 - a path compared as text, never opened
        ({"files": {"/proc/self/mountinfo": MOUNTINFO.replace("rw,nosuid,nodev,noexec - tmpfs tmpfs", "rw,nosuid,nodev - tmpfs tmpfs")}}, "hardened tmpfs"),
        ({"files": {"/proc/self/mountinfo": MOUNTINFO.replace("- tmpfs shm", "- ext4 shm")}}, "hardened tmpfs"),
        ({"files": {"/proc/self/mountinfo": MOUNTINFO.replace("3 1 0:3 / /dev/shm", "3 1 0:3 /sub /dev/shm")}}, "hardened tmpfs"),
    ],
)
def test_each_isolation_condition_is_refused_on_its_own(change, message):
    with pytest.raises(RuntimeError, match=message):
        _verify(**change)


@pytest.fixture
def listening(tmp_path):
    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("Unix sockets are not available here")
    path = tmp_path / "analysis.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(8)
    jobs: queue.Queue = queue.Queue(maxsize=service.QUEUE_SIZE)
    clock = service.JobClock()
    crashes: list[BaseException] = []
    threading.Thread(target=service.accept_loop, args=(server, jobs, clock, crashes.append), daemon=True).start()
    yield str(path), jobs, clock, crashes
    server.close()


# How long a ping that must be answered may take. The failure these tests guard against is a ping held for the whole
# job, tens of seconds, so this bound stays well under it and leaves a busy runner room to schedule the accept thread.
ANSWER_CEILING = 5.0


@linux_only
def test_a_ping_is_answered_at_once_while_a_job_runs(listening):
    path, _jobs, clock, crashes = listening
    clock.started = time.monotonic()
    started = time.monotonic()
    assert ping(path, timeout=ANSWER_CEILING) == VERSION
    assert time.monotonic() - started < ANSWER_CEILING and crashes == []


@linux_only
def test_a_malformed_ping_is_refused_on_the_accept_thread(listening):
    path, jobs, _clock, crashes = listening
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(path)
        send(client, {"operation": "ping", "payload": {"files": 1}}, MAX_REQUEST)
        assert receive(client, MAX_RESPONSE) == {"error": "ISOLATED_ANALYSIS_FAILED"}
    assert jobs.empty() and crashes == []


@linux_only
def test_a_stuck_job_leaves_the_ping_unanswered(listening, monkeypatch):
    path, _jobs, clock, _crashes = listening
    monkeypatch.setenv("SOCIFY_ANALYSIS_TIMEOUT_SECONDS", "20")
    clock.started = time.monotonic() - (20 + service.OVERRUN_MARGIN_SECONDS + 1)
    # Silence is expected here, so a short wait proves it as well as a long one.
    assert ping(path, timeout=1.0) is None
    clock.started = time.monotonic() - 20
    assert ping(path, timeout=ANSWER_CEILING) == VERSION


@linux_only
@pytest.mark.parametrize("size", [10, 2 * 1024 * 1024])
def test_a_request_beyond_the_queue_is_told_the_service_is_busy_and_never_run(listening, size):
    path, jobs, _clock, crashes = listening
    held = [object() for _ in range(service.QUEUE_SIZE)]
    for item in held:
        jobs.put_nowait(item)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(path)
        send(client, {"operation": "sample", "payload": {}}, MAX_REQUEST)
        assert receive(client, MAX_RESPONSE) == {"error": BUSY}
    # A small body and one far larger than the socket buffers: the requester finishes sending and reads the answer.
    with pytest.raises(AnalysisUnavailableError, match="busy; try again"):
        remote_artifacts(path, {"bytes": "x" * size}, "sample", ["analysis"], 1)
    assert [jobs.get_nowait() for _ in range(service.QUEUE_SIZE)] == held and jobs.empty() and crashes == []


def _queued(listening, payload):
    """Send a request through the accept thread and return it as the job thread will take it, with the client socket."""
    path, jobs, _clock, _crashes = listening
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5)
    client.connect(path)
    send(client, payload, MAX_REQUEST)
    return jobs.get(timeout=5), client


@linux_only
def test_a_queued_request_is_run_once_by_the_job_thread(listening, monkeypatch):
    calls = []
    monkeypatch.setattr(service, "compute_artifacts", lambda *arguments, **options: calls.append(arguments) or {"analysis": b"retained result"})
    monkeypatch.setattr(service, "clear_scratch", lambda roots: None)
    monkeypatch.setattr(service, "prepared_report_process", lambda: None)
    clock = service.JobClock()
    # A body larger than the accept thread reads stays in the socket until the job thread takes it.
    request, client = _queued(listening, {"operation": "sample", "payload": {"bytes": "x" * 4096}})
    assert request.message is None and request.size > service.SMALL_MESSAGE
    assert service.run_request(request, clock, [], None) is None
    answer = receive(client, MAX_RESPONSE)
    assert base64.b64decode(answer["files"]["analysis"]) == b"retained result"
    assert len(calls) == 1 and calls[0][1:] == ("sample", ["analysis"], 30) and clock.started is None
    client.close()


@linux_only
def test_a_request_older_than_its_requester_waits_is_dropped_unrun(listening, monkeypatch):
    calls = []
    monkeypatch.setattr(service, "compute_artifacts", lambda *arguments, **options: calls.append(arguments) or {})
    request, client = _queued(listening, {"operation": "sample", "payload": {}})
    request.arrived -= 30 + service.STALE_MARGIN_SECONDS
    waiting = object()
    assert service.run_request(request, service.JobClock(), [], waiting) is waiting
    assert calls == [] and client.recv(16) == b""
    client.close()


@linux_only
def test_a_failed_accept_thread_ends_the_process():
    script = (
        "import queue, threading\n"
        "from scripts import run_analysis_service as service\n"
        "class Broken:\n"
        "    def accept(self):\n"
        "        raise RuntimeError('accept failed')\n"
        "threading.Thread(target=service.accept_loop, args=(Broken(), queue.Queue(), service.JobClock()), daemon=True).start()\n"
        "queue.Queue().get(timeout=60)\n"
    )
    # A fixed child running this repository's own module; it must end on its own long before the main thread's wait.
    started = time.monotonic()
    finished = subprocess.run([sys.executable, "-c", script], cwd=ROOT, capture_output=True, text=True, timeout=45, check=False)  # noqa: S603 # nosec B603
    assert finished.returncode == 70 and "accept failed" in finished.stderr
    assert time.monotonic() - started < 40
