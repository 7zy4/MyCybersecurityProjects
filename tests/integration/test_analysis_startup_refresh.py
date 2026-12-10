"""A rebuilt development image must not strand startup behind its old container."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from tests.conftest import linux_only

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/start_analysis.sh"


@linux_only
@pytest.mark.parametrize(
    ("refresh", "different_mount", "stop_fails", "replaced"),
    [(True, False, False, True), (False, False, False, False), (True, True, False, False), (True, False, True, False)],
)
def test_rebuild_only_replaces_expected_backend(tmp_path, refresh, different_mount, stop_fails, replaced):
    directory = tmp_path / "ipc"
    directory.mkdir()
    sentinel = directory / "retained-evidence"
    sentinel.write_text("preserved")
    trace = tmp_path / "docker-calls.jsonl"
    docker = tmp_path / "docker"
    docker.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "args = sys.argv[1:]\n"
        "with open(os.environ['TRACE'], 'a') as output: output.write(json.dumps(args) + '\\n')\n"
        "if args[:2] == ['image', 'inspect']: print('new-image')\n"
        "elif args[:2] == ['container', 'inspect'] and '--format' in args:\n"
        "    query = args[args.index('--format') + 1]\n"
        "    print(os.environ['MOUNT'] if '.Mounts' in query else 'old-image')\n"
        "elif args[0] == 'stop' and os.environ['STOP_FAILS'] == '1': sys.exit(9)\n"
        "elif args[0] == 'run': sys.exit(17)\n"
    )
    docker.chmod(0o700)
    environment = {
        **os.environ,
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "TRACE": str(trace),
        "MOUNT": str(tmp_path / "other" if different_mount else directory),
        "STOP_FAILS": str(int(stop_fails)),
        "SOCIFY_ANALYSIS_CONTAINER_NAME": "socify-test-analysis",
        "SOCIFY_ANALYSIS_IPC_DIRECTORY": str(directory),
        "SOCIFY_ANALYSIS_REFRESH_IMAGE": str(int(refresh)),
    }
    result = subprocess.run(["bash", str(SCRIPT)], env=environment, capture_output=True, text=True, check=False)  # noqa: S603,S607
    calls = [json.loads(line) for line in trace.read_text().splitlines()]
    operations = [call[0] for call in calls]
    assert sentinel.read_text() == "preserved"
    if replaced:
        assert result.returncode == 17  # Reached replacement startup, not the stale-image guard.
        assert operations.index("stop") < operations.index("rm") < operations.index("run")
        assert ["stop", "--time", "30", "socify-test-analysis"] in calls
        assert ["rm", "socify-test-analysis"] in calls
    else:
        assert result.returncode != 0
        assert "rm" not in operations and "run" not in operations
        if different_mount or not refresh:
            assert "stop" not in operations


# A docker stand-in for one existing (or absent) backend container. Every call is traced; "run" starts nothing and ends
# with 17, so a test sees how far the launcher got.
_BACKEND = (
    "#!/usr/bin/env python3\n"
    "import json, os, sys\n"
    "args = sys.argv[1:]\n"
    "with open(os.environ['TRACE'], 'a') as output: output.write(json.dumps(args) + '\\n')\n"
    "if args[:2] == ['image', 'inspect']: print('current-image')\n"
    "elif args[:2] == ['container', 'inspect']:\n"
    "    if os.environ['CONTAINER'] == 'absent': sys.exit(1)\n"
    "    if '--format' in args:\n"
    "        query = args[args.index('--format') + 1]\n"
    "        if '.Mounts' in query: print(os.environ['MOUNT'])\n"
    "        elif '.Config.Env' in query: print(os.environ['CONTAINER_ENV'])\n"
    "        elif '.State.Running' in query: print('true')\n"
    "        else: print('current-image')\n"
    "elif args[0] == 'run': sys.exit(17)\n"
)


def _launch(tmp_path, *, container="running", container_env="PATH=/venv/bin", socket_present=False, budgets=None):
    import socket

    directory = tmp_path / "ipc"
    directory.mkdir()
    if socket_present:
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(directory / "analysis.sock"))
    trace = tmp_path / "docker-calls.jsonl"
    docker = tmp_path / "docker"
    docker.write_text(_BACKEND)
    docker.chmod(0o700)
    environment = {name: value for name, value in os.environ.items() if name not in {"SOCIFY_ANALYSIS_TIMEOUT_SECONDS", "SOCIFY_ANALYSIS_CPU_SECONDS"}}
    environment.update(
        {
            "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
            "TRACE": str(trace),
            "MOUNT": str(directory),
            "CONTAINER": container,
            "CONTAINER_ENV": container_env,
            "SOCIFY_ANALYSIS_CONTAINER_NAME": "socify-test-analysis",
            "SOCIFY_ANALYSIS_IPC_DIRECTORY": str(directory),
            **(budgets or {}),
        }
    )
    try:
        result = subprocess.run(["bash", str(SCRIPT)], env=environment, capture_output=True, text=True, check=False)  # noqa: S603,S607
    finally:
        if socket_present:
            listener.close()
    calls = [json.loads(line) for line in trace.read_text().splitlines()]
    return result, calls, directory


@linux_only
def test_a_running_current_backend_with_its_socket_is_reused(tmp_path):
    result, calls, directory = _launch(tmp_path, socket_present=True)
    assert result.returncode == 0 and result.stdout.strip() == str(directory / "analysis.sock")
    assert not {call[0] for call in calls} & {"stop", "rm", "run"}


@linux_only
def test_a_running_backend_without_its_socket_is_replaced_and_says_why(tmp_path):
    result, calls, directory = _launch(tmp_path)
    # Reached the start of a new backend instead of stopping silently at the missing socket.
    assert result.returncode == 17, result.stderr
    assert f"its socket {directory / 'analysis.sock'} is missing" in result.stderr
    operations = [call[0] for call in calls]
    assert operations.index("stop") < operations.index("rm") < operations.index("run")


@linux_only
@pytest.mark.parametrize("budgets", [{}, {"SOCIFY_ANALYSIS_TIMEOUT_SECONDS": "300", "SOCIFY_ANALYSIS_CPU_SECONDS": "240"}])
def test_the_backend_runs_with_the_report_budgets_the_server_was_given(tmp_path, budgets):
    result, calls, _directory = _launch(tmp_path, container="absent", budgets=budgets)
    assert result.returncode == 17, result.stderr
    run = next(call for call in calls if call[0] == "run")
    passed = [run[index + 1] for index, argument in enumerate(run) if argument == "--env"]
    assert passed == [f"{name}={value}" for name, value in budgets.items()]


@linux_only
@pytest.mark.parametrize(
    ("running", "replaced"),
    [
        ("SOCIFY_ANALYSIS_TIMEOUT_SECONDS=300\nSOCIFY_ANALYSIS_CPU_SECONDS=240", False),
        ("SOCIFY_ANALYSIS_CPU_SECONDS=240\nSOCIFY_ANALYSIS_TIMEOUT_SECONDS=300", False),
        ("PATH=/venv/bin", True),
        ("SOCIFY_ANALYSIS_TIMEOUT_SECONDS=50\nSOCIFY_ANALYSIS_CPU_SECONDS=240", True),
    ],
)
def test_a_running_backend_started_with_other_budgets_is_replaced(tmp_path, running, replaced):
    budgets = {"SOCIFY_ANALYSIS_TIMEOUT_SECONDS": "300", "SOCIFY_ANALYSIS_CPU_SECONDS": "240"}
    result, calls, _directory = _launch(tmp_path, container_env=running, socket_present=True, budgets=budgets)
    operations = [call[0] for call in calls]
    if replaced:
        assert result.returncode == 17, result.stderr
        assert operations.index("stop") < operations.index("rm") < operations.index("run")
    else:
        assert result.returncode == 0 and not {"stop", "rm", "run"} & set(operations)
