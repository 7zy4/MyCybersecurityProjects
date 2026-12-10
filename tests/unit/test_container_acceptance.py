"""The container acceptance scripts check what they report: the outage check waits for the state it asserts, the
restart names the services it restarted, the evidence comparison has evidence to compare, and the analysis journey
leaves no file behind in the service it runs in."""

import ast
from pathlib import Path

import pytest

from tests.container.verify_recovery import OUTAGE, evidence_digests, restarted_services, same_session, totp_code, wait_for_outage_backoff

ROOT = Path(__file__).parents[2]


def _reads(*states: dict):
    """A job endpoint that answers each state in turn and then keeps answering the last one."""
    answers = list(states)

    def read() -> dict:
        return answers.pop(0) if len(answers) > 1 else answers[0]

    return read


QUEUED = {"state": "queued", "attempts": 0, "error_code": None, "available_at": None}
# The claim has counted the attempt; the worker is still trying the analysis socket.
CLAIMED = {"state": "processing", "attempts": 1, "error_code": None, "available_at": None}
BACKED_OFF = {"state": "queued", "attempts": 1, "error_code": OUTAGE, "available_at": "2030-01-01T10:00:05Z"}


def test_the_outage_check_waits_past_the_claim_until_the_worker_writes_the_outage_back():
    read = _reads(QUEUED, CLAIMED, CLAIMED, CLAIMED, BACKED_OFF)
    assert wait_for_outage_backoff(read, timeout=5, interval=0) == BACKED_OFF


def test_the_outage_check_gives_up_at_its_deadline_when_the_outage_is_never_written():
    with pytest.raises(TimeoutError, match="did not observe the isolated backend outage"):
        wait_for_outage_backoff(_reads(QUEUED, CLAIMED), timeout=0.05, interval=0.01)


@pytest.mark.parametrize(
    "written",
    [
        {**BACKED_OFF, "state": "failed"},
        {**BACKED_OFF, "available_at": None},
    ],
)
def test_the_outage_check_refuses_an_outage_that_was_not_put_back_in_the_queue_for_later(written):
    with pytest.raises(AssertionError):
        wait_for_outage_backoff(_reads(CLAIMED, written), timeout=5, interval=0)


def test_the_retained_digest_check_needs_evidence_to_compare():
    assert evidence_digests({"evidence": [{"id": 4, "sha256": "ab" * 32}]}) == {4: "ab" * 32}
    with pytest.raises(AssertionError, match="no evidence"):
        evidence_digests({"evidence": []})


IDENTITY = {"user": {"id": 2, "role": "admin"}, "permissions": ["cases.read"], "csrf_token": "token.1700000000.sig", "session_restriction": None}


def test_the_session_check_ignores_what_changes_on_every_call_and_catches_a_lost_or_changed_session():
    # The CSRF token is signed with the time of each call, and a security notice is shown once.
    assert same_session(IDENTITY, {**IDENTITY, "csrf_token": "token.1700000042.sig", "security_notice": {"kind": "password_changed"}})
    assert not same_session(IDENTITY, {**IDENTITY, "user": {"id": 3, "role": "admin"}})
    assert not same_session(IDENTITY, {**IDENTITY, "session_restriction": "password_change"})
    assert not same_session(IDENTITY, {**IDENTITY, "permissions": []})


def test_the_restart_names_every_service_whose_container_started_again():
    before = {"ingress": "t1", "socify": "t1", "autopsy-worker": "t1", "migrate": "t0"}
    after = {"ingress": "t2", "socify": "t2", "autopsy-worker": "t3", "migrate": "t0", "backup": "t2"}
    assert restarted_services(before, after) == ["autopsy-worker", "backup", "ingress", "socify"]


def _result_keys(tree: ast.Module) -> set[str]:
    return {
        key.value for node in ast.walk(tree) if isinstance(node, ast.Dict) for key in node.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)
    }


def test_the_recovery_result_states_no_fixed_service_count():
    keys = _result_keys(ast.parse((ROOT / "tests" / "container" / "verify_recovery.py").read_text(encoding="utf-8")))
    assert "services_restarted" in keys
    assert not {key for key in keys if any(number in key for number in ("five", "six", "seven"))}


@pytest.mark.documentation
def test_the_contribution_guide_names_the_services_the_recovery_check_lists():
    """The guide describes the recovery result as it is: the names of the services that started again, not a count."""
    guide = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    keys = _result_keys(ast.parse((ROOT / "tests" / "container" / "verify_recovery.py").read_text(encoding="utf-8")))
    assert "services_restarted" in keys and "(`services_restarted`)" in guide
    assert "all_five_services_restarted" not in guide


def test_the_analysis_journey_writes_no_file_in_the_service_and_names_none():
    tree = ast.parse((ROOT / "tests" / "container" / "verify_autopsy.py").read_text(encoding="utf-8"))
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    called = {node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "") for node in ast.walk(tree) if isinstance(node, ast.Call)}
    # The PDF's digest is checked in the script; a copy left in the service's /tmp is read by nobody.
    assert "tempfile" not in imported
    assert not called & {"open", "fdopen", "mkstemp", "write_bytes", "write_text"}
    assert not {key for key in _result_keys(tree) if key.endswith("_artifact")}


@pytest.mark.parametrize(
    ("secret", "moment"),
    [("JBSWY3DPEHPK3PXP", 0), ("JBSWY3DPEHPK3PXP", 1_893_456_029), ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1_893_456_030), ("jbswy3dpehpk3pxp", 59)],
)
def test_the_recovery_check_computes_the_code_the_server_checks(secret, moment):
    from socify.security import totp_code as server_code

    # The script's own copy, used where the application's packages are not installed, gives the server's code.
    assert totp_code(secret, moment) == server_code(secret, moment)
    # RFC 6238's SHA-1 test secret at 59 seconds: the eight-digit 94287082, cut to six.
    assert totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59) == "287082"


def test_the_recovery_check_imports_nothing_from_the_application():
    tree = ast.parse((ROOT / "tests" / "container" / "verify_recovery.py").read_text(encoding="utf-8"))
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    # The container job runs it with the standard library only: the shared bounded wait is the one module of this repository.
    assert {name for name in imported if name.split(".")[0] in {"socify", "scripts", "flask"}} == set()
    assert {name for name in imported if name.startswith("tests")} == {"tests.waiting"}
