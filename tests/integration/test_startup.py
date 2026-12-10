import io
import json
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest

from scripts import analysis_image, start_demo
from scripts.prepare_demo import TEAM, provision
from tests.conftest import linux_only


def old_incomplete(directory, handles=None):
    directory.mkdir()
    emails = [f"{handle}@socify.test" for handle in handles or [handle for handle, _name, _name_en, _role in TEAM]]
    (directory / "accounts.json").write_text(json.dumps([{"email": email} for email in emails]))
    (directory / "runtime.env").write_text("Synthetic retained keys")
    with closing(sqlite3.connect(directory / "socify.db")) as database, database:
        database.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT)")
        database.execute("CREATE TABLE demo_accounts(user_id INTEGER)")
        for index, email in enumerate(emails, 1):
            database.execute("INSERT INTO users VALUES (?,?)", (index, email))
            database.execute("INSERT INTO demo_accounts VALUES (?)", (index,))


# A seeder from before the team administrator joined the demo made four accounts; its failed run is recognized too.
@pytest.mark.parametrize("handles", [None, ["manager", "analyst", "responder", "reviewer"]])
def test_failed_legacy_demo_is_preserved_before_atomic_replacement(tmp_path, monkeypatch, handles):
    directory = tmp_path / "demo"
    old_incomplete(directory, handles)
    previous = (directory / "socify.db").read_bytes()

    def ready(staging):
        staging.mkdir()
        (staging / "manifest.json").write_text('{"synthetic":true}')

    monkeypatch.setattr(start_demo, "provision", ready)
    start_demo.prepare(directory)
    backups = list(tmp_path.glob("demo.incomplete-*"))
    assert len(backups) == 1
    assert (backups[0] / "socify.db").read_bytes() == previous
    assert (backups[0] / "runtime.env").read_text() == "Synthetic retained keys"
    assert json.loads((directory / "manifest.json").read_text())["synthetic"]


def test_failed_new_provision_never_publishes_a_ready_directory(tmp_path, monkeypatch):
    directory = tmp_path / "demo"

    def interrupted(staging):
        staging.mkdir()
        (staging / "retained-diagnostic").write_text("Synthetic partial state")
        raise RuntimeError("Synthetic backend outage")

    monkeypatch.setattr(start_demo, "provision", interrupted)
    with pytest.raises(RuntimeError, match="backend outage"):
        start_demo.prepare(directory)
    assert not directory.exists()
    assert len(list(tmp_path.glob(".demo.preparing-*/retained-diagnostic"))) == 1


def test_existing_non_demo_directory_is_preserved(tmp_path):
    directory = tmp_path / "demo"
    directory.mkdir()
    (directory / "evidence").write_text("Retained company evidence")
    with pytest.raises(RuntimeError, match="preserved"):
        start_demo.prepare(directory)
    assert (directory / "evidence").read_text() == "Retained company evidence"
    assert list(tmp_path.iterdir()) == [directory]


@linux_only
def test_real_demo_credentials_ignore_global_database_and_survive_restart(tmp_path, monkeypatch):
    directory = tmp_path / "demo"
    # The server-wide MFA requirement, if set where the demo runs, does not hold its saved accounts at enrolment.
    monkeypatch.setenv("SOCIFY_REQUIRE_MFA_FOR_MANAGERS", "1")
    provision(directory)
    accounts_before = (directory / "accounts.json").read_bytes()
    keys_before = (directory / "runtime.env").read_bytes()
    monkeypatch.setenv("SOCIFY_DATABASE", str(tmp_path / "different-global.db"))
    start_demo.verify_accounts(directory)
    start_demo.prepare(directory)
    start_demo.verify_accounts(directory)
    assert (directory / "accounts.json").read_bytes() == accounts_before
    assert (directory / "runtime.env").read_bytes() == keys_before
    assert not (tmp_path / "different-global.db").exists()


@linux_only
def test_a_recovered_demo_account_works_with_its_saved_password_and_the_demo_starts_again(tmp_path, monkeypatch):
    from scripts import recover_demo
    from socify import create_app

    directory = tmp_path / "demo"
    provision(directory)
    email = "manager@socify.test"
    before = next(account["password"] for account in json.loads((directory / "accounts.json").read_text(encoding="utf-8")) if account["email"] == email)
    recover_demo.main(["--directory", str(directory), "--email", email])
    password = next(account["password"] for account in json.loads((directory / "accounts.json").read_text(encoding="utf-8")) if account["email"] == email)
    assert password != before
    # The saved password is the account's own, not a temporary one: the session can work, not only open the profile.
    keys = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines() if "=" in line)
    app = create_app(
        {"DATABASE": str(directory / "socify.db"), "ENV_NAME": "development", "DEMO_MODE": True, "REQUIRE_MFA_FOR_MANAGERS": False}
        | {"SECRET_KEY": keys["SOCIFY_SECRET_KEY"], "CREDENTIAL_KEY": keys["SOCIFY_CREDENTIAL_KEY"]}
    )
    client = app.test_client()
    signed_in = client.post(
        "/api/auth/login", json={"email": email, "password": password}, headers={"X-CSRFToken": client.get("/api/auth/csrf").get_json()["csrf_token"]}
    )
    assert signed_in.status_code == 200 and signed_in.get_json()["session_restriction"] is None
    assert client.get("/api/cases").status_code == 200
    start_demo.verify_accounts(directory)


@linux_only
def test_the_demo_start_refuses_a_saved_account_whose_session_would_be_held(tmp_path):
    directory = tmp_path / "demo"
    provision(directory)
    with closing(sqlite3.connect(directory / "socify.db")) as database, database:
        database.execute("UPDATE users SET must_change_password = 1 WHERE email = 'manager@socify.test'")
    with pytest.raises(RuntimeError, match=r"did not pass real login: manager@socify\.test\. Use scripts\.recover_demo"):
        start_demo.verify_accounts(directory)


@linux_only
def test_the_demo_has_a_team_administrator_starts_with_an_mfa_account_and_recovery_takes_mfa_off(tmp_path, capsys):
    from scripts import recover_demo
    from socify import create_app

    directory = tmp_path / "demo"
    provision(directory)
    assert "; 5 accounts, 4 compact cases," in capsys.readouterr().out
    accounts = json.loads((directory / "accounts.json").read_text(encoding="utf-8"))
    # Five accounts, the team administrator first: someone can show members, roles, invitations and MFA unlock and reset.
    assert [(account["email"], account["role"]) for account in accounts] == [
        ("admin@socify.test", "admin"),
        ("manager@socify.test", "soc_manager"),
        ("analyst@socify.test", "l1_analyst"),
        ("responder@socify.test", "l2_responder"),
        ("reviewer@socify.test", "reviewer"),
    ]
    with closing(sqlite3.connect(directory / "socify.db")) as database:
        assert database.execute("SELECT COUNT(*) FROM demo_accounts").fetchone()[0] == 5
        # The demo's work is still the manager's and the analyst's, not the administrator's.
        owners = {row[0] for row in database.execute("SELECT u.email FROM incident_cases c JOIN users u ON u.id = c.assignee")}
        assert owners == {"analyst@socify.test", "manager@socify.test"}
        # Nobody approves their own request once the team has two who may: the administrator approved the manager's
        # three, and the analyst's request waits for the manager, who decides it in the demo.
        approvals = database.execute(
            "SELECT a.state, r.email, v.email FROM case_approvals a JOIN users r ON r.id = a.requested_by LEFT JOIN users v ON v.id = a.reviewed_by "
            "ORDER BY a.case_id"
        ).fetchall()
        assert approvals == [
            ("approved", "manager@socify.test", "admin@socify.test"),
            ("approved", "manager@socify.test", "admin@socify.test"),
            ("pending", "analyst@socify.test", None),
            ("approved", "manager@socify.test", "admin@socify.test"),
        ]
    keys = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines() if "=" in line)
    app = create_app(
        {"DATABASE": str(directory / "socify.db"), "ENV_NAME": "development", "DEMO_MODE": True, "REQUIRE_MFA_FOR_MANAGERS": False}
        | {"SECRET_KEY": keys["SOCIFY_SECRET_KEY"], "CREDENTIAL_KEY": keys["SOCIFY_CREDENTIAL_KEY"]}
    )
    client = app.test_client()
    administrator = accounts[0]
    signed_in = client.post(
        "/api/auth/login",
        json={"email": administrator["email"], "password": administrator["password"]},
        headers={"X-CSRFToken": client.get("/api/auth/csrf").get_json()["csrf_token"]},
    )
    assert signed_in.status_code == 200 and client.get("/api/auth/me").get_json()["permissions"] == ["*"]
    # Someone trying the demo enrolled MFA on the analyst: the next start goes on and says how to take it off.
    with closing(sqlite3.connect(directory / "socify.db")) as database, database:
        analyst = database.execute("SELECT id FROM users WHERE email = 'analyst@socify.test'").fetchone()[0]
        database.execute(
            "INSERT INTO mfa_enrollments (user_id, secret_ciphertext, enabled, updated_at) VALUES (?, 'synthetic', 1, '2026-11-02T08:00:00Z')", (analyst,)
        )
    capsys.readouterr()
    start_demo.verify_accounts(directory)
    shown = capsys.readouterr().out.splitlines()
    assert shown == [
        "MFA is enrolled on analyst@socify.test: sign-in asks for its code and the account menu cannot switch to it. "
        "To remove MFA: python -m scripts.recover_demo --email analyst@socify.test",
        "Verified real login for 5 saved demo accounts.",
    ]
    recover_demo.main(["--directory", str(directory), "--email", "analyst@socify.test"])
    assert capsys.readouterr().out.splitlines()[:2] == ["Account recovered: analyst@socify.test", "MFA removed"]
    with closing(sqlite3.connect(directory / "socify.db")) as database:
        assert database.execute("SELECT COUNT(*) FROM mfa_enrollments WHERE user_id = ?", (analyst,)).fetchone()[0] == 0
        assert database.execute("SELECT must_change_password FROM users WHERE id = ?", (analyst,)).fetchone()[0] == 0
    # Back to a plain account: the start verifies its session as it does the others', with nothing to report.
    start_demo.verify_accounts(directory)
    assert capsys.readouterr().out.splitlines() == ["Verified real login for 5 saved demo accounts."]
    # A recovery without MFA says nothing about it.
    recover_demo.main(["--directory", str(directory), "--email", "reviewer@socify.test"])
    assert "MFA removed" not in capsys.readouterr().out
    # A disabled account is refused in one line, the reason included.
    with closing(sqlite3.connect(directory / "socify.db")) as database, database:
        database.execute("UPDATE users SET is_active = 0 WHERE email = 'responder@socify.test'")
    with pytest.raises(SystemExit) as stopped:
        recover_demo.main(["--directory", str(directory), "--email", "responder@socify.test"])
    assert stopped.value.code == 2
    assert capsys.readouterr().err == "demo recovery refused: responder@socify.test: الحساب معطل؛ يلزم الرجوع إلى مسؤول الفريق\n"


@pytest.mark.documentation
def test_the_codespaces_guide_counts_the_demo_accounts_and_says_recovery_removes_mfa():
    from pathlib import Path

    guide = (Path(__file__).resolve().parents[2] / "docs" / "codespaces.md").read_text(encoding="utf-8")
    assert len(TEAM) == 5 and "خمسة حسابات (مسؤول فريق ومدير ومحلل ومستجيب ومراجع)" in guide and "أربعة حسابات" not in guide
    assert "ويحدّث `accounts.json`، ويزيل المصادقة متعددة العوامل إن فُعّلت على الحساب." in guide


def test_demo_recovery_refuses_a_mistyped_address_or_a_directory_that_is_no_demo_in_one_line(tmp_path, capsys):
    from scripts import recover_demo

    directory = tmp_path / "demo"
    directory.mkdir()
    # Not a demo yet: no manifest.
    with pytest.raises(SystemExit) as stopped:
        recover_demo.main(["--directory", str(directory), "--email", "manager@socify.test"])
    assert stopped.value.code == 2
    refusal = capsys.readouterr().err
    assert refusal.startswith(f"demo recovery refused: cannot read the demo in {directory.resolve()}: ") and refusal.count("\n") == 1
    (directory / "manifest.json").write_text('{"synthetic": false}', encoding="utf-8")
    with pytest.raises(SystemExit):
        recover_demo.main(["--directory", str(directory), "--email", "manager@socify.test"])
    assert capsys.readouterr().err == f"demo recovery refused: {directory.resolve()} is not a synthetic demo directory\n"
    (directory / "manifest.json").write_text('{"synthetic": true}', encoding="utf-8")
    (directory / "accounts.json").write_text(json.dumps([{"email": "admin@socify.test"}, {"email": "manager@socify.test"}]), encoding="utf-8")
    (directory / "runtime.env").write_text("SOCIFY_SECRET_KEY=synthetic\n", encoding="utf-8")
    # A typing mistake in the address: the refusal lists the demo's accounts.
    with pytest.raises(SystemExit) as stopped:
        recover_demo.main(["--directory", str(directory), "--email", "manger@socify.test"])
    assert stopped.value.code == 2
    accounts = directory.resolve() / "accounts.json"
    assert capsys.readouterr().err == (
        f"demo recovery refused: no account manger@socify.test in {accounts}; the demo's accounts are: admin@socify.test, manager@socify.test\n"
    )


@pytest.mark.parametrize("corrupt", [True, False])
def test_only_snapshot_corruption_triggers_an_independent_builder(monkeypatch, corrupt):
    class Build:
        stdout = io.StringIO("parent snapshot missing does not exist\n" if corrupt else "registry unavailable\n")

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def wait(self):
            return 1

    calls = []
    monkeypatch.setattr(analysis_image.subprocess, "Popen", lambda *_args, **_kwargs: Build())
    monkeypatch.setattr(analysis_image.subprocess, "run", lambda *_args, **_kwargs: SimpleNamespace(returncode=1))
    monkeypatch.setattr(analysis_image, "command", lambda arguments, **_kwargs: calls.append(arguments))
    if corrupt:
        analysis_image.build("synthetic-fingerprint")
        assert calls[0][:3] == ["docker", "buildx", "create"]
        assert calls[1][:3] == ["docker", "buildx", "build"]
        assert "--load" in calls[1]
    else:
        with pytest.raises(RuntimeError, match="image build failed"):
            analysis_image.build("synthetic-fingerprint")
        assert calls == []


def test_the_demo_waits_for_a_job_the_busy_analysis_service_sent_back_to_the_queue():
    from scripts.prepare_demo import finish_job

    states = iter(["queued", "queued", "completed"])
    passes, pauses = [], []
    # The first two passes find the analysis service busy and the job queued again; the third completes it.
    assert finish_job(lambda: passes.append(1), lambda: next(states), sleep=pauses.append) == "completed"
    assert len(passes) == 3 and pauses == [1.0, 1.0]
    # A job that ends badly is reported at once, and one that never ends gives up after its budget.
    assert finish_job(lambda: None, lambda: "failed", sleep=pauses.append) == "failed"
    assert finish_job(lambda: None, lambda: "processing", budget=0, sleep=pauses.append) == "processing"


@pytest.mark.parametrize(
    ("printed", "expected"),
    [
        ("/srv/ipc/analysis.sock\n", "/srv/ipc/analysis.sock"),
        # The launcher's progress goes to stderr; its last line on stdout is the socket.
        ("/srv/previous/analysis.sock\n/custom/ipc/analysis.sock\n", "/custom/ipc/analysis.sock"),
    ],
)
def test_the_demo_uses_the_socket_the_analysis_launcher_reports(monkeypatch, printed, expected):
    seen = []

    def launcher(arguments, **options):
        seen.append((arguments, options.get("stdout")))
        return SimpleNamespace(returncode=0, stdout=printed)

    monkeypatch.setattr(start_demo.subprocess, "run", launcher)
    assert start_demo.start_analysis() == expected
    assert seen == [(["bash", "scripts/start_analysis.sh"], start_demo.subprocess.PIPE)]


def test_the_demo_checks_and_uses_the_socket_the_launcher_started(monkeypatch):
    # Restored after the test: the demo sets it in its own process for the workers it starts.
    monkeypatch.setenv("SOCIFY_ANALYSIS_SOCKET", "/previous/ipc/analysis.sock")
    monkeypatch.setattr(start_demo, "command", lambda *_arguments, **_options: None)
    monkeypatch.setattr(analysis_image, "fingerprint", lambda: "current")
    monkeypatch.setattr(analysis_image.subprocess, "run", lambda *_arguments, **_options: SimpleNamespace(returncode=0, stdout="current\n"))
    monkeypatch.setattr(analysis_image, "build", lambda digest: pytest.fail(f"an image built from the current files was rebuilt ({digest})"))
    monkeypatch.setattr(start_demo, "start_analysis", lambda: "/custom/ipc/analysis.sock")
    checked = []
    monkeypatch.setattr(start_demo, "preflight_analysis", lambda: checked.append(start_demo.os.environ["SOCIFY_ANALYSIS_SOCKET"]))
    start_demo.ensure_analysis()
    assert checked == ["/custom/ipc/analysis.sock"]


@pytest.mark.parametrize("printed", ["", "Updating development analysis container\n", "relative/analysis.sock\n"])
def test_the_demo_refuses_a_launcher_that_reports_no_socket(monkeypatch, printed):
    monkeypatch.setattr(start_demo.subprocess, "run", lambda *_arguments, **_options: SimpleNamespace(returncode=0, stdout=printed))
    with pytest.raises(RuntimeError, match="did not report the analysis socket"):
        start_demo.start_analysis()


def test_the_demo_reads_the_logs_of_the_container_the_launcher_names(monkeypatch):
    monkeypatch.delenv("SOCIFY_ANALYSIS_CONTAINER_NAME", raising=False)
    assert start_demo.analysis_container() == "socify-local-analysis"
    monkeypatch.setenv("SOCIFY_ANALYSIS_CONTAINER_NAME", "team-analysis")
    assert start_demo.analysis_container() == "team-analysis"
    launcher = (start_demo.ROOT / "scripts" / "start_analysis.sh").read_text(encoding="utf-8")
    assert "analysis_container=${SOCIFY_ANALYSIS_CONTAINER_NAME:-socify-local-analysis}" in launcher


def _launcher_host(environment):
    import os
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed")
    script = (start_demo.ROOT / "scripts" / "try_codespace.sh").read_text(encoding="utf-8")
    end = "export SOCIFY_HOST\n"
    block = script[script.index("export SOCIFY_ENV=development") : script.index(end) + len(end)]
    clean = {name: value for name, value in os.environ.items() if name not in {"SOCIFY_HOST", "CODESPACES", "REMOTE_CONTAINERS"}}
    # A fixed snippet of this repository's own launcher, run with a controlled environment.
    shown = subprocess.run([bash, "-c", block + 'printf "%s" "$SOCIFY_HOST"'], capture_output=True, text=True, check=True, env={**clean, **environment})  # noqa: S603
    return shown.stdout


@pytest.mark.parametrize(
    ("environment", "host"),
    [
        ({}, "127.0.0.1"),
        ({"CODESPACES": "true"}, "0.0.0.0"),  # noqa: S104 - the expected value, compared as text
        ({"REMOTE_CONTAINERS": "true"}, "0.0.0.0"),  # noqa: S104 - the expected value, compared as text
        ({"SOCIFY_HOST": "192.0.2.5"}, "192.0.2.5"),
        ({"SOCIFY_HOST": "127.0.0.1", "CODESPACES": "true"}, "127.0.0.1"),
    ],
)
def test_the_codespace_launcher_listens_on_every_interface_only_inside_a_codespace(environment, host):
    assert _launcher_host(environment) == host


def test_the_codespace_launcher_says_what_is_missing_without_the_project_environment(tmp_path):
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed")
    # The launcher alone in a checkout whose .venv was never made: it names the set-up command, as the demo launcher
    # does, instead of ending silently or running a system Python that has none of the project's packages.
    launcher = tmp_path / "scripts" / "try_codespace.sh"
    launcher.parent.mkdir()
    shutil.copy(start_demo.ROOT / "scripts" / "try_codespace.sh", launcher)
    # A copy of this repository's own launcher, run in an empty folder.
    ran = subprocess.run([bash, str(launcher), "owner@example.com", "--create-manager"], capture_output=True, text=True, check=False)  # noqa: S603
    assert ran.returncode == 1
    assert ran.stderr == "Python environment missing. Run: bash scripts/setup_devcontainer.sh\n"
    assert ran.stdout == ""


def test_the_dev_container_leaves_the_database_path_to_the_checkout():
    configuration = json.loads((start_demo.ROOT / ".devcontainer" / "devcontainer.json").read_text(encoding="utf-8"))
    # scripts/environment.py puts it in the checkout's own instance/ folder, whatever the repository folder is called.
    assert "SOCIFY_DATABASE" not in configuration["containerEnv"]
