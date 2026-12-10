"""The checkout's analysis image is built again whenever a file it is made from changes, and only then: the demo and
the Codespace launcher share one digest of everything the image's build reads."""

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import analysis_image

ROOT = Path(__file__).parents[2]


def test_the_digest_covers_what_the_analysis_stages_copy_and_nothing_the_other_stages_copy():
    sources = analysis_image.copied_sources((ROOT / "Dockerfile").read_text(encoding="utf-8"))
    # The dependencies (builder), the whole application folders and the shipped scripts of the app stage.
    assert {"requirements.txt", "socify", "static", "templates", "data", "app.py", "scripts/healthcheck.py", "scripts/run_analysis_service.py"} <= set(sources)
    # The ingress and the test images are other targets.
    assert not {"deploy/nginx.conf", "requirements-dev.txt", "tools/fetch_axe_core.py"} & set(sources)


@pytest.fixture
def tree(tmp_path):
    """A build context holding the real Dockerfile and .dockerignore and one small file per path they copy."""
    shutil.copy(ROOT / "Dockerfile", tmp_path / "Dockerfile")
    shutil.copy(ROOT / ".dockerignore", tmp_path / ".dockerignore")
    for source in analysis_image.copied_sources((ROOT / "Dockerfile").read_text(encoding="utf-8")):
        path = tmp_path / source
        if (ROOT / source).is_dir():
            path.mkdir(parents=True, exist_ok=True)
            (path / "kept.txt").write_text("v1\n", encoding="utf-8")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("v1\n", encoding="utf-8")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "guide.md").write_text("v1\n", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    "changed",
    [
        # The report palette, read by the renderer in the image.
        "static/design-tokens.json",
        # A module in a package below socify/, which the analysis side imports.
        "socify/intake/common.py",
        "scripts/healthcheck.py",
        "templates/report.html",
        "data/catalogue.json",
        "requirements.txt",
        "Dockerfile",
    ],
)
def test_a_change_to_any_file_the_image_is_made_from_changes_the_digest(tree, changed):
    before = analysis_image.fingerprint(tree)
    path = tree / changed
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(path.read_text(encoding="utf-8") + "changed\n" if path.exists() else "new\n", encoding="utf-8")
    assert analysis_image.fingerprint(tree) != before


@pytest.mark.parametrize(
    "unread",
    [
        "docs/guide.md",
        "socify/__pycache__/module.cpython-312.pyc",
        "static/local.db",
        "data/accounts.json",
        "deploy/trusted-proxy.conf",
    ],
)
def test_files_the_build_never_reads_leave_the_digest_alone(tree, unread):
    before = analysis_image.fingerprint(tree)
    path = tree / unread
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("local\n", encoding="utf-8")
    assert analysis_image.fingerprint(tree) == before


@pytest.mark.parametrize(("label", "built"), [("current", False), ("older", True), ("", True)])
def test_the_image_is_built_only_when_its_label_differs_from_the_files(monkeypatch, label, built):
    monkeypatch.setattr(analysis_image, "fingerprint", lambda: "current")
    monkeypatch.setattr(analysis_image.subprocess, "run", lambda *_arguments, **_options: SimpleNamespace(returncode=0 if label else 1, stdout=label + "\n"))
    builds = []
    monkeypatch.setattr(analysis_image, "build", builds.append)
    analysis_image.ensure()
    assert builds == (["current"] if built else [])


def test_the_codespace_launcher_rebuilds_a_stale_image_before_it_starts_the_analysis_service():
    script = (ROOT / "scripts" / "try_codespace.sh").read_text(encoding="utf-8")
    # The same check the demo makes, not a build only when no image of that name exists.
    assert "docker image inspect socify-analysis" not in script and "docker build" not in script
    assert script.index('"$python_command" -m scripts.analysis_image') < script.index("bash scripts/start_analysis.sh")
