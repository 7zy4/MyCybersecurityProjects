"""Write the working tree, as the tests should see it, into a tar for a test container.

Tracked and new files (never ignored ones), with the line endings the repository stores (LF, so shell scripts run on
Linux even from a Windows checkout), owned by the container's ``socify`` user, plus a list of those files
(``MANIFEST``), which the documentation checks read where a checkout would ask git. The repository itself is not
copied: the container needs neither its history nor git. It starts with nothing to fix: no ``git init``, no ``sed``.

Usage: python -m tools.test_snapshot <output.tar>
"""

import io
import os
import subprocess  # nosec B404  # git, with fixed arguments
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# The file list inside the snapshot, one repository path per line (tests/unit/test_documentation_links.py reads it).
MANIFEST = ".socify-snapshot-files"
OWNER = {"uid": 10001, "gid": 10001, "uname": "socify", "gname": "socify"}


def _owned(member: tarfile.TarInfo) -> tarfile.TarInfo:
    for key, value in OWNER.items():
        setattr(member, key, value)
    return member


def _tree_archive() -> bytes:
    """The working tree as a tar of normalised blobs: staged into a scratch index, so the real index is untouched."""
    with tempfile.TemporaryDirectory() as scratch:
        environment = {**os.environ, "GIT_INDEX_FILE": str(Path(scratch) / "index")}
        # safecrlf off: the scratch index stores normalised blobs; the warnings about the working copy are noise here.
        subprocess.run(["git", "-c", "core.safecrlf=false", "add", "--all"], cwd=ROOT, env=environment, check=True)  # noqa: S603, S607 # nosec B603 B607  # git with fixed arguments
        # One call per line: bandit matches a suppression to the line of each call it sees, and .strip() is a call too.
        written = subprocess.run(["git", "write-tree"], cwd=ROOT, env=environment, check=True, capture_output=True, text=True)  # noqa: S603, S607 # nosec B603 B607  # git with fixed arguments
        tree = written.stdout.strip()
    return subprocess.run(["git", "-c", "core.autocrlf=false", "archive", "--format=tar", tree], cwd=ROOT, check=True, capture_output=True).stdout  # noqa: S603, S607 # nosec B603 B607  # git with fixed arguments


def write(output: Path) -> int:
    count = 0
    files = []
    with tarfile.open(output, "w") as target:
        with tarfile.open(fileobj=io.BytesIO(_tree_archive())) as source:
            for member in source.getmembers():
                target.addfile(_owned(member), source.extractfile(member) if member.isfile() else None)
                count += 1
                if not member.isdir():
                    files.append(member.name)
        listing = "".join(f"{name}\n" for name in sorted(files)).encode("utf-8")
        manifest = tarfile.TarInfo(MANIFEST)
        manifest.size = len(listing)
        manifest.mode = 0o644
        target.addfile(_owned(manifest), io.BytesIO(listing))
    return count


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m tools.test_snapshot <output.tar>")
    print(f"{write(Path(sys.argv[1]))} files", file=sys.stderr)
