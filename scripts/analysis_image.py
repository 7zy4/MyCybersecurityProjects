"""Build the isolated analysis image a checkout runs, and build it again whenever the files it is made from change.

    python -m scripts.analysis_image

The image carries a label with a digest of every file its build reads: the Dockerfile, .dockerignore and each file the
stages of the `analysis` target copy (folders walked whole, less what .dockerignore leaves out of the build). After a
pull that changes any of them the label no longer matches and the image is built again, so the analysis service of a
checkout, a Codespace or the demo never runs older code than the web service beside it. SOCIFY_BUILD_CA names a CA
bundle for a build behind a proxy that re-signs TLS (the Dockerfile's build_ca secret). Only the standard library:
the launchers run it before anything else is set up.
"""

import hashlib
import os
import re
import subprocess  # nosec B404  # docker, with fixed arguments
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "socify-analysis"
LABEL = "io.socify.analysis-source"
TARGET = "analysis"


def _stages(dockerfile: str) -> dict[str, tuple[str, str]]:
    """Each named stage: the image or stage it starts from, and its instructions."""
    parts = re.split(r"^FROM\s+(\S+)\s+AS\s+(\S+)\s*$", dockerfile, flags=re.M)
    return {name: (base, body) for base, name, body in zip(parts[1::3], parts[2::3], parts[3::3], strict=True)}


def copied_sources(dockerfile: str, target: str = TARGET) -> list[str]:
    """The build-context paths that `target` and the stages it is made from copy."""
    stages = _stages(dockerfile)
    needed: list[str] = []
    pending = [target]
    while pending:
        name = pending.pop()
        if name in needed or name not in stages:
            continue
        needed.append(name)
        base, body = stages[name]
        pending += [base, *re.findall(r"^COPY\s+--from=(\S+)", body, flags=re.M)]
    sources = []
    for name in needed:
        for line in re.findall(r"^COPY\s+(.+)$", re.sub(r"\\\n\s*", " ", stages[name][1]), flags=re.M):
            if "--from=" not in line:
                sources += [argument for argument in line.split() if not argument.startswith("--")][:-1]
    return sources


def _pattern(text: str) -> re.Pattern[str]:
    """A .dockerignore pattern as Docker reads it: * and ? stay inside one folder, ** crosses folders."""
    expression, index = "", 0
    while index < len(text):
        if text.startswith("**/", index):
            expression, index = expression + "(?:.*/)?", index + 3
        elif text.startswith("**", index):
            expression, index = expression + ".*", index + 2
        elif text[index] in "*?":
            expression, index = expression + ("[^/]*" if text[index] == "*" else "[^/]"), index + 1
        else:
            expression, index = expression + re.escape(text[index]), index + 1
    return re.compile(expression)


def _ignore_rules(root: Path) -> list[tuple[bool, re.Pattern[str]]]:
    rules = []
    for line in (root / ".dockerignore").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            rules.append((line.startswith("!"), _pattern(line.lstrip("!").strip("/"))))
    return rules


def _ignored(relative: str, rules: list[tuple[bool, re.Pattern[str]]]) -> bool:
    """Docker's rule: the last pattern that matches the path, or a folder above it, decides."""
    parts = relative.split("/")
    candidates = ["/".join(parts[:count]) for count in range(1, len(parts) + 1)]
    ignored = False
    for negated, pattern in rules:
        if any(pattern.fullmatch(candidate) for candidate in candidates):
            ignored = not negated
    return ignored


def fingerprint(root: Path = ROOT) -> str:
    """A digest of every file the build of the analysis image reads, with its path."""
    rules = _ignore_rules(root)
    files = {root / "Dockerfile", root / ".dockerignore"}
    for source in copied_sources((root / "Dockerfile").read_text(encoding="utf-8")):
        path = root / source
        files.update(path.rglob("*") if path.is_dir() else [path])
    digest = hashlib.sha256()
    for path in sorted(path for path in files if path.is_file()):
        relative = path.relative_to(root).as_posix()
        if relative in {"Dockerfile", ".dockerignore"} or not _ignored(relative, rules):
            digest.update(relative.encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def command(arguments: list[str]) -> None:
    subprocess.run(arguments, cwd=ROOT, check=True)  # noqa: S603 # nosec B603


def built_from() -> str:
    """The digest the current image was built from, or an empty string when there is no image."""
    inspected = subprocess.run(  # noqa: S603 # nosec B603, B607
        ["docker", "image", "inspect", "--format", '{{index .Config.Labels "' + LABEL + '"}}', IMAGE],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return "" if inspected.returncode else inspected.stdout.strip()


def build(digest: str) -> None:
    options = ["--target", TARGET, "--label", f"{LABEL}={digest}", "-t", IMAGE]
    if os.environ.get("SOCIFY_BUILD_CA"):
        options += ["--secret", "id=build_ca,src=" + os.environ["SOCIFY_BUILD_CA"]]
    # The daemon builder uses its configured registry proxy/CA trust. Only a
    # corrupt snapshot store triggers the independently stored Buildx fallback.
    lines: list[str] = []
    with subprocess.Popen(["docker", "build", *options, "."], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as process:  # nosec B603, B607 # noqa: S603,S607
        if process.stdout is None:
            raise RuntimeError("Docker build output is unavailable")
        for line in process.stdout:
            print(line, end="", flush=True)
            lines = [*lines[-99:], line]
        result = process.wait()
    if result == 0:
        return
    if "parent snapshot" not in "".join(lines) or "does not exist" not in "".join(lines):
        raise RuntimeError("Analysis image build failed; inspect the build output above")
    print("Detected a corrupt Docker snapshot cache; rebuilding with a separate Buildx store.", flush=True)
    builder = "socify-builder"
    found = subprocess.run(["docker", "buildx", "inspect", builder], capture_output=True, check=False)  # nosec B603, B607 # noqa: S603,S607
    if found.returncode:
        command(["docker", "buildx", "create", "--name", builder, "--driver", "docker-container"])
    command(["docker", "buildx", "build", "--builder", builder, "--load", *options, "."])


def ensure() -> None:
    """Build the image unless it was built from the files as they are now."""
    digest = fingerprint()
    if built_from() != digest:
        build(digest)


def main() -> int:
    try:
        ensure()
    except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
        print(f"analysis image not built: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
