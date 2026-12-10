"""Turn the image scanner's JSON reports into the job summary: one table per image, or why there is none.

Standard library only, since it runs on the bare runner. Usage: summarise.py <reports folder> >> "$GITHUB_STEP_SUMMARY"
"""

import json
import sys
from pathlib import Path

IMAGES = ("socify-runtime", "socify-analysis", "socify-ingress")
COLUMNS = ("PkgName", "InstalledVersion", "FixedVersion", "VulnerabilityID", "Severity")


def cell(value: object) -> str:
    """A table cell: the text on one line, its pipes escaped so they cannot open a column."""
    return " ".join(str(value or "").split()).replace("|", "\\|")


def findings(report: dict) -> list[tuple[str, ...]]:
    rows = {tuple(cell(item.get(column)) for column in COLUMNS) for result in report.get("Results") or [] for item in result.get("Vulnerabilities") or []}
    # CRITICAL before HIGH, then by package and identifier, so two runs of the same images read the same.
    return sorted(rows, key=lambda row: (row[4] != "CRITICAL", row[0], row[3]))


def summary(folder: Path) -> str:
    lines = ["## Image scan (fixable HIGH and CRITICAL findings; report only)", ""]
    for image in IMAGES:
        lines += [f"### {image}:local", ""]
        path = folder / f"{image}.json"
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            lines += ["The scan did not run for this image.", ""]
            continue
        rows = findings(report)
        if not rows:
            lines += ["No fixable HIGH or CRITICAL finding.", ""]
            continue
        lines += ["| Package | Installed | Fixed | Identifier | Severity |", "|---|---|---|---|---|"]
        lines += ["| " + " | ".join(row) + " |" for row in rows]
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    print(summary(Path(sys.argv[1])))
