#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: bash scripts/try_codespace.sh EMAIL [--create-manager|--reset-password|--recover-access]'
}

if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
  usage
  exit 0
fi
if [[ $# -lt 1 || $# -gt 2 || ( $# -eq 2 && "$2" != --create-manager && "$2" != --reset-password && "$2" != --recover-access ) ]]; then
  usage >&2
  exit 2
fi

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repository_root"
account_email="$1"
# The project's own environment, as the demo launcher requires: a system Python has none of its packages, and a host
# with only python3 has no python at all.
if [[ ! -x "$repository_root/.venv/bin/python" ]]; then
  printf '%s\n' 'Python environment missing. Run: bash scripts/setup_devcontainer.sh' >&2
  exit 1
fi
python_command="$repository_root/.venv/bin/python"

listen_port="$("$python_command" - <<'PY'
import os
import socket

if os.environ.get("SOCIFY_ENV", "development").strip().lower() != "development":
    raise SystemExit("This launcher is for development only; production requires its configured services.")
try:
    port = int(os.environ.get("SOCIFY_PORT", "5000"))
except ValueError as error:
    raise SystemExit("SOCIFY_PORT must be an integer between 1 and 65535.") from error
if not 1 <= port <= 65535:
    raise SystemExit("SOCIFY_PORT must be an integer between 1 and 65535.")
with socket.socket() as probe:
    probe.settimeout(0.5)
    if probe.connect_ex(("127.0.0.1", port)) == 0:
        raise SystemExit(f"Port {port} is already in use. Stop the previous server before starting another instance.")
print(port)
PY
)"

export SOCIFY_ENV=development
# Every interface only inside a Codespace or a dev container, where the port is forwarded to you; elsewhere the address
# already given, or loopback.
if [[ -z "${SOCIFY_HOST:-}" ]]; then
  if [[ -n "${CODESPACES:-}" || -n "${REMOTE_CONTAINERS:-}" ]]; then
    SOCIFY_HOST=0.0.0.0
  else
    SOCIFY_HOST=127.0.0.1
  fi
fi
export SOCIFY_HOST
export SOCIFY_PORT="$listen_port"
if [[ "${2:-}" != --create-manager ]]; then
  "$python_command" -m scripts.bootstrap_team --email "$account_email" --status
fi

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'Docker is missing. Run Codespaces: Rebuild Container on this existing Codespace, then retry.' >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  printf '%s\n' 'Docker is not ready. Finish rebuilding the container and verify docker info, then retry.' >&2
  exit 1
fi
# Built again whenever a file the image is made from changed since its last build (after a pull, for one), so the
# analysis service never runs older code than the server started below.
"$python_command" -m scripts.analysis_image
# The launcher prints the socket it started or found; use that path, not an assumed one.
SOCIFY_ANALYSIS_SOCKET="$(bash scripts/start_analysis.sh)"
export SOCIFY_ANALYSIS_SOCKET

if [[ "${2:-}" == --create-manager ]]; then
  "$python_command" -m scripts.bootstrap_team --email "$account_email" --name 'مالك المنصة' --team 'فريق التحقيق الداخلي' --generate-password-file
elif [[ "${2:-}" == --reset-password ]]; then
  "$python_command" -m scripts.bootstrap_team --email "$account_email" --reset-password
elif [[ "${2:-}" == --recover-access ]]; then
  "$python_command" -m scripts.bootstrap_team --email "$account_email" --reset-password --generate-password-file
fi

printf '%s\n' "Starting SOCify for ${account_email}. Open port ${listen_port} from Ports when the server is listening."
exec "$python_command" run.py
