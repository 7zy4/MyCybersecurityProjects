#!/usr/bin/env bash
# Run SOCify's tests on Linux, as CI does, from any checkout (including Windows): the isolated analysis service in its
# own hardened container, the tests in a second container without network, the working tree copied in.
#
#   scripts/run_tests_docker.sh fast [pytest args]   one targeted run, e.g.  fast tests/integration/test_containment.py -x
#   scripts/run_tests_docker.sh unit [pytest args]   every non-browser test, in parallel, with branch coverage (>= 90 %)
#   scripts/run_tests_docker.sh e2e [pytest args]    every browser test, one container, SOCIFY_E2E_WORKERS workers (4);
#                                                    with a test path only that path, e.g.  e2e tests/e2e/test_x.py
#   scripts/run_tests_docker.sh geometry [args]      the visual geometry gate (8 combinations), in parallel
#
# The images are built once and reused (BuildKit cache); one run at a time, and everything is removed afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

mode="${1:-fast}"
[ "$#" -gt 0 ] && shift
workers="${SOCIFY_E2E_WORKERS:-4}"
case "$mode" in
  fast) set -- "$@" ;;
  unit) set -- -n auto --cov=socify --cov-branch --cov-report=term-missing:skip-covered --cov-fail-under=90 "$@" ;;
  e2e)
    # The whole browser suite unless a test path is given: "e2e tests/e2e/test_x.py" runs that file alone. pytest
    # itself decides what a path is (./tests/..., an absolute path, a node id): testpaths applies only when none is given.
    set -- -m e2e -n "$workers" --dist loadscope -o testpaths=tests/e2e "$@" ;;
  geometry) set -- -m e2e -n "$workers" tests/e2e/test_visual_geometry_audit.py "$@" ;;
  *) echo "usage: $0 fast|unit|e2e|geometry [pytest args]" >&2; exit 2 ;;
esac
# Shows the pytest arguments a mode builds, one per line, without starting anything (tests/unit/test_deployment_transport.py).
if [ "${SOCIFY_TESTS_SHOW_ARGS:-}" = "1" ]; then printf '%s\n' "$@"; exit 0; fi

export MSYS_NO_PATHCONV=1 COMPOSE_PROJECT_NAME=socify-test
compose_files=(-f docker-compose.test.yml)
# Behind a proxy that re-signs TLS, SOCIFY_BUILD_CA names the CA bundle: the images take it as their build_ca secret
# (docker-compose.test.build-ca.yml, docs/operations.md). Unset, the build is the usual one.
if [ -n "${SOCIFY_BUILD_CA:-}" ]; then compose_files+=(-f docker-compose.test.build-ca.yml); fi
compose() { docker compose "${compose_files[@]}" "$@"; }
snapshot="$(mktemp -d)/socify-tree.tar"
cleanup() {
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$(dirname "$snapshot")"
}
trap cleanup EXIT INT TERM

started=$(date +%s)
compose build --quiet
compose up --detach --wait tests
# Git Bash on Windows: the host Python needs the Windows form of the temporary path.
python -m tools.test_snapshot "$(command -v cygpath >/dev/null && cygpath -w "$snapshot" || echo "$snapshot")"
docker cp --archive - "$(compose ps --quiet tests):/work" < "$snapshot"
echo "ready in $(( $(date +%s) - started )) s; running: pytest $*" >&2
status=0
# The image carries the production service settings; the tests run with the development defaults, as in CI.
compose exec -T tests env -u SOCIFY_ENV -u SOCIFY_DATABASE -u SOCIFY_HOST -u SOCIFY_PORT python -m pytest -q "$@" || status=$?
echo "pytest exit $status after $(( $(date +%s) - started )) s" >&2
exit "$status"
