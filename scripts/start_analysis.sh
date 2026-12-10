#!/usr/bin/env bash
set -euo pipefail
if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'Docker is not installed. In Codespaces, update and run Codespaces: Rebuild Container on the existing Codespace.' >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  printf '%s\n' 'Docker is installed but its daemon is unavailable. Finish the container rebuild and verify docker info before starting analysis.' >&2
  exit 1
fi
analysis_container=${SOCIFY_ANALYSIS_CONTAINER_NAME:-socify-local-analysis}
analysis_directory=${SOCIFY_ANALYSIS_IPC_DIRECTORY:-/tmp/socify-local-analysis-ipc}
analysis_image=${SOCIFY_ANALYSIS_IMAGE:-socify-analysis}
# Refresh a rebuilt backend only when its existing IPC directory matches.
export SOCIFY_ANALYSIS_REFRESH_IMAGE=${SOCIFY_ANALYSIS_REFRESH_IMAGE:-1}
analysis_expected="$(docker image inspect --format '{{.Id}}' "$analysis_image")"
# The report budgets the server and the case worker were started with: the service must enforce the same ones, as
# docker-compose.yml sets them alike on socify, autopsy-worker and analysis. Unset, the service keeps its defaults.
analysis_budgets="$(for name in SOCIFY_ANALYSIS_TIMEOUT_SECONDS SOCIFY_ANALYSIS_CPU_SECONDS; do
  if [[ -n "${!name:-}" ]]; then printf '%s=%s\n' "$name" "${!name}"; fi
done | sort)"
if docker container inspect "$analysis_container" >/dev/null 2>&1; then
  analysis_actual="$(docker container inspect --format '{{.Image}}' "$analysis_container")"
  analysis_mount="$(docker container inspect --format '{{range .Mounts}}{{if eq .Destination "/analysis-ipc"}}{{.Source}}{{end}}{{end}}' "$analysis_container")"
  analysis_running_budgets="$(docker container inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$analysis_container" \
    | { grep -E '^SOCIFY_ANALYSIS_(TIMEOUT|CPU)_SECONDS=' || true; } | sort)"
  if [[ "$analysis_mount" != "$analysis_directory" ]]; then
    printf '%s\n' 'Existing development backend differs; inspect it before replacement.' >&2
    exit 1
  fi
  if [[ "$analysis_actual" != "$analysis_expected" || "$analysis_running_budgets" != "$analysis_budgets" ]]; then
    if [[ "${SOCIFY_ANALYSIS_REFRESH_IMAGE:-0}" != 1 ]]; then
      printf '%s\n' 'Existing development backend differs; inspect it before replacement.' >&2
      exit 1
    fi
    printf '%s\n' "Updating development analysis container: $analysis_container (same IPC directory; databases are preserved)." >&2
    docker stop --time 30 "$analysis_container" >/dev/null
    docker rm "$analysis_container" >/dev/null
  elif [[ "$(docker container inspect --format '{{.State.Running}}' "$analysis_container")" == true ]]; then
    if [[ -S "$analysis_directory/analysis.sock" ]]; then
      printf '%s\n' "$analysis_directory/analysis.sock"
      exit 0
    fi
    # Running, but its socket is gone (the IPC directory was removed or emptied): nothing can reach it, so it is
    # replaced as a stale one is, in the same directory.
    printf '%s\n' "Replacing development analysis container: $analysis_container (its socket $analysis_directory/analysis.sock is missing)." >&2
    docker stop --time 30 "$analysis_container" >/dev/null
    docker rm "$analysis_container" >/dev/null
  else
    docker rm "$analysis_container" >/dev/null
  fi
fi
# The directory holds the socket every caller trusts: never follow a link, and never reuse a directory another user
# owns or one that is open to other users.
if [[ -L "$analysis_directory" ]] || { [[ -e "$analysis_directory" ]] && [[ ! -d "$analysis_directory" ]]; }; then
  printf '%s\n' 'The analysis IPC path is a link or not a directory; inspect it before startup.' >&2
  exit 1
fi
install -d -m 2770 "$analysis_directory"
# GNU stat takes -c, BSD and macOS stat take -f.
owner="$(stat -c '%u' "$analysis_directory" 2>/dev/null || stat -f '%u' "$analysis_directory")"
if [[ -L "$analysis_directory" || "$owner" != "$(id -u)" ]]; then
  printf '%s\n' 'The analysis IPC directory belongs to another user; inspect it before startup.' >&2
  exit 1
fi
chmod 2770 "$analysis_directory"
if [[ -e "$analysis_directory/analysis.sock" && ! -S "$analysis_directory/analysis.sock" ]]; then
  printf '%s\n' 'Unexpected IPC entry; inspect before startup.' >&2
  exit 1
fi
rm -f "$analysis_directory/analysis.sock"
docker run --detach --init --name "$analysis_container" --no-healthcheck --network none --read-only --cap-drop ALL --security-opt no-new-privileges --group-add "$(id -g)" --memory 2g --pids-limit 32 --tmpfs /tmp:size=128m,noexec,nosuid,nodev --mount "type=bind,source=${analysis_directory},target=/analysis-ipc" \
  ${SOCIFY_ANALYSIS_TIMEOUT_SECONDS:+--env "SOCIFY_ANALYSIS_TIMEOUT_SECONDS=$SOCIFY_ANALYSIS_TIMEOUT_SECONDS"} \
  ${SOCIFY_ANALYSIS_CPU_SECONDS:+--env "SOCIFY_ANALYSIS_CPU_SECONDS=$SOCIFY_ANALYSIS_CPU_SECONDS"} "$analysis_image" >/dev/null
for attempt in $(seq 1 30); do
  if test -S "$analysis_directory/analysis.sock" && test -f "$analysis_directory/analysis.lock"; then
    chmod 550 "$analysis_directory"
    printf '%s\n' "$analysis_directory/analysis.sock"
    exit 0
  fi
  sleep 1
done
docker logs --tail 20 "$analysis_container" >&2
exit 1
