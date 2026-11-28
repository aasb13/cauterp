#!/usr/bin/env bash
#
# Bring the compose setup up (or down), with the checks that catch the usual
# first-run failures before they become a restart loop.
#
#   ./scripts/install-docker.sh                 # build, validate, start
#   ./scripts/install-docker.sh --no-build      # start the existing image
#   ./scripts/install-docker.sh --logs          # ... and follow the logs
#   ./scripts/install-docker.sh --force-recreate
#   ./scripts/install-docker.sh --down          # stop and remove
#
# `docker-compose.yml` bind-mounts ./config.yaml and ./certs read-only, so both
# have to exist before anything starts. The config is validated *inside the
# image*, with those same mounts, so a bad config or cert fails here with the
# daemon's own diagnostics instead of as a container that exits on every start.
# Neither file is ever modified: they are mounted read-only.
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="$REPO_ROOT/config.yaml"
CERTS_DIR="$REPO_ROOT/certs"
COMPOSE_FILE="$REPO_ROOT/docker-compose.yml"
IMAGE="${CAUTERP_IMAGE:-cauterp:latest}"
SERVICE="cauterp"

DO_BUILD=1
FOLLOW_LOGS=0
DOWN=0
FORCE_RECREATE=0

fatal() { printf 'fatal: %s\n' "$*" >&2; exit 1; }
plan_step() { printf '==> %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: ./scripts/install-docker.sh [options]

  -h, --help        Show this help.
      --no-build    Start the existing cauterp image instead of building it.
      --logs        Follow the container logs once it is running.
      --down        Stop and remove the container and its network, then exit.
      --force-recreate
                    Recreate the container even when its configuration is
                    unchanged.

Environment overrides:
  CAUTERP_IMAGE (cauterp:latest)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h | --help) usage; exit 0 ;;
    --no-build) DO_BUILD=0 ;;
    --logs) FOLLOW_LOGS=1 ;;
    --down) DOWN=1 ;;
    --force-recreate) FORCE_RECREATE=1 ;;
    *) usage >&2; fatal "unknown argument: $1" ;;
  esac
  shift
done

# --- preflight ---------------------------------------------------------------
command -v docker >/dev/null 2>&1 ||
  fatal "docker is not installed (Debian/Ubuntu: apt-get install -y docker.io docker-compose-plugin)"
docker info >/dev/null 2>&1 ||
  fatal "the docker daemon is not reachable; start it (systemctl start docker) or check that this user may use it (group docker)"
docker compose version >/dev/null 2>&1 ||
  fatal "the docker compose plugin is missing (Debian/Ubuntu: apt-get install -y docker-compose-plugin)"
[ -f "$COMPOSE_FILE" ] || fatal "no docker-compose.yml at $COMPOSE_FILE"
cd "$REPO_ROOT"

if [ "$DOWN" = 1 ]; then
  plan_step "stopping and removing the $SERVICE container"
  docker compose down
  exit 0
fi

# The compose file mounts these read-only; a missing or empty one is the most
# common first-run failure, and a container that cannot find them exits at once.
[ -s "$CONFIG" ] ||
  fatal "$CONFIG is missing or empty; it is mounted read-only as /etc/cauterp/config.yaml (copy config.yaml and point proxy_pass at a real backend)"
[ -d "$CERTS_DIR" ] ||
  fatal "$CERTS_DIR is missing; it is mounted read-only as /etc/cauterp/certs. Generate the pairs for your domains first: scripts/gen-certs.sh <domain>"
[ -n "$(find "$CERTS_DIR" -mindepth 1 -print -quit 2>/dev/null)" ] ||
  fatal "$CERTS_DIR is empty; cauterp loads <certs>/<domain>/{fullchain,privkey}.pem and fails closed without them. Generate the pairs first: scripts/gen-certs.sh <domain>"

# --- build -------------------------------------------------------------------
if [ "$DO_BUILD" = 1 ]; then
  plan_step "building $IMAGE (docker compose build)"
  docker compose build
else
  docker image inspect "$IMAGE" >/dev/null 2>&1 ||
    fatal "no $IMAGE image to start; build it first (docker compose build) or drop --no-build"
fi

# --- validate inside the image ----------------------------------------------
# Same image, same read-only mounts as the service, so this is the exact view
# the daemon will have of its config and certificates.
plan_step "validating config and certificates inside $IMAGE"
docker run --rm \
  -v "$CONFIG:/etc/cauterp/config.yaml:ro" \
  -v "$CERTS_DIR:/etc/cauterp/certs:ro" \
  "$IMAGE" --validate --config /etc/cauterp/config.yaml --certs-dir /etc/cauterp/certs ||
  fatal "the config or certificates do not load (see the report above); nothing was started"

# --- start -------------------------------------------------------------------
if [ "$FORCE_RECREATE" = 1 ]; then
  plan_step "starting $SERVICE (docker compose up -d --force-recreate)"
  docker compose up -d --force-recreate
else
  plan_step "starting $SERVICE (docker compose up -d)"
  docker compose up -d
fi

container_logs() { docker compose logs --tail=40 --no-color; }

# Until the container is running, there is nothing to inspect; a container that
# exits on its own is the failure mode this wait exists for.
container_running() {
  local id
  id="$(docker compose ps -q "$SERVICE" 2>/dev/null || true)"
  [ -n "$id" ] || return 1
  [ "$(docker inspect -f '{{.State.Running}}' "$id" 2>/dev/null || true)" = "true" ]
}

wait_for_running() {
  local _
  for _ in $(seq 1 15); do
    container_running && return 0
    sleep 1
  done
  return 1
}

if ! wait_for_running; then
  printf 'fatal: the %s container did not stay running; last log lines:\n' "$SERVICE" >&2
  container_logs >&2 || true
  exit 1
fi

# Type=simple equivalent: a container that comes up and immediately dies still
# reads as running for a moment, so look once more after the grace period.
sleep 2
if ! container_running; then
  printf 'fatal: the %s container started and then exited; last log lines:\n' "$SERVICE" >&2
  container_logs >&2 || true
  exit 1
fi

plan_step "$SERVICE is running"
docker compose ps

if [ "$FOLLOW_LOGS" = 1 ]; then
  docker compose logs -f
fi
