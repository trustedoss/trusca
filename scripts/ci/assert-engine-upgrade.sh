#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - what scripts/upgrade.sh has to leave behind for the BomLens engine.
#
# Usage (from the directory holding .env):
#   scripts/ci/assert-engine-upgrade.sh before   # none of it is there yet
#   scripts/ci/assert-engine-upgrade.sh after    # all of it is there and running
#
# `before` runs ahead of upgrade.sh, so that `after` cannot pass on something an
# earlier step left behind. Containers are found by compose service label, so no
# compose file is read.
#
# The workspace and Trivy volumes themselves are created by docker-compose with
# the first containers that mount them; upgrade.sh records their names in .env
# for worker-engine to hand to the engine's containers. `after` therefore checks
# the recorded names against what the running containers really mount.
#
# ENGINE_WAIT_SECONDS (default 180) bounds the wait for worker-engine.
set -euo pipefail

COMMAND="${1:?usage: assert-engine-upgrade.sh <before|after>}"
NETWORK="trustedoss-scan-egress"
WAIT_SECONDS="${ENGINE_WAIT_SECONDS:-180}"

die() {
  echo "::error::$1"
  exit 1
}

env_value() {
  { grep -E "^$1=" .env 2>/dev/null || true; } | tail -1 | cut -d= -f2-
}

# The id of the one container of a compose service, empty when there is none.
container_of() {
  docker ps -aq --filter "label=com.docker.compose.service=$1" | head -1
}

mounted_volume() {
  docker inspect --format \
    "{{range .Mounts}}{{if eq .Destination \"$2\"}}{{.Name}}{{end}}{{end}}" "$1"
}

before() {
  local key service
  for key in SCAN_WORKSPACE_VOLUME SCAN_TRIVY_CACHE_VOLUME; do
    [ -z "$(env_value "$key")" ] || die "${key} is already in .env before the upgrade"
  done
  if docker network inspect "$NETWORK" >/dev/null 2>&1; then
    die "network ${NETWORK} already exists before the upgrade"
  fi
  for service in worker-engine docker-socket-proxy; do
    [ -z "$(container_of "$service")" ] || die "${service} already has a container before the upgrade"
  done
  echo "no engine state before the upgrade"
}

after() {
  local workspace trivy icc engine proxy scan got state health i

  workspace="$(env_value SCAN_WORKSPACE_VOLUME)"
  trivy="$(env_value SCAN_TRIVY_CACHE_VOLUME)"
  [ -n "$workspace" ] || die "SCAN_WORKSPACE_VOLUME is not in .env"
  [ -n "$trivy" ] || die "SCAN_TRIVY_CACHE_VOLUME is not in .env"
  docker volume inspect "$workspace" >/dev/null 2>&1 || die "volume ${workspace} does not exist"
  docker volume inspect "$trivy" >/dev/null 2>&1 || die "volume ${trivy} does not exist"

  icc="$(docker network inspect --format \
    '{{index .Options "com.docker.network.bridge.enable_icc"}}' "$NETWORK" 2>/dev/null)" ||
    die "network ${NETWORK} does not exist"
  [ "$icc" = "false" ] || die "network ${NETWORK} allows traffic between containers (enable_icc=${icc})"

  engine="$(container_of worker-engine)"
  [ -n "$engine" ] || die "worker-engine has no container"
  proxy="$(container_of docker-socket-proxy)"
  [ -n "$proxy" ] || die "docker-socket-proxy has no container"

  health=""
  for ((i = 0; i <= WAIT_SECONDS; i += 5)); do
    health="$(docker inspect --format '{{.State.Health.Status}}' "$engine")"
    [ "$health" = "healthy" ] && break
    sleep 5
  done
  [ "$health" = "healthy" ] || die "worker-engine is '${health}', not healthy"
  state="$(docker inspect --format '{{.State.Status}} {{.RestartCount}}' "$engine")"
  [ "$state" = "running 0" ] || die "worker-engine is not running cleanly (status, restarts: ${state})"
  state="$(docker inspect --format '{{.State.Status}} {{.RestartCount}}' "$proxy")"
  [ "$state" = "running 0" ] || die "docker-socket-proxy is not running cleanly (status, restarts: ${state})"

  # The health check only sees a celery process; the ready line says it reached
  # the broker. Not grep -q: its early exit fails the pipeline under pipefail.
  for ((i = 0; i <= WAIT_SECONDS; i += 5)); do
    if docker logs "$engine" 2>&1 | grep " ready\." >/dev/null; then
      break
    fi
    sleep 5
  done
  docker logs "$engine" 2>&1 | grep " ready\." >/dev/null || die "the engine worker never reported ready"

  docker exec "$engine" python -c \
    'import urllib.request; urllib.request.urlopen("http://docker-socket-proxy:2375/_ping", timeout=10)' ||
    die "worker-engine cannot reach the Docker API through docker-socket-proxy"

  got="$(mounted_volume "$engine" /workspace)"
  [ "$got" = "$workspace" ] || die "worker-engine mounts '${got}' at /workspace, .env names '${workspace}'"
  scan="$(container_of worker-scan)"
  [ -n "$scan" ] || die "worker-scan has no container"
  got="$(mounted_volume "$scan" /var/lib/trivy)"
  [ "$got" = "$trivy" ] || die "worker-scan keeps its Trivy database in '${got}', .env names '${trivy}'"
  # What worker-engine was started with is what it passes on.
  got="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$engine" |
    grep -E '^SCAN_(WORKSPACE|TRIVY_CACHE)_VOLUME=' | sort | tr '\n' ' ')"
  [ "$got" = "SCAN_TRIVY_CACHE_VOLUME=${trivy} SCAN_WORKSPACE_VOLUME=${workspace} " ] ||
    die "worker-engine was started with other volume names: ${got}"

  echo "engine volumes ${workspace}, ${trivy}; network ${NETWORK}; worker-engine and docker-socket-proxy running"
}

case "$COMMAND" in
  before) before ;;
  after) after ;;
  *) die "unknown command '${COMMAND}' (expected before or after)" ;;
esac
