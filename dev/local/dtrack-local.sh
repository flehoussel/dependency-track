#!/usr/bin/env bash
# This file is part of Dependency-Track.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

# Builds the API server from local sources and runs it with Docker Compose.
# Usage: ./dtrack-local.sh {build|up|start|down|logs|status|reset} [--log] [--debug] [--debug-import]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/compose.yaml"
IMAGE="ghcr.io/dependencytrack/apiserver:local"
MAVEN_IMAGE="${DT_MAVEN_IMAGE:-maven:3.9-eclipse-temurin-25}"

compose() {
  docker compose -f "${COMPOSE_FILE}" "$@"
}

log() {
  printf '\033[1;34m==>\033[0m %s\n' "$*"
}

# Builds the JAR in a container, so the host needs no JDK or Maven.
build_jar() {
  log "Building inside ${MAVEN_IMAGE}"
  mkdir -p "${HOME}/.m2"
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e MAVEN_CONFIG=/var/maven/.m2 \
    -v "${HOME}/.m2:/var/maven/.m2" \
    -v "${REPO_ROOT}:/workspace" \
    -w /workspace \
    "${MAVEN_IMAGE}" \
    mvn -Duser.home=/var/maven -B -Pquick package
}

build_image() {
  log "Building image ${IMAGE}"
  docker build \
    --build-arg "COMMIT_SHA=$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)" \
    -t "${IMAGE}" \
    -f "${REPO_ROOT}/apiserver/src/main/docker/Dockerfile" \
    "${REPO_ROOT}/apiserver"
}

wait_healthy() {
  log "Waiting for the API server to become healthy"
  local id status
  id="$(compose ps -q apiserver)"
  for _ in $(seq 1 60); do
    status="$(docker inspect -f '{{.State.Health.Status}}' "${id}" 2>/dev/null || echo unknown)"
    if [[ "${status}" == "healthy" ]]; then
      log "Ready"
      log "  Frontend:   http://localhost:${DT_FRONTEND_PORT:-8081} (admin / admin on first login)"
      log "  API server: http://localhost:${DT_API_PORT:-8080}/api"
      return
    fi
    sleep 5
  done
  echo "API server not healthy after 5 minutes, check: $0 logs" >&2
  return 1
}

# Loggers raised to DEBUG by --debug: BOM import and vulnerability analysis.
DEBUG_LOGGERS=(
  org.dependencytrack.tasks
  org.dependencytrack.parser
  org.dependencytrack.analysis
  org.dependencytrack.vulnanalysis
)

# Loggers raised to DEBUG by --debug-import: BOM import only.
DEBUG_IMPORT_LOGGERS=(
  org.dependencytrack.tasks.ImportBomWorkflow
  org.dependencytrack.tasks.ImportBomActivity
  org.dependencytrack.parser
)

# Starts the stack. Flags: --log, --debug, --debug-import.
# Starting without a debug flag resets the API server to the default log levels.
run_stack() {
  local follow=false loggers=() opts="${DT_EXTRA_JAVA_OPTIONS:-}"
  for arg in "$@"; do
    case "${arg}" in
      --log) follow=true ;;
      --debug) loggers+=("${DEBUG_LOGGERS[@]}") ;;
      --debug-import) loggers+=("${DEBUG_IMPORT_LOGGERS[@]}") ;;
      *)
        echo "Unknown option: ${arg}" >&2
        usage >&2
        exit 1
        ;;
    esac
  done

  if (( ${#loggers[@]} > 0 )); then
    log "DEBUG logging for: ${loggers[*]}"
    for logger in "${loggers[@]}"; do
      opts+=" -Ddt.logging.level.\"${logger}\"=DEBUG"
    done
  fi

  DT_EXTRA_JAVA_OPTIONS="${opts}" compose up -d
  wait_healthy

  if [[ "${follow}" == "true" ]]; then
    log "Following API server logs (Ctrl+C detaches, the stack keeps running)"
    compose logs -f apiserver
  fi
}

usage() {
  cat <<EOF
Usage: $(basename "$0") <command> [options]

Commands:
  build   Build the API server JAR and the ${IMAGE} image
  up      Build, then (re)start the stack (default)
  start   (Re)start the stack with the existing image, without building
  down    Stop the stack, keeping data
  logs    Follow API server logs
  status  Show container status
  reset   Stop the stack and delete its volumes (database and data)

Options for up and start:
  --log           Follow API server logs once the stack is ready
  --debug         DEBUG logs for BOM import and vulnerability analysis
  --debug-import  DEBUG logs for BOM import only (parsing and processing)

Environment:
  DT_MAVEN_IMAGE (${MAVEN_IMAGE})
  DT_API_PORT (8080), DT_FRONTEND_PORT (8081), DT_POSTGRES_PORT (5432)
  DT_FRONTEND_VERSION (5-snapshot), DT_APISERVER_MEMORY (2g)
  DT_EXTRA_JAVA_OPTIONS  Extra JVM options, e.g. -Ddt.logging.level."<logger>"=DEBUG
EOF
}

command="${1:-up}"
shift || true

case "${command}" in
  build)
    build_jar
    build_image
    ;;
  up)
    build_jar
    build_image
    run_stack "$@"
    ;;
  start)
    run_stack "$@"
    ;;
  down)
    compose down
    ;;
  logs)
    compose logs -f apiserver
    ;;
  status)
    compose ps
    ;;
  reset)
    compose down -v
    ;;
  -h | --help | help)
    usage
    ;;
  *)
    usage >&2
    exit 1
    ;;
esac
