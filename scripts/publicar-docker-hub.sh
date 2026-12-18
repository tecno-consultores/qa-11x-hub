#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Strictly local multi-arch (linux/amd64,linux/arm64) Docker Hub publisher under QA-GIT-GATE-01.

set -euo pipefail

readonly DEFAULT_NAMESPACE="sinfallas"
readonly DEFAULT_VERSION="1.2.1"
readonly DEFAULT_PLATFORMS="linux/amd64,linux/arm64"

usage() {
  cat <<'EOF'
Usage: publicar-docker-hub.sh [OPTIONS]

Builds and optionally publishes multi-arch (linux/amd64,linux/arm64) Docker Hub images for
qa-11x-hub (api and web) strictly from a local operator workstation under QA-GIT-GATE-01.

Options:
  --version <semver>      Release version tag (default: 1.2.1)
  --namespace <org>       Docker Hub namespace (default: sinfallas)
  --platforms <list>      Target OCI platforms (default: linux/amd64,linux/arm64)
  --dry-run               Validate Dockerfiles, prod Compose pins, and print buildx commands (no push)
  --push                  Build and push multi-arch manifests to Docker Hub (requires local operator)
  -h, --help              Show this help message and exit
EOF
}

reject_ci_execution() {
  if [[ "${CI:-}" == "true" || "${GITHUB_ACTIONS:-}" == "true" || "${GITLAB_CI:-}" == "true" ]]; then
    echo "Error: automated CI image publishing is forbidden by QA-GIT-GATE-01" >&2
    return 2
  fi
}

validate_version() {
  local version="$1"
  if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?$ ]]; then
    echo "Error: invalid SemVer version '${version}'" >&2
    return 2
  fi
}

validate_platforms() {
  local platforms="$1"
  if [[ "${platforms}" != *"linux/amd64"* || "${platforms}" != *"linux/arm64"* ]]; then
    echo "Error: --platforms must include both linux/amd64 and linux/arm64 (got '${platforms}')" >&2
    return 2
  fi
}

validate_prod_compose() {
  local compose_file="$1"
  if [[ ! -f "${compose_file}" ]]; then
    echo "Error: missing digest-pinned production compose file: ${compose_file}" >&2
    return 1
  fi
  if grep -q "/var/run/docker.sock" "${compose_file}"; then
    echo "Error: docker-compose.prod.yml must never mount /var/run/docker.sock" >&2
    return 1
  fi
  if grep -Eq "placeholder_migrator_password_change_me|cGxhY2Vob2xkZXItdmF1bHQta2V5LTMyLWJ5dGVzISE=" "${compose_file}"; then
    echo "Error: docker-compose.prod.yml must not embed placeholder secrets" >&2
    return 1
  fi
  if grep -Eq -- "--forwarded-allow-ips[[:space:]=]+['\"]?\\*" "${compose_file}"; then
    echo "Error: docker-compose.prod.yml must not use wildcard '*' in --forwarded-allow-ips" >&2
    return 1
  fi
  local unpinned
  unpinned="$(grep -E '^[[:space:]]*image:' "${compose_file}" | grep -v '@sha256:' || true)"
  if [[ -n "${unpinned}" ]]; then
    echo "Error: unpinned image found in docker-compose.prod.yml: ${unpinned}" >&2
    return 1
  fi
}

run_image_build() {
  local docker_bin="$1"
  local mode="$2"
  local platforms="$3"
  local context_dir="$4"
  local image_ref="$5"
  local latest_ref="$6"
  local args=(buildx build --platform "${platforms}" -t "${image_ref}" -t "${latest_ref}" -f "${context_dir}/Dockerfile")
  if [[ "${mode}" == "push" ]]; then
    args+=(--push)
  fi
  args+=("${context_dir}")
  if [[ "${mode}" == "dry-run" ]]; then
    printf '[dry-run] %s %s\n' "${docker_bin}" "${args[*]}"
    return 0
  fi
  "${docker_bin}" "${args[@]}"
}

main() {
  local version="${HUB_RELEASE_VERSION:-${DEFAULT_VERSION}}"
  local namespace="${HUB_DOCKER_NAMESPACE:-${DEFAULT_NAMESPACE}}"
  local platforms="${HUB_DOCKER_PLATFORMS:-${DEFAULT_PLATFORMS}}"
  local mode="dry-run"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h | --help)
        usage
        return 0
        ;;
      --version)
        version="${2:-}"
        shift 2
        ;;
      --namespace)
        namespace="${2:-}"
        shift 2
        ;;
      --platforms)
        platforms="${2:-}"
        shift 2
        ;;
      --dry-run)
        mode="dry-run"
        shift
        ;;
      --push)
        mode="push"
        shift
        ;;
      *)
        echo "Error: unknown argument '$1'" >&2
        return 2
        ;;
    esac
  done

  reject_ci_execution
  validate_version "${version}"
  validate_platforms "${platforms}"

  local script_path repo_root
  script_path="$(readlink -f "${BASH_SOURCE[0]}")"
  repo_root="$(cd "$(dirname "${script_path}")/.." && pwd -P)"

  if [[ ! -f "${repo_root}/backend/Dockerfile" || ! -f "${repo_root}/frontend/Dockerfile" ]]; then
    echo "Error: backend/Dockerfile and frontend/Dockerfile are required under ${repo_root}" >&2
    return 1
  fi

  validate_prod_compose "${repo_root}/docker-compose.prod.yml"

  local docker_bin="${HUB_DOCKER_BIN:-docker}"
  local api_tag="${namespace}/qa-11x-hub-api:${version}"
  local api_latest="${namespace}/qa-11x-hub-api:latest"
  local web_tag="${namespace}/qa-11x-hub-web:${version}"
  local web_latest="${namespace}/qa-11x-hub-web:latest"

  run_image_build "${docker_bin}" "${mode}" "${platforms}" "${repo_root}/backend" "${api_tag}" "${api_latest}"
  run_image_build "${docker_bin}" "${mode}" "${platforms}" "${repo_root}/frontend" "${web_tag}" "${web_latest}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
