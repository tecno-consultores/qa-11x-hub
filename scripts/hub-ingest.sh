#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Rule Zero CLI wrapper for ingesting QA-11X attestations, SARIF v2.1.0, and fleet.lock.json.

set -euo pipefail

readonly PYTHON_IMAGE="sinfallas/base-python-uv:3.15@sha256:af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653"

usage() {
  cat <<'EOF'
Usage: hub-ingest.sh --hub-url <url> --repo-slug <org/repo> [OPTIONS]

Ingests signed QA-11X artifacts into qa-11x-hub inside a non-root ephemeral Docker container (Rule Zero).
Reads the API token strictly from HUB_API_TOKEN env var or --token-file (chmod 0600). Never pass tokens in argv.

Options:
  --hub-url <url>          Target qa-11x-hub base URL (e.g. http://127.0.0.1:8080)
  --repo-slug <org/repo>   Registered repository slug
  --attestation <path>     Path to pr_verdict_attestation.json
  --sarif <path>           Path to SARIF v2.1.0 file
  --fleet-lock <path>      Path to fleet.lock.json
  --token-file <path>      Path to chmod 0600 file containing Bearer API token
  --docker-network <name>  Optional Docker network name (default: host)
  --dry-run                Validate files and compute deterministic Idempotency-Key without HTTP POST
  -h, --help               Show this help message and exit
EOF
}

resolve_abs_file() {
  local raw_path="$1"
  local label="$2"
  if [[ ! -f "${raw_path}" ]]; then
    echo "Error: ${label} file not found: ${raw_path}" >&2
    return 1
  fi
  local dir_part base_part
  dir_part="$(cd "$(dirname "${raw_path}")" && pwd -P)"
  base_part="$(basename "${raw_path}")"
  printf '%s/%s\n' "${dir_part}" "${base_part}"
}

validate_token_file_mode() {
  local file_path="$1"
  local perms
  perms="$(stat -c '%a' "${file_path}")"
  if [[ "${perms}" != "600" && "${perms}" != "400" ]]; then
    echo "Error: --token-file must have mode 0600 or 0400 (got ${perms})" >&2
    return 1
  fi
}

main() {
  local hub_url=""
  local repo_slug=""
  local attestation=""
  local sarif=""
  local fleet_lock=""
  local token_file=""
  local docker_network="host"
  local dry_run="0"

  if [[ $# -eq 0 ]]; then
    usage
    return 0
  fi

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h | --help)
        usage
        return 0
        ;;
      --token | --api-token)
        echo "Error: passing tokens via argv ($1) is forbidden; use HUB_API_TOKEN or --token-file (0600)" >&2
        return 2
        ;;
      --hub-url)
        hub_url="${2:-}"
        shift 2
        ;;
      --repo-slug)
        repo_slug="${2:-}"
        shift 2
        ;;
      --attestation)
        attestation="${2:-}"
        shift 2
        ;;
      --sarif)
        sarif="${2:-}"
        shift 2
        ;;
      --fleet-lock)
        fleet_lock="${2:-}"
        shift 2
        ;;
      --token-file)
        token_file="${2:-}"
        shift 2
        ;;
      --docker-network)
        docker_network="${2:-host}"
        shift 2
        ;;
      --dry-run)
        dry_run="1"
        shift
        ;;
      *)
        echo "Error: unknown argument '$1'" >&2
        return 2
        ;;
    esac
  done

  if [[ -z "${hub_url}" || -z "${repo_slug}" ]]; then
    echo "Error: --hub-url and --repo-slug are required" >&2
    return 2
  fi

  if [[ -z "${attestation}" && -z "${sarif}" && -z "${fleet_lock}" ]]; then
    echo "Error: specify at least one of --attestation, --sarif, or --fleet-lock" >&2
    return 2
  fi

  local script_dir client_script
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
  client_script="${script_dir}/hub_ingest_client.py"

  local docker_args=(run --rm --restart=no --init --cpus=1 --memory=512m --pids-limit=128)
  docker_args+=(--cap-drop=ALL --security-opt=no-new-privileges:true --read-only)
  docker_args+=(--tmpfs "/tmp:size=32m,noexec,nosuid,nodev" -u "$(id -u):$(id -g)")
  docker_args+=(-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "${client_script}:/opt/hub_ingest_client.py:ro")

  if [[ "${dry_run}" == "1" ]]; then
    docker_args+=(--network none)
  else
    docker_args+=(--network "${docker_network}")
  fi

  local py_args=(python3 /opt/hub_ingest_client.py --hub-url "${hub_url}" --repo-slug "${repo_slug}")

  if [[ -n "${attestation}" ]]; then
    local abs_att
    abs_att="$(resolve_abs_file "${attestation}" "attestation")"
    docker_args+=(-v "${abs_att}:/in/attestation.json:ro")
    py_args+=(--attestation /in/attestation.json)
  fi

  if [[ -n "${sarif}" ]]; then
    local abs_sarif
    abs_sarif="$(resolve_abs_file "${sarif}" "sarif")"
    docker_args+=(-v "${abs_sarif}:/in/audit.sarif:ro")
    py_args+=(--sarif /in/audit.sarif)
  fi

  if [[ -n "${fleet_lock}" ]]; then
    local abs_fleet
    abs_fleet="$(resolve_abs_file "${fleet_lock}" "fleet-lock")"
    docker_args+=(-v "${abs_fleet}:/in/fleet.lock.json:ro")
    py_args+=(--fleet-lock /in/fleet.lock.json)
  fi

  if [[ "${dry_run}" == "1" ]]; then
    py_args+=(--dry-run)
  elif [[ -n "${HUB_API_TOKEN:-}" ]]; then
    docker_args+=(-e HUB_API_TOKEN)
  elif [[ -n "${token_file}" ]]; then
    local abs_tok
    abs_tok="$(resolve_abs_file "${token_file}" "token-file")"
    validate_token_file_mode "${abs_tok}"
    docker_args+=(-v "${abs_tok}:/in/token:ro")
    py_args+=(--token-file /in/token)
  else
    echo "Error: provide HUB_API_TOKEN env var or --token-file (chmod 0600)" >&2
    return 2
  fi

  local docker_bin="${HUB_DOCKER_BIN:-docker}"
  "${docker_bin}" "${docker_args[@]}" "${PYTHON_IMAGE}" "${py_args[@]}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
