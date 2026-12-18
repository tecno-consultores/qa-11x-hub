#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Rule Zero CLI wrapper for ingesting signed QA-11X governance artifacts into qa-11x-hub.

set -euo pipefail

readonly PYTHON_IMAGE="sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7"

usage() {
  cat <<'EOF'
Usage: hub-ingest.sh --hub-url <url> --repo-slug <org/repo> [OPTIONS]

Ingests signed QA-11X artifacts into qa-11x-hub inside a non-root ephemeral Docker container (Rule Zero).
Reads the API token strictly from HUB_API_TOKEN env var or --token-file (chmod 0600). Never pass tokens in argv.

Options:
  --hub-url <url>                Target qa-11x-hub base URL (e.g. http://127.0.0.1:8080)
  --repo-slug <org/repo>         Registered repository slug
  --attestation <path>           Path to pr_verdict_attestation.json
  --sarif <path>                 Path to SARIF v2.1.0 file
  --fleet-lock <path>            Path to fleet.lock.json
  --metadata <path>              Path to .qa-11x.json v3 metadata file
  --qa11x-version <ver>          Optional QA-11X version override with --metadata
  --compliance-manifest <path>   Path to bundle-manifest.json (schema_version 1)
  --ci-gate <path>               Path to ci_gate_result.json (schema_version 1.0.0)
  --cosign-bundle <path>         Optional detached .cosign.bundle sidecar sent via X-QA11X-Cosign-Bundle
  --strip-snippets               Strip SARIF snippet/contextRegion/contents/rendered before POST (SEC-06)
  --ca-bundle <path>             Path to custom TLS CA certificate bundle PEM
  --token-file <path>            Path to chmod 0600 file containing Bearer API token
  --docker-network <name>        Optional Docker network name (default: host)
  --dry-run                      Validate files and compute deterministic Idempotency-Key without HTTP POST
  --json                         Emit deterministic compact ANSI-free JSON (default client format; QA-AI-TOKEN-ECON-01)
  --limit <N>                    Cap results array entries in JSON output (default: 20)
  --full                         Disable --limit truncation in JSON output
  -h, --help                     Show this help message and exit

Exit codes:
  0  Success (or --dry-run / --help)
  1  Artifact missing, permission error, or Hub HTTP failure
  2  CLI argument/usage error or forbidden argv token

Examples:
  hub-ingest.sh --hub-url http://127.0.0.1:8080 --repo-slug org/repo --attestation pr_verdict_attestation.json --cosign-bundle pr_verdict_attestation.json.cosign.bundle --dry-run
  HUB_API_TOKEN=... hub-ingest.sh --hub-url https://hub.local --repo-slug org/repo --ci-gate ci_gate_result.json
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

mount_optional_artifact() {
  local host_path="$1"
  local label="$2"
  local container_path="$3"
  local flag_name="$4"
  if [[ -z "${host_path}" ]]; then
    return 0
  fi
  local abs_path
  abs_path="$(resolve_abs_file "${host_path}" "${label}")"
  DOCKER_ARGS+=(-v "${abs_path}:${container_path}:ro")
  PY_ARGS+=("${flag_name}" "${container_path}")
}

main() {
  local hub_url=""
  local repo_slug=""
  local attestation=""
  local sarif=""
  local fleet_lock=""
  local metadata=""
  local qa11x_version=""
  local compliance_manifest=""
  local ci_gate=""
  local cosign_bundle=""
  local strip_snippets="0"
  local ca_bundle=""
  local token_file=""
  local docker_network="host"
  local dry_run="0"
  local json_limit=""
  local json_full="0"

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
      --metadata)
        metadata="${2:-}"
        shift 2
        ;;
      --qa11x-version)
        qa11x_version="${2:-}"
        shift 2
        ;;
      --compliance-manifest)
        compliance_manifest="${2:-}"
        shift 2
        ;;
      --ci-gate)
        ci_gate="${2:-}"
        shift 2
        ;;
      --cosign-bundle)
        cosign_bundle="${2:-}"
        shift 2
        ;;
      --strip-snippets)
        strip_snippets="1"
        shift
        ;;
      --ca-bundle)
        ca_bundle="${2:-}"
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
      --json)
        shift
        ;;
      --limit)
        json_limit="${2:-}"
        shift 2
        ;;
      --full)
        json_full="1"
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

  if [[ -z "${attestation}" && -z "${sarif}" && -z "${fleet_lock}" && -z "${metadata}" && -z "${compliance_manifest}" && -z "${ci_gate}" ]]; then
    echo "Error: specify at least one of --attestation, --sarif, --fleet-lock, --metadata, --compliance-manifest, or --ci-gate" >&2
    return 2
  fi

  local script_path script_dir client_script
  script_path="$(readlink -f "${BASH_SOURCE[0]}")"
  script_dir="$(dirname "${script_path}")"
  client_script="${script_dir}/hub_ingest_client.py"

  DOCKER_ARGS=(run --rm --restart=no --init --cpus=1 --memory=512m --pids-limit=128)
  DOCKER_ARGS+=(--cap-drop=ALL --security-opt=no-new-privileges:true --read-only)
  DOCKER_ARGS+=(--tmpfs "/tmp:size=32m,noexec,nosuid,nodev" -u "$(id -u):$(id -g)")
  DOCKER_ARGS+=(-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "${client_script}:/opt/hub_ingest_client.py:ro")

  if [[ "${dry_run}" == "1" ]]; then
    DOCKER_ARGS+=(--network none)
  else
    DOCKER_ARGS+=(--network "${docker_network}")
  fi

  PY_ARGS=(python3 /opt/hub_ingest_client.py --hub-url "${hub_url}" --repo-slug "${repo_slug}")

  mount_optional_artifact "${attestation}" "attestation" "/in/attestation.json" "--attestation"
  mount_optional_artifact "${sarif}" "sarif" "/in/audit.sarif" "--sarif"
  mount_optional_artifact "${fleet_lock}" "fleet-lock" "/in/fleet.lock.json" "--fleet-lock"
  mount_optional_artifact "${metadata}" "metadata" "/in/metadata.json" "--metadata"
  mount_optional_artifact "${compliance_manifest}" "compliance-manifest" "/in/compliance-manifest.json" "--compliance-manifest"
  mount_optional_artifact "${ci_gate}" "ci-gate" "/in/ci-gate.json" "--ci-gate"
  mount_optional_artifact "${cosign_bundle}" "cosign-bundle" "/in/sidecar.cosign.bundle" "--cosign-bundle"
  mount_optional_artifact "${ca_bundle}" "ca-bundle" "/in/ca-bundle.pem" "--ca-bundle"

  if [[ -n "${qa11x_version}" ]]; then
    PY_ARGS+=(--qa11x-version "${qa11x_version}")
  fi

  if [[ "${strip_snippets}" == "1" ]]; then
    PY_ARGS+=(--strip-snippets)
  fi

  if [[ -n "${json_limit}" ]]; then
    PY_ARGS+=(--limit "${json_limit}")
  fi

  if [[ "${json_full}" == "1" ]]; then
    PY_ARGS+=(--full)
  fi

  if [[ "${dry_run}" == "1" ]]; then
    PY_ARGS+=(--dry-run)
  elif [[ -n "${HUB_API_TOKEN:-}" ]]; then
    DOCKER_ARGS+=(-e HUB_API_TOKEN)
  elif [[ -n "${token_file}" ]]; then
    local abs_tok
    abs_tok="$(resolve_abs_file "${token_file}" "token-file")"
    validate_token_file_mode "${abs_tok}"
    DOCKER_ARGS+=(-v "${abs_tok}:/in/token:ro")
    PY_ARGS+=(--token-file /in/token)
  else
    echo "Error: provide HUB_API_TOKEN env var or --token-file (chmod 0600)" >&2
    return 2
  fi

  local docker_bin="${HUB_DOCKER_BIN:-docker}"
  "${docker_bin}" "${DOCKER_ARGS[@]}" "${PYTHON_IMAGE}" "${PY_ARGS[@]}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
