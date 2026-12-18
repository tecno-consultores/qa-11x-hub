#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

setup() {
  TEST_TMP="$(mktemp -d)"
  SCRIPT_PATH="${BATS_TEST_DIRNAME}/../../scripts/hub-ingest.sh"
  printf '{"verdict":"APTO PARA MERGE"}\n' >"${TEST_TMP}/att.json"
  printf '{"version":"2.1.0","runs":[]}\n' >"${TEST_TMP}/audit.sarif"
  printf '{"schema_version":"1.0","images":[]}\n' >"${TEST_TMP}/fleet.lock.json"
  printf 'fake-cli-ingest-token-11x\n' >"${TEST_TMP}/token.sec"
  chmod 0600 "${TEST_TMP}/token.sec"

  # Hermetic stub for docker binary capturing exact Rule Zero arguments
  cat >"${TEST_TMP}/fake-docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*"
EOF
  chmod +x "${TEST_TMP}/fake-docker"
  export HUB_DOCKER_BIN="${TEST_TMP}/fake-docker"
  unset HUB_API_TOKEN
}

teardown() {
  rm -rf "${TEST_TMP}"
}

@test "prints usage and exits 0 when called with no arguments or --help (QA-CLI-TTY-01)" {
  run "${SCRIPT_PATH}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: hub-ingest.sh"* ]]

  run "${SCRIPT_PATH}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Rule Zero"* ]]
}

@test "rejects passing token via argv (--token / --api-token) and unknown flags" {
  run "${SCRIPT_PATH}" --token fake-secret-123456
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"forbidden"* ]]

  run "${SCRIPT_PATH}" --unknown-flag
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"unknown argument"* ]]
}

@test "validates required --hub-url, --repo-slug, artifacts, and token source" {
  run "${SCRIPT_PATH}" --hub-url http://127.0.0.1:8080
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"--hub-url and --repo-slug are required"* ]]

  run "${SCRIPT_PATH}" --hub-url http://127.0.0.1:8080 --repo-slug org/repo
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"at least one of"* ]]

  run "${SCRIPT_PATH}" --hub-url http://127.0.0.1:8080 --repo-slug org/repo --attestation "${TEST_TMP}/missing.json"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"not found"* ]]

  run "${SCRIPT_PATH}" --hub-url http://127.0.0.1:8080 --repo-slug org/repo --attestation "${TEST_TMP}/att.json"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"HUB_API_TOKEN"* ]]
}

@test "enforces 0600 permissions on --token-file and mounts all three artifacts under Rule Zero" {
  chmod 0644 "${TEST_TMP}/token.sec"
  run "${SCRIPT_PATH}" \
    --hub-url http://127.0.0.1:8080 \
    --repo-slug tecno-consultores/qa-11x-hub \
    --attestation "${TEST_TMP}/att.json" \
    --token-file "${TEST_TMP}/token.sec"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"mode 0600 or 0400"* ]]

  chmod 0600 "${TEST_TMP}/token.sec"
  run "${SCRIPT_PATH}" \
    --hub-url http://127.0.0.1:8080 \
    --repo-slug tecno-consultores/qa-11x-hub \
    --attestation "${TEST_TMP}/att.json" \
    --sarif "${TEST_TMP}/audit.sarif" \
    --fleet-lock "${TEST_TMP}/fleet.lock.json" \
    --token-file "${TEST_TMP}/token.sec" \
    --docker-network bridge
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--cap-drop=ALL"* ]]
  [[ "${output}" == *"--security-opt=no-new-privileges:true"* ]]
  [[ "${output}" == *"--read-only"* ]]
  [[ "${output}" == *"--network bridge"* ]]
  [[ "${output}" == *"--token-file /in/token"* ]]
  [[ "${output}" == *"--attestation /in/attestation.json"* ]]
  [[ "${output}" == *"--sarif /in/audit.sarif"* ]]
  [[ "${output}" == *"--fleet-lock /in/fleet.lock.json"* ]]
}

@test "supports HUB_API_TOKEN env pass-through and offline --dry-run mode" {
  HUB_API_TOKEN="fake-env-token-12345678" run "${SCRIPT_PATH}" \
    --hub-url http://127.0.0.1:8080 \
    --repo-slug tecno-consultores/qa-11x-hub \
    --attestation "${TEST_TMP}/att.json"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"-e HUB_API_TOKEN"* ]]
  [[ "${output}" != *"fake-env-token-12345678"* ]]

  run "${SCRIPT_PATH}" \
    --hub-url http://127.0.0.1:8080 \
    --repo-slug tecno-consultores/qa-11x-hub \
    --attestation "${TEST_TMP}/att.json" \
    --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--network none"* ]]
  [[ "${output}" == *"--dry-run"* ]]
}

@test "REQ-005 REQ-008: supports --metadata, --qa11x-version, --compliance-manifest, --ci-gate, --strip-snippets, and --ca-bundle" {
  printf '{"schemaVersion":3,"tier":"enterprise","stacks":["fastapi"]}\n' >"${TEST_TMP}/meta.json"
  printf '{"schema_version":1,"files":[]}\n' >"${TEST_TMP}/manifest.json"
  printf '{"schema_version":"1.0.0","verdict":"PASS"}\n' >"${TEST_TMP}/ci-gate.json"
  printf '%s\n' "-----BEGIN CERTIFICATE-----" "TEST" "-----END CERTIFICATE-----" >"${TEST_TMP}/ca.pem"

  run "${SCRIPT_PATH}" \
    --hub-url https://127.0.0.1:8443 \
    --repo-slug tecno-consultores/qa-11x-hub \
    --sarif "${TEST_TMP}/audit.sarif" \
    --metadata "${TEST_TMP}/meta.json" \
    --qa11x-version 3.20.1 \
    --compliance-manifest "${TEST_TMP}/manifest.json" \
    --ci-gate "${TEST_TMP}/ci-gate.json" \
    --ca-bundle "${TEST_TMP}/ca.pem" \
    --strip-snippets \
    --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--metadata /in/metadata.json"* ]]
  [[ "${output}" == *"--qa11x-version 3.20.1"* ]]
  [[ "${output}" == *"--compliance-manifest /in/compliance-manifest.json"* ]]
  [[ "${output}" == *"--ci-gate /in/ci-gate.json"* ]]
  [[ "${output}" == *"--ca-bundle /in/ca-bundle.pem"* ]]
  [[ "${output}" == *"--strip-snippets"* ]]
  [[ "${output}" == *"--network none"* ]]

  run "${SCRIPT_PATH}" \
    --hub-url https://127.0.0.1:8443 \
    --repo-slug tecno-consultores/qa-11x-hub \
    --metadata "${TEST_TMP}/meta.json" \
    --ca-bundle "${TEST_TMP}/missing-ca.pem" \
    --dry-run
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"ca-bundle file not found"* ]]
}

@test "REQ-003: supports detached --cosign-bundle sidecar mount under Rule Zero offline dry-run" {
  printf '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}\n' >"${TEST_TMP}/att.cosign.bundle"

  run "${SCRIPT_PATH}" \
    --hub-url https://127.0.0.1:8443 \
    --repo-slug tecno-consultores/qa-11x-hub \
    --attestation "${TEST_TMP}/att.json" \
    --cosign-bundle "${TEST_TMP}/att.cosign.bundle" \
    --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--cosign-bundle /in/sidecar.cosign.bundle"* ]]
  [[ "${output}" == *"--network none"* ]]
}

@test "L-02 (QA-AI-TOKEN-ECON-01): supports --json, --limit, and --full compact JSON controls" {
  run "${SCRIPT_PATH}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--json"* ]]
  [[ "${output}" == *"--limit"* ]]
  [[ "${output}" == *"--full"* ]]

  run "${SCRIPT_PATH}" \
    --hub-url http://127.0.0.1:8080 \
    --repo-slug tecno-consultores/qa-11x-hub \
    --attestation "${TEST_TMP}/att.json" \
    --json --limit 5 --full --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--limit 5"* ]]
  [[ "${output}" == *"--full"* ]]
}
