#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Traceability: REQ-006, REQ-008

setup() {
  TEST_TMP="$(mktemp -d)"
  SCRIPT_PATH="${BATS_TEST_DIRNAME}/../../scripts/publicar-docker-hub.sh"
  cat >"${TEST_TMP}/fake-docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*"
EOF
  chmod +x "${TEST_TMP}/fake-docker"
  export HUB_DOCKER_BIN="${TEST_TMP}/fake-docker"
  unset CI GITHUB_ACTIONS GITLAB_CI HUB_RELEASE_VERSION HUB_DOCKER_NAMESPACE HUB_DOCKER_PLATFORMS
}

teardown() {
  rm -rf "${TEST_TMP}"
}

@test "REQ-006 REQ-008: prints usage with --help and rejects unknown arguments" {
  run "${SCRIPT_PATH}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: publicar-docker-hub.sh"* ]]
  [[ "${output}" == *"(default: 1.2.0)"* ]]

  run "${SCRIPT_PATH}" --bogus
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"unknown argument"* ]]
}

@test "REQ-006: refuses automated CI publishing, invalid SemVer, and single-arch platforms" {
  CI="true" run "${SCRIPT_PATH}" --dry-run
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"QA-GIT-GATE-01"* ]]

  run "${SCRIPT_PATH}" --dry-run --version "not-semver"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"invalid SemVer"* ]]

  run "${SCRIPT_PATH}" --dry-run --platforms "linux/amd64"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"linux/amd64 and linux/arm64"* ]]
}

@test "REQ-006: executes local --dry-run without --push and supports explicit local --push" {
  run "${SCRIPT_PATH}" --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"[dry-run]"* ]]
  [[ "${output}" == *"sinfallas/qa-11x-hub-api:1.2.0"* ]]
  [[ "${output}" == *"sinfallas/qa-11x-hub-web:1.2.0"* ]]
  [[ "${output}" != *"--push"* ]]

  run "${SCRIPT_PATH}" --dry-run --version 0.3.0 --namespace sinfallas --platforms linux/amd64,linux/arm64
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"[dry-run]"* ]]
  [[ "${output}" == *"linux/amd64,linux/arm64"* ]]
  [[ "${output}" == *"sinfallas/qa-11x-hub-api:0.3.0"* ]]
  [[ "${output}" == *"sinfallas/qa-11x-hub-web:0.3.0"* ]]
  [[ "${output}" != *"--push"* ]]

  run "${SCRIPT_PATH}" --push --version 0.3.0
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"buildx build --platform linux/amd64,linux/arm64"* ]]
  [[ "${output}" == *"--push"* ]]
}

@test "REQ-006: validate_prod_compose fails closed on missing file, docker.sock, placeholder secret, and unpinned image" {
  # shellcheck disable=SC1090
  source "${SCRIPT_PATH}"

  run validate_prod_compose "${TEST_TMP}/missing.yml"
  [ "${status}" -eq 1 ]

  printf 'services:\n  api:\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n' >"${TEST_TMP}/sock.yml"
  run validate_prod_compose "${TEST_TMP}/sock.yml"
  [ "${status}" -eq 1 ]

  printf 'services:\n  api:\n    environment:\n      POSTGRES_PASSWORD: placeholder_migrator_password_change_me\n' >"${TEST_TMP}/secret.yml"
  run validate_prod_compose "${TEST_TMP}/secret.yml"
  [ "${status}" -eq 1 ]

  printf 'services:\n  api:\n    image: sinfallas/qa-11x-hub-api:0.3.0\n' >"${TEST_TMP}/unpinned.yml"
  run validate_prod_compose "${TEST_TMP}/unpinned.yml"
  [ "${status}" -eq 1 ]

  printf 'services:\n  api:\n    image: sinfallas/qa-11x-hub-api:1.2.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n    command: uvicorn qa_hub.main:app --proxy-headers --forwarded-allow-ips "*"\n' >"${TEST_TMP}/wildcard.yml"
  run validate_prod_compose "${TEST_TMP}/wildcard.yml"
  [ "${status}" -eq 1 ]
}
