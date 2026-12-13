# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

Feature: QA-11X Hub Black-Box HTTP Contracts (OSHP, RBAC, Idempotency, Attestations, WORM)

  Background:
    * def envBaseUrl = java.lang.System.getenv('API_BASE_URL')
    * url karate.properties['api.base.url'] || envBaseUrl || 'http://api:8000'
    * def ownerToken = java.lang.System.getenv('HUB_OWNER_TOKEN') || 'fake-hub-owner-token-11x-qa'
    * def auditorToken = java.lang.System.getenv('HUB_AUDITOR_TOKEN') || 'fake-hub-auditor-token-11x-qa'
    * def ingestorToken = java.lang.System.getenv('HUB_INGESTOR_TOKEN') || 'fake-hub-ingestor-token-11x-qa'
    * def newIdemKey = function(){ return java.util.UUID.randomUUID() + '' }
    * configure headers = { 'Content-Type': 'application/json', 'Accept': 'application/json' }

  Scenario: 1. Healthcheck returns healthy PG17 + KeyDB and enforces OWASP OSHP headers
    Given path '/health'
    When method get
    Then status 200
    And match response.status == 'healthy'
    And match response.service == 'qa-11x-hub'
    And match response.database == 'ok'
    And match response.keydb == 'ok'
    And match header X-Content-Type-Options == 'nosniff'
    And match header X-Frame-Options == 'DENY'
    And match header Strict-Transport-Security contains 'max-age='
    And match header Content-Security-Policy contains "default-src 'none'"

  Scenario: 2. Unauthenticated requests return 401 and RBAC enforces 403 across roles
    Given path '/api/v1/dashboard/summary'
    When method get
    Then status 401

    Given path '/api/v1/dashboard/summary'
    And header Authorization = 'Bearer ' + ingestorToken
    When method get
    Then status 403

    Given path '/api/v1/repositories'
    And header Authorization = 'Bearer ' + auditorToken
    And header Idempotency-Key = newIdemKey()
    And request { slug: 'karate/forbidden-repo', display_name: 'Forbidden', declared_tier: 'standard', qa11x_version: '3.20.0' }
    When method post
    Then status 403

  Scenario: 3. Repository creation enforces Idempotency-Key (400 missing, 201 create, 200 replay, 409 conflict)
    Given path '/api/v1/repositories'
    And header Authorization = 'Bearer ' + ownerToken
    And request { slug: 'karate/no-idem-repo', display_name: 'Missing Key', declared_tier: 'standard', qa11x_version: '3.20.0' }
    When method post
    Then status 400

    * def repoSlug = 'karate/repo-' + java.util.UUID.randomUUID().toString().substring(0, 8)
    * def idemKey = newIdemKey()
    * def payload = { slug: '#(repoSlug)', display_name: 'Karate Contract Repo', declared_tier: 'enterprise', qa11x_version: '3.20.0' }

    Given path '/api/v1/repositories'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = idemKey
    And request payload
    When method post
    Then status 201
    And match response.slug == repoSlug
    * def createdId = response.repository_id

    Given path '/api/v1/repositories'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = idemKey
    And request payload
    When method post
    Then status 200
    And match header X-Idempotency-Replayed == 'true'
    And match response.repository_id == createdId

    Given path '/api/v1/repositories'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = idemKey
    And request { slug: 'karate/conflict-other', display_name: 'Conflict', declared_tier: 'starter', qa11x_version: '3.20.0' }
    When method post
    Then status 409

  Scenario: 4. Signed attestation, SARIF, fleet.lock ingestion, dashboard summary, compliance export, and WORM verify-chain
    * def repoSlug = 'karate/posture-' + java.util.UUID.randomUUID().toString().substring(0, 8)
    Given path '/api/v1/repositories'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = newIdemKey()
    And request { slug: '#(repoSlug)', display_name: 'Karate Posture Repo', declared_tier: 'enterprise', qa11x_version: '3.20.0' }
    When method post
    Then status 201
    * def postureRepoId = response.repository_id

    # Compute exact canonical SHA-256 matching generate_pr_verdict.py
    * def sha256Hex =
      """
      function(text) {
        var md = java.security.MessageDigest.getInstance('SHA-256');
        var digest = md.digest(new java.lang.String(text).getBytes('UTF-8'));
        var sb = new java.lang.StringBuilder();
        for (var i = 0; i < digest.length; i++) {
          sb.append(java.lang.String.format('%02x', digest[i] & 0xff));
        }
        return sb.toString();
      }
      """
    * def canonicalCore = '{"ast_dependents":["backend/tests/test_api.unit.py"],"blocking_reasons":[],"breaker_health":{"blocked":false,"max_streak":0,"total_oscillations":0},"changed_files":["backend/src/qa_hub/main.py"],"diff_coverage":{"branch_coverage_pct":96.5,"line_coverage_pct":98.0,"status":"PASS"},"generated_at_utc":"2026-12-13T12:00:00Z","git_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","git_tree_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","manifest_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","qa_evidence_stages":["lint","unit"],"release_gate":{"decision":"GO","scope":"full"},"risk_level":"BAJO","schema_version":1,"verdict":"APTO PARA MERGE","worktree_clean":true}'
    * def attSha = sha256Hex(canonicalCore)
    * def validAtt = karate.fromString(canonicalCore)
    * set validAtt.attestation_sha256 = attSha

    * def attIdem = newIdemKey()
    Given path '/api/v1/ingest/attestation'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = attIdem
    And request { repo_slug: '#(repoSlug)', attestation: '#(validAtt)' }
    When method post
    Then status 201
    And match response.signature_status == 'VERIFIED_SHA256_ONLY'
    And match response.verdict == 'APTO PARA MERGE'

    # Replay attestation with same Idempotency-Key -> 200
    Given path '/api/v1/ingest/attestation'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = attIdem
    And request { repo_slug: '#(repoSlug)', attestation: '#(validAtt)' }
    When method post
    Then status 200
    And match header X-Idempotency-Replayed == 'true'

    # Tampered attestation -> 422 SIGNATURE_MISMATCH
    * def badAtt = karate.fromString(canonicalCore)
    * set badAtt.attestation_sha256 = '0000000000000000000000000000000000000000000000000000000000000000'
    Given path '/api/v1/ingest/attestation'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', attestation: '#(badAtt)' }
    When method post
    Then status 422
    And match response.signature_status == 'SIGNATURE_MISMATCH'

    # Rotate repository HMAC key via Vault AES-256-GCM
    Given path '/api/v1/repositories/' + postureRepoId + '/hmac-key'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = newIdemKey()
    And request { hmac_key: 'fake-karate-repo-hmac-secret-11x' }
    When method post
    Then status 200
    And match response.hmac_configured == true

    # Ingest SARIF v2.1.0 summary (zero source code) and fleet.lock.json
    Given path '/api/v1/ingest/sarif'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', sarif: { version: '2.1.0', runs: [{ tool: { driver: { name: 'qa-11x-karate' } }, results: [{ ruleId: 'SEC-08', level: 'warning', locations: [{ physicalLocation: { artifactLocation: { uri: 'backend/src/qa_hub/main.py' } } }] }] }] } }
    When method post
    Then status 201
    And match response.medium_count == 1

    Given path '/api/v1/ingest/fleet-lock'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', fleet_lock: { schema_version: '1.0', fleet_version: '3.20.0', images: [{ id: 'python-uv-3.15', repo: 'sinfallas/base-python-uv', tag: '3.15', digest: 'sha256:af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653', status: 'OK' }] } }
    When method post
    Then status 201
    And match response.drift_count == 0

    # Repository detail, dashboard summary, compliance exports, audit-log, and WORM verify-chain
    Given path '/api/v1/repositories/' + postureRepoId
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And match response.repository.slug == repoSlug

    Given path '/api/v1/dashboard/summary'
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And assert response.total_repositories >= 1
    And match response.viewer_role == 'auditor'

    Given path '/api/v1/exports/compliance'
    And param format = 'json'
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And match response.worm_chain.valid == true

    Given path '/api/v1/audit-log'
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And assert response.length >= 3

    Given path '/api/v1/audit-log/verify-chain'
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And match response.valid == true
    And assert response.checked_entries >= 3
