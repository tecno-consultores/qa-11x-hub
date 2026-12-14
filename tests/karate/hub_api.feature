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

  @REQ-001 @REQ-002 @REQ-003 @REQ-004 @REQ-005 @REQ-008
  Scenario: 5. v0.2.0-v0.3.0 interop contracts (R1 null manifest, R2 fleet 1.0, R6 SARIF dedup, metadata, compliance-manifest, ci-gate, token revoke RBAC, /metrics isolation)
    * def repoSlug = 'karate/v030-' + java.util.UUID.randomUUID().toString().substring(0, 8)
    Given path '/api/v1/repositories'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = newIdemKey()
    And request { slug: '#(repoSlug)', display_name: 'Karate v030 Repo', declared_tier: 'standard', qa11x_version: '3.20.0' }
    When method post
    Then status 201
    * def v030RepoId = response.repository_id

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

    # R1 (REQ-001): manifest_sha256: null accepted with canonical SHA-256
    * def nullCore = '{"ast_dependents":[],"blocking_reasons":[],"breaker_health":{"blocked":false,"max_streak":0,"total_oscillations":0},"changed_files":["src/app.py"],"diff_coverage":{"branch_coverage_pct":96.0,"line_coverage_pct":98.0,"status":"PASS"},"generated_at_utc":"2026-12-14T10:00:00Z","git_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","git_tree_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","manifest_sha256":null,"qa_evidence_stages":["lint","unit"],"release_gate":{"decision":"GO","scope":"full"},"risk_level":"BAJO","schema_version":1,"verdict":"APTO PARA MERGE","worktree_clean":true}'
    * def nullAtt = karate.fromString(nullCore)
    * set nullAtt.attestation_sha256 = sha256Hex(nullCore)
    Given path '/api/v1/ingest/attestation'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', attestation: '#(nullAtt)' }
    When method post
    Then status 201
    And match header X-Frame-Options == 'DENY'

    # R2 (REQ-002): canonical qa-11x-fleet-sync 1.0 fleet.lock.json
    Given path '/api/v1/ingest/fleet-lock'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', fleet_lock: { schema_version: '1.0', manifest_sha256: 'sha256:1111111111111111111111111111111111111111111111111111111111111111', certified_at: '2026-12-14T10:00:00Z', images: [{ id: 'python-uv-3.15', group: 'qa-11x', repo: 'sinfallas/base-python-uv', tag: '3.15', digest: 'sha256:af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653', platforms: ['linux/amd64', 'linux/arm64'], certified: true }] } }
    When method post
    Then status 201
    And match response.drift_count == 0
    And match response.deprecated_format == false

    # R6 (REQ-003): rejected suppression active + cross-scan dedup + SEC-06 snippet block
    * def sarifBody = { version: '2.1.0', runs: [{ tool: { driver: { name: 'qa-11x-r6' } }, results: [{ ruleId: 'SEC-08', level: 'error', properties: { 'security-severity': 'invalid' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'backend/src/qa_hub/main.py' }, region: { startLine: 12 } } }], suppressions: [{ kind: 'inSource', status: 'rejected' }] }] }] }
    Given path '/api/v1/ingest/sarif'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', sarif: '#(sarifBody)' }
    When method post
    Then status 201
    And match response.high_count == 1
    And match response.suppression_count == 0
    And match response.new_findings_count == 1

    Given path '/api/v1/ingest/sarif'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', sarif: '#(sarifBody)' }
    When method post
    Then status 201
    And match response.deduplicated_count == 1

    # REQ-004: POST /api/v1/ingest/metadata (201, 200 replay, 409 conflict, 403 auditor)
    * def metaIdem = newIdemKey()
    * def metaReq = { repo_slug: '#(repoSlug)', qa11x_version: '3.20.1', metadata: { schemaVersion: 3, tier: 'enterprise', stacks: ['fastapi', 'vue3'], ruleZeroEphemeralDocker: true } }
    Given path '/api/v1/ingest/metadata'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = metaIdem
    And request metaReq
    When method post
    Then status 201
    And match response.declared_tier == 'enterprise'
    And match header X-Content-Type-Options == 'nosniff'

    Given path '/api/v1/ingest/metadata'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = metaIdem
    And request metaReq
    When method post
    Then status 200
    And match header X-Idempotency-Replayed == 'true'

    Given path '/api/v1/ingest/metadata'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = metaIdem
    And request { repo_slug: '#(repoSlug)', qa11x_version: '3.20.1', metadata: { schemaVersion: 3, tier: 'starter', stacks: [] } }
    When method post
    Then status 409

    Given path '/api/v1/ingest/metadata'
    And header Authorization = 'Bearer ' + auditorToken
    And header Idempotency-Key = newIdemKey()
    And request metaReq
    When method post
    Then status 403

    # REQ-004: POST /api/v1/ingest/compliance-manifest (201, 200 replay, 409 conflict, 403 auditor)
    * def cmCore = '{"bundle_version":"0.2.0","commit_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","files":[{"path":"oscal-assessment-results.json","sha256":"1111111111111111111111111111111111111111111111111111111111111111","size_bytes":512}],"generated_at_utc":"2026-12-14T10:00:00Z","repository":"' + repoSlug + '","schema_version":1,"verdict":"APTO PARA MERGE"}'
    * def cmDoc = karate.fromString(cmCore)
    * set cmDoc.manifest_sha256 = sha256Hex(cmCore)
    * def cmIdem = newIdemKey()
    Given path '/api/v1/ingest/compliance-manifest'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = cmIdem
    And request { repo_slug: '#(repoSlug)', manifest: '#(cmDoc)' }
    When method post
    Then status 201
    And match response.signature_status == 'VERIFIED_SHA256_ONLY'
    And match header X-Frame-Options == 'DENY'

    Given path '/api/v1/ingest/compliance-manifest'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = cmIdem
    And request { repo_slug: '#(repoSlug)', manifest: '#(cmDoc)' }
    When method post
    Then status 200
    And match header X-Idempotency-Replayed == 'true'

    Given path '/api/v1/ingest/compliance-manifest'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = cmIdem
    And request { repo_slug: '#(repoSlug)', manifest: { schema_version: 1 } }
    When method post
    Then status 409

    Given path '/api/v1/ingest/compliance-manifest'
    And header Authorization = 'Bearer ' + auditorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', manifest: '#(cmDoc)' }
    When method post
    Then status 403

    # REQ-004: POST /api/v1/ingest/ci-gate (201, 200 replay, 409 conflict, 403 auditor)
    * def ciIdem = newIdemKey()
    * def ciPayload = { repo_slug: '#(repoSlug)', ci_gate: { schema_version: '1.0.0', provider: 'gitlab', tier: 'enterprise', lang: 'en', verdict: 'PASS', exit_code: 0, skipped_gates: 0 } }
    Given path '/api/v1/ingest/ci-gate'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = ciIdem
    And request ciPayload
    When method post
    Then status 201
    And match response.verdict == 'PASS'
    And match header Strict-Transport-Security contains 'max-age='

    Given path '/api/v1/ingest/ci-gate'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = ciIdem
    And request ciPayload
    When method post
    Then status 200
    And match header X-Idempotency-Replayed == 'true'

    Given path '/api/v1/ingest/ci-gate'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = ciIdem
    And request { repo_slug: '#(repoSlug)', ci_gate: { schema_version: '1.0.0', provider: 'azure', tier: 'enterprise', lang: 'en', verdict: 'FAIL', exit_code: 1, skipped_gates: 0 } }
    When method post
    Then status 409

    Given path '/api/v1/ingest/ci-gate'
    And header Authorization = 'Bearer ' + auditorToken
    And header Idempotency-Key = newIdemKey()
    And request ciPayload
    When method post
    Then status 403

    # REQ-004: Token revocation RBAC (403 non-owner, 404 unknown UUID for owner) & REQ-005 /metrics isolation
    Given path '/api/v1/tokens/00000000-0000-0000-0000-000000000099/revoke'
    And header Authorization = 'Bearer ' + auditorToken
    And header Idempotency-Key = newIdemKey()
    And request { reason: 'forbidden' }
    When method post
    Then status 403

    Given path '/api/v1/tokens/00000000-0000-0000-0000-000000000099/revoke'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = newIdemKey()
    And request { reason: 'not-found-check' }
    When method post
    Then status 404

    Given path '/metrics'
    When method get
    Then status 401

    Given path '/metrics'
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 403

    Given path '/metrics'
    And header Authorization = 'Bearer ' + ownerToken
    When method get
    Then status 200
