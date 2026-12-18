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

    # Canonical fleet.lock.json v1.0 with X-QA11X-Fleet-Hmac signed by repo HMAC key
    * def hmacSha256Hex =
      """
      function(key, text) {
        var mac = javax.crypto.Mac.getInstance('HmacSHA256');
        var spec = new javax.crypto.spec.SecretKeySpec(new java.lang.String(key).getBytes('UTF-8'), 'HmacSHA256');
        mac.init(spec);
        var digest = mac.doFinal(new java.lang.String(text).getBytes('UTF-8'));
        var sb = new java.lang.StringBuilder();
        for (var i = 0; i < digest.length; i++) {
          sb.append(java.lang.String.format('%02x', digest[i] & 0xff));
        }
        return sb.toString();
      }
      """
    * def fleetCompact = '{"certified_at":"2026-12-16T10:00:00Z","images":[{"certified":true,"digest":"sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7","group":"qa-11x","id":"python-uv-3.15","platforms":["linux/amd64","linux/arm64"],"repo":"sinfallas/base-python-uv","tag":"3.15"}],"manifest_sha256":"sha256:1111111111111111111111111111111111111111111111111111111111111111","schema_version":"1.0"}'
    * def fleetDoc = karate.fromString(fleetCompact)
    * def fleetHmacHex = hmacSha256Hex('fake-karate-repo-hmac-secret-11x', fleetCompact)

    Given path '/api/v1/ingest/fleet-lock'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And header X-QA11X-Fleet-Hmac = 'hmac-sha256:' + fleetHmacHex + '  fleet.lock.json'
    And request { repo_slug: '#(repoSlug)', fleet_lock: '#(fleetDoc)' }
    When method post
    Then status 201
    And match response.drift_count == 0
    And match response.hmac_verified == true

    # Tampered fleet HMAC fails closed (422)
    Given path '/api/v1/ingest/fleet-lock'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And header X-QA11X-Fleet-Hmac = 'hmac-sha256:0000000000000000000000000000000000000000000000000000000000000000  fleet.lock.json'
    And request { repo_slug: '#(repoSlug)', fleet_lock: '#(fleetDoc)' }
    When method post
    Then status 422

    # Retired v0.1.0 legacy fleet lock fails closed (422)
    Given path '/api/v1/ingest/fleet-lock'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', fleet_lock: { schema_version: '0.1.0', fleet_version: '3.20.0', images: [{ id: 'python-uv-3.15', repo: 'sinfallas/base-python-uv', tag: '3.15', digest: 'sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7', status: 'OK' }] } }
    When method post
    Then status 422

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
    And request { repo_slug: '#(repoSlug)', fleet_lock: { schema_version: '1.0', manifest_sha256: 'sha256:1111111111111111111111111111111111111111111111111111111111111111', certified_at: '2026-12-14T10:00:00Z', images: [{ id: 'python-uv-3.15', group: 'qa-11x', repo: 'sinfallas/base-python-uv', tag: '3.15', digest: 'sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7', platforms: ['linux/amd64', 'linux/arm64'], certified: true }] } }
    When method post
    Then status 201
    And match response.drift_count == 0
    And match response.hmac_verified == false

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

  @REQ-001 @REQ-003 @REQ-004 @REQ-006
  Scenario: 6. v1.2.0 contracts: trends (summary, sarif-mttr, coverage-msi, fleet-drift), cosign-key registration & SEC-06 private PEM rejection, and WORM checkpoint
    * def repoSlug = 'karate/v120-' + java.util.UUID.randomUUID().toString().substring(0, 8)
    Given path '/api/v1/repositories'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = newIdemKey()
    And request { slug: '#(repoSlug)', display_name: 'Karate v120 Trends & Cosign Repo', declared_tier: 'enterprise', qa11x_version: '3.23.1' }
    When method post
    Then status 201
    * def v120RepoId = response.repository_id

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

    # Seed attestation, two SARIF scans (open -> resolved for MTTR), CI gate with MSI, and fleet-lock
    * def attCore = '{"ast_dependents":[],"blocking_reasons":[],"breaker_health":{"blocked":false,"max_streak":0,"total_oscillations":0},"changed_files":["backend/src/qa_hub/api/trends.py"],"diff_coverage":{"branch_coverage_pct":96.4,"line_coverage_pct":98.2,"status":"PASS"},"generated_at_utc":"2026-12-16T10:00:00Z","git_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","git_tree_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","manifest_sha256":null,"qa_evidence_stages":["lint","unit","mutation"],"release_gate":{"decision":"GO","scope":"full"},"risk_level":"BAJO","schema_version":1,"verdict":"APTO PARA MERGE","worktree_clean":true}'
    * def attDoc = karate.fromString(attCore)
    * set attDoc.attestation_sha256 = sha256Hex(attCore)
    Given path '/api/v1/ingest/attestation'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', attestation: '#(attDoc)' }
    When method post
    Then status 201

    * def mttrFp = '1111111111111111111111111111111111111111111111111111111111111111'
    Given path '/api/v1/ingest/sarif'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', sarif: { version: '2.1.0', runs: [{ tool: { driver: { name: 'qa-11x-v120' } }, results: [{ ruleId: 'SEC-08', level: 'warning', partialFingerprints: { primaryLocationLineHash: '#(mttrFp)' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'backend/src/qa_hub/main.py' }, region: { startLine: 10 } } }] }] }] } }
    When method post
    Then status 201

    # Second SARIF scan without mttrFp resolves the finding so MTTR series has >= 1 resolved bucket
    Given path '/api/v1/ingest/sarif'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', sarif: { version: '2.1.0', runs: [{ tool: { driver: { name: 'qa-11x-v120' } }, results: [] }] } }
    When method post
    Then status 201

    Given path '/api/v1/ingest/ci-gate'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', ci_gate: { schema_version: '1.0.0', provider: 'github', tier: 'enterprise', lang: 'en', verdict: 'PASS', exit_code: 0, skipped_gates: 0, mutation_msi_pct: 91.5, mutation_mode: 'incremental' } }
    When method post
    Then status 201
    And match response.mutation_msi_pct == 91.5
    And match response.mutation_mode == 'incremental'

    Given path '/api/v1/ingest/fleet-lock'
    And header Authorization = 'Bearer ' + ingestorToken
    And header Idempotency-Key = newIdemKey()
    And request { repo_slug: '#(repoSlug)', fleet_lock: { schema_version: '1.0', manifest_sha256: 'sha256:2222222222222222222222222222222222222222222222222222222222222222', certified_at: '2026-12-16T10:00:00Z', images: [{ id: 'python-uv-3.15', group: 'qa-11x', repo: 'sinfallas/base-python-uv', tag: '3.15', digest: 'sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7', platforms: ['linux/amd64', 'linux/arm64'], certified: true }] } }
    When method post
    Then status 201
    And match response.drift_count == 0

    # 1. GET /api/v1/trends/summary (200 auditor + OSHP, 403 ingestor)
    Given path '/api/v1/trends/summary'
    And param window = '30d'
    And param repo_id = v120RepoId
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And match response.window == '30d'
    And match response.days == 30
    And match response.latest_mutation_msi_pct == 91.5
    And match response.latest_mutation_mode == 'incremental'
    And assert response.sarif_resolved_count >= 1
    And match header X-Frame-Options == 'DENY'

    Given path '/api/v1/trends/summary'
    And param window = '30d'
    And header Authorization = 'Bearer ' + ingestorToken
    When method get
    Then status 403

    # 2. GET /api/v1/trends/sarif-mttr (200 auditor, 403 ingestor)
    Given path '/api/v1/trends/sarif-mttr'
    And param window = '30d'
    And param repo_id = v120RepoId
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And match response.window == '30d'
    And match response.days == 30
    And assert response.resolved_total >= 1
    And assert response.points.length >= 1

    Given path '/api/v1/trends/sarif-mttr'
    And header Authorization = 'Bearer ' + ingestorToken
    When method get
    Then status 403

    # 3. GET /api/v1/trends/coverage-msi (200 auditor, 403 ingestor)
    Given path '/api/v1/trends/coverage-msi'
    And param window = '30d'
    And param repo_id = v120RepoId
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And match response.window == '30d'
    And assert response.points.length >= 1

    Given path '/api/v1/trends/coverage-msi'
    And header Authorization = 'Bearer ' + ingestorToken
    When method get
    Then status 403

    # 4. GET /api/v1/trends/fleet-drift (200 auditor, 403 ingestor)
    Given path '/api/v1/trends/fleet-drift'
    And param window = '30d'
    And param repo_id = v120RepoId
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And match response.window == '30d'
    And match response.latest_drift_count == 0
    And assert response.points.length >= 1

    Given path '/api/v1/trends/fleet-drift'
    And header Authorization = 'Bearer ' + ingestorToken
    When method get
    Then status 403

    # 5. POST /api/v1/repositories/{repo_id}/cosign-key (422 private PEM, 403 non-owner, 200 valid public PEM + replay + 409 conflict)
    * def genEcPemPair =
      """
      function() {
        var kpg = java.security.KeyPairGenerator.getInstance('EC');
        kpg.initialize(256);
        var kp = kpg.generateKeyPair();
        var nl = new java.lang.String('\n').getBytes('UTF-8');
        var enc = java.util.Base64.getMimeEncoder(64, nl);
        var pubPem = '-----BEGIN PUBLIC KEY-----\n' + enc.encodeToString(kp.getPublic().getEncoded()) + '\n-----END PUBLIC KEY-----\n';
        var privHead = '-----BEGIN ' + 'PRIVATE KEY-----';
        var privFoot = '-----END ' + 'PRIVATE KEY-----';
        var privPem = privHead + '\n' + enc.encodeToString(kp.getPrivate().getEncoded()) + '\n' + privFoot + '\n';
        return { pubPem: pubPem, privPem: privPem };
      }
      """
    * def pair1 = genEcPemPair()
    * def pair2 = genEcPemPair()

    # SEC-06: private PEM MUST be rejected fail-closed with 422
    Given path '/api/v1/repositories/' + v120RepoId + '/cosign-key'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = newIdemKey()
    And request { cosign_public_key_pem: '#(pair1.privPem)' }
    When method post
    Then status 422

    # RBAC: auditor is forbidden (403)
    Given path '/api/v1/repositories/' + v120RepoId + '/cosign-key'
    And header Authorization = 'Bearer ' + auditorToken
    And header Idempotency-Key = newIdemKey()
    And request { cosign_public_key_pem: '#(pair1.pubPem)' }
    When method post
    Then status 403

    # Valid ECDSA P-256 public key -> 200 + idempotent replay (200) + conflict (409)
    * def cosignIdem = newIdemKey()
    Given path '/api/v1/repositories/' + v120RepoId + '/cosign-key'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = cosignIdem
    And request { cosign_public_key_pem: '#(pair1.pubPem)' }
    When method post
    Then status 200
    And match response.cosign_configured == true
    And match response.slug == repoSlug
    And match response.public_key_sha256 == '#regex [0-9a-f]{64}'

    Given path '/api/v1/repositories/' + v120RepoId + '/cosign-key'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = cosignIdem
    And request { cosign_public_key_pem: '#(pair1.pubPem)' }
    When method post
    Then status 200
    And match header X-Idempotency-Replayed == 'true'

    Given path '/api/v1/repositories/' + v120RepoId + '/cosign-key'
    And header Authorization = 'Bearer ' + ownerToken
    And header Idempotency-Key = cosignIdem
    And request { cosign_public_key_pem: '#(pair2.pubPem)' }
    When method post
    Then status 409

    # 6. GET /api/v1/audit-log/checkpoint (200 auditor + deterministic SHA-256, 403 ingestor, 401 unauth)
    Given path '/api/v1/audit-log/checkpoint'
    And header Authorization = 'Bearer ' + auditorToken
    When method get
    Then status 200
    And match response.schema_version == '1.0.0'
    And match response.valid == true
    And assert response.entry_count >= 1
    And assert response.seq_num >= 1
    And match response.latest_hash == '#regex [0-9a-f]{64}'
    And match response.checkpoint_sha256 == '#regex [0-9a-f]{64}'
    And match header X-Content-Type-Options == 'nosniff'

    Given path '/api/v1/audit-log/checkpoint'
    And header Authorization = 'Bearer ' + ingestorToken
    When method get
    Then status 403

    Given path '/api/v1/audit-log/checkpoint'
    When method get
    Then status 401
