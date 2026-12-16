// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createMemoryHistory, createRouter } from 'vue-router';
import * as apiClient from '@/services/apiClient';
import { useSessionStore } from '@/stores/session';
import type {
  AuditLogEntry,
  ChainVerifyStatus,
  DashboardSummary,
  RepositoryDetail,
} from '@/types/hub';
import DashboardView from '@/views/DashboardView.vue';
import RepoDetailView from '@/views/RepoDetailView.vue';

const SUMMARY: DashboardSummary = {
  tenant_slug: 'tecno-alpha',
  tenant_name: 'Tecno Alpha',
  viewer_role: 'owner',
  latest_qa11x_version: '3.20.0',
  total_repositories: 1,
  merge_ready_count: 1,
  merge_ready_pct: 100,
  tier_distribution: { starter: 0, standard: 0, enterprise: 1 },
  sarif_critical_total: 0,
  sarif_high_total: 1,
  sarif_medium_total: 0,
  active_suppressions_total: 1,
  version_drift_count: 0,
  fleet_drift_count: 0,
  verified_hmac_count: 1,
};

const DETAIL: RepositoryDetail = {
  repository: {
    repository_id: 'repo-1',
    slug: 'tecno-consultores/qa-11x-hub',
    display_name: 'QA-11X Hub',
    declared_tier: 'enterprise',
    qa11x_version: '3.20.0',
    version_drift: false,
    hmac_configured: true,
    fleet_lock_sha256: 'a'.repeat(64),
    fleet_version: '3.20.0',
    fleet_drift_count: 0,
    latest_verdict: 'APTO PARA MERGE',
    latest_risk_level: 'BAJO',
    latest_signature_status: 'VERIFIED_HMAC',
    latest_line_coverage_pct: 98.5,
    latest_branch_coverage_pct: 96.0,
    latest_attestation_at: '2026-12-13T12:00:00Z',
    latest_git_head_sha: 'a'.repeat(40),
    latest_sarif_critical: 0,
    latest_sarif_high: 1,
    latest_sarif_medium: 0,
    latest_sarif_low: 0,
    latest_suppression_count: 1,
    stacks: ['fastapi', 'vue3'],
    latest_ci_gate_verdict: 'PASS',
    latest_ci_gate_provider: 'gitlab',
    latest_compliance_verdict: 'APTO PARA MERGE',
  },
  attestations: [
    {
      id: 'att-1',
      generated_at_utc: '2026-12-13T12:00:00Z',
      git_head_sha: 'a'.repeat(40),
      verdict: 'APTO PARA MERGE',
      risk_level: 'BAJO',
      signature_status: 'VERIFIED_HMAC',
      cosign_status: 'VERIFIED_COSIGN',
      line_coverage_pct: 98.5,
      branch_coverage_pct: 96.0,
      release_gate_decision: 'GO',
      breaker_blocked: false,
      qa_evidence_stages: ['lint', 'unit'],
      blocking_reasons: [],
    },
  ],
  sarif_reports: [
    {
      id: 'sarif-1',
      created_at: '2026-12-13T12:01:00Z',
      tool_name: 'qa-11x-audit',
      critical_count: 0,
      high_count: 1,
      medium_count: 0,
      low_count: 0,
      suppression_count: 1,
      rules_summary: [],
    },
  ],
  suppression_aging: [
    {
      fingerprint: 'a'.repeat(64),
      rule_id: 'INFO-01',
      artifact_uri: 'backend/src/qa_hub/config.py',
      first_seen_at: '2026-12-01T10:00:00Z',
      last_seen_at: '2026-12-14T10:00:00Z',
      age_days: 13,
      justification: 'ADR-002',
    },
  ],
  ci_gate_runs: [
    {
      id: 'ci-1',
      created_at: '2026-12-14T10:00:00Z',
      provider: 'gitlab',
      tier: 'enterprise',
      verdict: 'PASS',
      exit_code: 0,
      skipped_gates: 0,
      mutation_msi_pct: 89.5,
      mutation_mode: 'incremental',
    },
  ],
  compliance_manifests: [
    {
      id: 'cm-1',
      created_at: '2026-12-14T10:00:00Z',
      bundle_version: '0.2.0',
      verdict: 'APTO PARA MERGE',
      signature_status: 'VERIFIED_HMAC',
      cosign_status: 'VERIFIED_COSIGN',
      manifest_sha256: 'f'.repeat(64),
      files_count: 3,
    },
  ],
};

const CHAIN: ChainVerifyStatus = {
  valid: true,
  checked_entries: 4,
  latest_seq_num: 4,
  latest_hash: 'f'.repeat(64),
  broken_seq_num: null,
  reason: null,
};

const AUDIT_LOGS: AuditLogEntry[] = [
  {
    id: 'aud-1',
    seq_num: 1,
    actor_name: 'alpha-owner',
    actor_role: 'owner',
    resource_name: 'tecno-consultores/qa-11x-hub',
    action: 'attestation.ingest',
    outcome: 'ACCEPTED',
    details: {},
    prev_hash: '0'.repeat(64),
    entry_hash: 'f'.repeat(64),
    created_at: '2026-12-13T12:00:00Z',
  },
];

describe('DashboardView and RepoDetailView', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.spyOn(apiClient, 'fetchTrendsSummary').mockResolvedValue({
      window: '30d',
      days: 30,
      repo_id: null,
      generated_at_utc: '2026-12-16T12:00:00Z',
      sarif_mttr_mean_hours: 4.5,
      sarif_mttr_median_hours: 4.0,
      sarif_resolved_count: 2,
      sarif_open_count: 1,
      latest_line_coverage_pct: 98.5,
      latest_branch_coverage_pct: 96.0,
      latest_mutation_msi_pct: 89.5,
      latest_mutation_mode: 'incremental',
      latest_fleet_drift_count: 0,
      verification_counts: {
        verified_cosign: 1,
        verified_hmac: 1,
        verified_sha256_only: 0,
        unsigned_cosign: 0,
      },
    });
    vi.spyOn(apiClient, 'fetchSarifMttrTrend').mockResolvedValue({
      window: '30d',
      days: 30,
      repo_id: null,
      mean_resolution_hours: 4.5,
      median_resolution_hours: 4.0,
      resolved_total: 2,
      open_total: 1,
      points: [
        { bucket_date: '2026-12-15', resolved_count: 2, mean_hours: 4.5, median_hours: 4.0 },
      ],
    });
    vi.spyOn(apiClient, 'fetchCoverageMsiTrend').mockResolvedValue({
      window: '30d',
      days: 30,
      repo_id: null,
      points: [
        {
          bucket_date: '2026-12-15',
          line_coverage_pct: 98.5,
          branch_coverage_pct: 96.0,
          mutation_msi_pct: 89.5,
          mutation_mode: 'incremental',
          samples_count: 2,
        },
      ],
    });
    vi.spyOn(apiClient, 'fetchFleetDriftTrend').mockResolvedValue({
      window: '30d',
      days: 30,
      repo_id: null,
      latest_drift_count: 0,
      max_drift_count: 1,
      points: [
        {
          bucket_date: '2026-12-15',
          fleet_drift_count: 0,
          cosign_verified_count: 1,
          snapshots_count: 1,
        },
      ],
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('handles dual refresh, navigation, and timer cleanup', async () => {
    const pinia = createPinia();
    setActivePinia(pinia);
    const store = useSessionStore();
    store.apiToken = 'fake-view-token-123456';
    store.summary = SUMMARY;
    store.repositories = [DETAIL.repository];
    store.wormStatus = CHAIN;

    const refreshSpy = vi.spyOn(store, 'refreshPosture').mockResolvedValue();
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', name: 'dashboard', component: DashboardView },
        {
          path: '/repositories/:repoId',
          name: 'repo-detail',
          component: RepoDetailView,
          props: true,
        },
      ],
    });
    await router.push('/');
    await router.isReady();

    const wrapper = mount(DashboardView, { global: { plugins: [pinia, router] } });
    const refreshBtn = wrapper.findAll('button').find((b) => b.text().includes('Refrescar'));
    await refreshBtn?.trigger('click');
    expect(refreshSpy).toHaveBeenCalledWith(true);

    vi.advanceTimersByTime(60_000);
    expect(refreshSpy).toHaveBeenCalledWith(false);

    await wrapper.find('.repo-link-btn').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.name).toBe('repo-detail');

    refreshSpy.mockRejectedValueOnce(new Error('Down'));
    await refreshBtn?.trigger('click');
    wrapper.unmount();
  });

  it('handles compliance JSON/CSV exports and degraded errors', async () => {
    const pinia = createPinia();
    setActivePinia(pinia);
    const store = useSessionStore();
    store.apiToken = 'fake-view-token-123456';
    store.summary = SUMMARY;
    store.repositories = [DETAIL.repository];
    store.wormStatus = CHAIN;

    vi.spyOn(apiClient, 'downloadComplianceExport').mockResolvedValue({
      filename: 'qa-11x-compliance.json',
      blob: new Blob(['{}'], { type: 'application/json' }),
    });
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn(() => 'blob:mock'),
      revokeObjectURL: vi.fn(),
    });

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/', name: 'dashboard', component: DashboardView }],
    });
    await router.push('/');
    await router.isReady();

    const wrapper = mount(DashboardView, { global: { plugins: [pinia, router] } });
    const jsonBtn = wrapper.findAll('button').find((b) => b.text().includes('Exportar JSON'));
    await jsonBtn?.trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('qa-11x-compliance.json');

    vi.spyOn(apiClient, 'downloadComplianceExport').mockRejectedValueOnce(
      new Error('Export denied')
    );
    const csvBtn = wrapper.findAll('button').find((b) => b.text().includes('Exportar CSV'));
    await csvBtn?.trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Export denied');
  });

  it('fetches WORM checkpoint and handles checkpoint errors cleanly', async () => {
    const pinia = createPinia();
    setActivePinia(pinia);
    const store = useSessionStore();
    store.apiToken = 'fake-view-token-123456';
    store.summary = SUMMARY;
    store.repositories = [DETAIL.repository];
    store.wormStatus = CHAIN;
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/', name: 'dashboard', component: DashboardView }],
    });
    await router.push('/');
    await router.isReady();
    const wrapper = mount(DashboardView, { global: { plugins: [pinia, router] } });

    vi.spyOn(apiClient, 'fetchWormCheckpoint').mockResolvedValueOnce({
      schema_version: '1.0.0',
      tenant_id: '00000000-0000-0000-0000-000000000001',
      valid: true,
      seq_num: 12,
      entry_count: 12,
      latest_hash: 'a'.repeat(64),
      checkpoint_sha256: 'deadbeef1234' + '0'.repeat(52),
      generated_at_utc: '2026-12-15T12:00:00.000000Z',
    });
    const cpBtn = wrapper.findAll('button').find((b) => b.text().includes('Checkpoint WORM'));
    await cpBtn?.trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Checkpoint WORM #12 (12 eventos, sha256=deadbeef1234)');

    vi.spyOn(apiClient, 'fetchWormCheckpoint').mockRejectedValueOnce(new Error('Checkpoint error'));
    await cpBtn?.trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Checkpoint error');

    vi.spyOn(apiClient, 'fetchWormCheckpoint').mockRejectedValueOnce('non-error-cp');
    await cpBtn?.trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Error consultando checkpoint WORM.');

    store.apiToken = null;
    await cpBtn?.trigger('click');
    await flushPromises();
    wrapper.unmount();
  });

  it('handles non-error export fallback and unauthenticated guard', async () => {
    const pinia = createPinia();
    setActivePinia(pinia);
    const store = useSessionStore();
    store.apiToken = 'fake-view-token-123456';
    store.summary = SUMMARY;
    store.repositories = [DETAIL.repository];
    store.wormStatus = CHAIN;
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/', name: 'dashboard', component: DashboardView }],
    });
    await router.push('/');
    await router.isReady();
    const wrapper = mount(DashboardView, { global: { plugins: [pinia, router] } });
    const jsonBtn = wrapper.findAll('button').find((b) => b.text().includes('Exportar JSON'));
    const csvBtn = wrapper.findAll('button').find((b) => b.text().includes('Exportar CSV'));

    store.errorMessage = 'Degraded state';
    store.lastRefreshedUtc = '2026-12-13T12:00:00Z';
    await wrapper.vm.$nextTick();
    expect(wrapper.find('[role="alert"]').text()).toContain('Degraded state');

    vi.spyOn(apiClient, 'downloadComplianceExport').mockRejectedValueOnce('non-error');
    await csvBtn?.trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Error exportando cumplimiento.');

    store.apiToken = null;
    await jsonBtn?.trigger('click');
    wrapper.unmount();
  });

  it('loads RepoDetailView attestations, SARIF, WORM chain, back nav, and error handling', async () => {
    const pinia = createPinia();
    setActivePinia(pinia);
    const store = useSessionStore();
    store.apiToken = 'fake-detail-token-12345';

    vi.spyOn(apiClient, 'fetchRepositoryDetail').mockResolvedValue(DETAIL);
    vi.spyOn(apiClient, 'fetchWormVerifyChain').mockResolvedValue(CHAIN);
    vi.spyOn(apiClient, 'fetchAuditLog').mockResolvedValue(AUDIT_LOGS);

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', name: 'dashboard', component: { template: '<div>Home</div>' } },
        {
          path: '/repositories/:repoId',
          name: 'repo-detail',
          component: RepoDetailView,
          props: true,
        },
      ],
    });
    await router.push('/repositories/repo-1');
    await router.isReady();

    const wrapper = mount(RepoDetailView, {
      props: { repoId: 'repo-1' },
      global: { plugins: [pinia, router] },
    });
    await flushPromises();

    // REQ-008: verify v0.2.0/v0.3.0 stacks, suppression aging, CI gates, and compliance manifests
    expect(wrapper.text()).toContain('tecno-consultores/qa-11x-hub');
    expect(wrapper.text()).toContain('fastapi');
    expect(wrapper.text()).toContain('ÍNTEGRA');
    expect(wrapper.text()).toContain('qa-11x-audit');
    expect(wrapper.text()).toContain('ADR-002');
    expect(wrapper.text()).toContain('gitlab');
    expect(wrapper.text()).toContain('0.2.0');
    expect(wrapper.text()).toContain('alpha-owner');

    const refreshBtn = wrapper.findAll('button').find((b) => b.text().includes('Refrescar'));
    vi.spyOn(apiClient, 'fetchRepositoryDetail').mockRejectedValueOnce(new Error('Repo 404'));
    await refreshBtn?.trigger('click');
    await flushPromises();
    expect(wrapper.find('[role="alert"]').text()).toContain('Repo 404');

    const backBtn = wrapper.findAll('button').find((b) => b.text().includes('Volver'));
    await backBtn?.trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/');
  });

  it('handles RepoDetailView empty/tampered states, non-Error catch, and unauthenticated guard', async () => {
    const pinia = createPinia();
    setActivePinia(pinia);
    const store = useSessionStore();
    store.apiToken = null;

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', name: 'dashboard', component: { template: '<div>Home</div>' } },
        {
          path: '/repositories/:repoId',
          name: 'repo-detail',
          component: RepoDetailView,
          props: true,
        },
      ],
    });
    await router.push('/repositories/repo-empty');
    await router.isReady();

    // Unauthenticated guard exits early without API calls
    const unauthWrapper = mount(RepoDetailView, {
      props: { repoId: 'repo-empty' },
      global: { plugins: [pinia, router] },
    });
    await flushPromises();
    expect(unauthWrapper.find('h1').exists()).toBe(false);

    // Empty lists + broken WORM chain + non-Error refresh failure
    store.apiToken = 'fake-detail-token-99999';
    vi.spyOn(apiClient, 'fetchRepositoryDetail').mockResolvedValueOnce({
      repository: DETAIL.repository,
      attestations: [],
      sarif_reports: [],
    });
    vi.spyOn(apiClient, 'fetchWormVerifyChain').mockResolvedValueOnce({
      valid: false,
      checked_entries: 1,
      latest_seq_num: 1,
      latest_hash: null,
      broken_seq_num: 1,
      reason: 'Tampered',
    });
    vi.spyOn(apiClient, 'fetchAuditLog').mockResolvedValueOnce([]);

    const emptyWrapper = mount(RepoDetailView, {
      props: { repoId: 'repo-empty' },
      global: { plugins: [pinia, router] },
    });
    await flushPromises();
    expect(emptyWrapper.text()).toContain('VERIFICACIÓN FALLIDA');
    expect(emptyWrapper.text()).toContain('Sin atestaciones ingeridas');
    expect(emptyWrapper.text()).toContain('Sin reportes SARIF');
    expect(emptyWrapper.text()).toContain('Sin supresiones activas rastreadas');
    expect(emptyWrapper.text()).toContain('Sin ejecuciones de compuerta CI');
    expect(emptyWrapper.text()).toContain('Sin manifiestos de cumplimiento');
    expect(emptyWrapper.text()).toContain('Sin eventos WORM');

    vi.spyOn(apiClient, 'fetchRepositoryDetail').mockRejectedValueOnce('raw-failure');
    const refreshBtn = emptyWrapper.findAll('button').find((b) => b.text().includes('Refrescar'));
    await refreshBtn?.trigger('click');
    await flushPromises();
    expect(emptyWrapper.find('[role="alert"]').text()).toContain('No fue posible cargar');
  });
});
