// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { describe, expect, it, vi } from 'vitest';
import { createMemoryHistory, createRouter } from 'vue-router';
import App from '@/App.vue';
import AppHeader from '@/components/AppHeader.vue';
import KpiGrid from '@/components/KpiGrid.vue';
import RepoPostureTable from '@/components/RepoPostureTable.vue';
import TokenAuthGate from '@/components/TokenAuthGate.vue';
import { useSessionStore } from '@/stores/session';
import type { ChainVerifyStatus, DashboardSummary, RepositorySummary } from '@/types/hub';

const SUMMARY: DashboardSummary = {
  tenant_slug: 'tecno-alpha',
  tenant_name: 'Tecno Alpha',
  viewer_role: 'owner',
  latest_qa11x_version: '3.20.0',
  total_repositories: 2,
  merge_ready_count: 1,
  merge_ready_pct: 50,
  tier_distribution: { starter: 0, standard: 1, enterprise: 1 },
  sarif_critical_total: 1,
  sarif_high_total: 2,
  sarif_medium_total: 3,
  active_suppressions_total: 1,
  version_drift_count: 1,
  fleet_drift_count: 1,
  verified_hmac_count: 1,
  verified_cosign_count: 1,
};

const REPOS: RepositorySummary[] = [
  {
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
    latest_cosign_status: 'VERIFIED_COSIGN',
    latest_line_coverage_pct: 98.5,
    latest_branch_coverage_pct: 96.2,
    latest_attestation_at: '2026-12-13T12:00:00Z',
    latest_git_head_sha: 'a'.repeat(40),
    latest_sarif_critical: 0,
    latest_sarif_high: 0,
    latest_sarif_medium: 1,
    latest_sarif_low: 0,
    latest_suppression_count: 0,
  },
  {
    repository_id: 'repo-2',
    slug: 'tecno-consultores/legacy-api',
    display_name: 'Legacy API',
    declared_tier: 'standard',
    qa11x_version: '3.18.0',
    version_drift: true,
    hmac_configured: false,
    fleet_lock_sha256: null,
    fleet_version: null,
    fleet_drift_count: 2,
    latest_verdict: 'BLOQUEADO',
    latest_risk_level: 'ALTO',
    latest_signature_status: 'VERIFIED_SHA256_ONLY',
    latest_line_coverage_pct: 82.0,
    latest_branch_coverage_pct: 79.0,
    latest_attestation_at: '2026-12-13T11:00:00Z',
    latest_git_head_sha: 'b'.repeat(40),
    latest_sarif_critical: 1,
    latest_sarif_high: 2,
    latest_sarif_medium: 2,
    latest_sarif_low: 0,
    latest_suppression_count: 1,
  },
];

function buildTestRouter() {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', name: 'dashboard', component: { template: '<div>Dash</div>' } },
      {
        path: '/repositories/:repoId',
        name: 'repo-detail',
        component: { template: '<div>Det</div>' },
      },
    ],
  });
}

describe('Hub core UI components (zero orphans)', () => {
  it('renders App shell, AppHeader theme toggle, and signOut flow', async () => {
    const pinia = createPinia();
    setActivePinia(pinia);
    const router = buildTestRouter();
    await router.push('/');
    await router.isReady();

    const wrapper = mount(App, { global: { plugins: [pinia, router] } });
    expect(wrapper.find('footer.app-footer').exists()).toBe(true);
    expect(wrapper.text()).toContain('Acceso por API Token');

    const header = mount(AppHeader, { global: { plugins: [pinia, router] } });
    const store = useSessionStore();
    store.apiToken = 'fake-header-token-1234';
    store.summary = SUMMARY;
    await header.vm.$nextTick();

    await header.find('button[aria-label="Cambiar a tema claro"]').trigger('click');
    expect(store.theme).toBe('light');
    await header.find('button[aria-label="Cambiar a tema oscuro"]').trigger('click');
    expect(store.theme).toBe('dark');

    const signOutBtn = header.findAll('button').find((b) => b.text().includes('Cerrar sesión'));
    expect(signOutBtn).toBeDefined();
    await signOutBtn?.trigger('click');
    expect(store.isAuthenticated).toBe(false);
  });

  it('validates TokenAuthGate reveal toggle, submit success, and error alert', async () => {
    const pinia = createPinia();
    setActivePinia(pinia);
    const store = useSessionStore();
    const signInSpy = vi.spyOn(store, 'signInWithToken').mockResolvedValue();

    const wrapper = mount(TokenAuthGate, { global: { plugins: [pinia] } });
    const input = wrapper.find('#hub-api-token');
    expect(input.attributes('type')).toBe('password');

    const revealBtn = wrapper.find('button[aria-pressed]');
    await revealBtn.trigger('click');
    expect(input.attributes('type')).toBe('text');

    await input.setValue('fake-valid-token-123456');
    await wrapper.find('form').trigger('submit');
    expect(signInSpy).toHaveBeenCalledWith('fake-valid-token-123456');

    signInSpy.mockRejectedValueOnce(new Error('Token revocado'));
    await input.setValue('fake-revoked-token-123');
    await wrapper.find('form').trigger('submit');
    await wrapper.vm.$nextTick();
    expect(wrapper.find('[role="alert"]').text()).toContain('Token revocado');

    signInSpy.mockRejectedValueOnce('unknown');
    await wrapper.find('form').trigger('submit');
    await wrapper.vm.$nextTick();
    expect(wrapper.find('[role="alert"]').text()).toContain('No fue posible validar');

    store.loading = true;
    await wrapper.vm.$nextTick();
    expect(wrapper.find('button[type="submit"]').text()).toContain('Verificando...');
  });

  it('renders KpiGrid across valid, tampered, and unverified WORM states', () => {
    const validWorm: ChainVerifyStatus = {
      valid: true,
      checked_entries: 5,
      latest_seq_num: 5,
      latest_hash: 'a'.repeat(64),
      broken_seq_num: null,
      reason: null,
    };
    const w1 = mount(KpiGrid, { props: { summary: SUMMARY, wormStatus: validWorm } });
    expect(w1.text()).toContain('ÍNTEGRA');

    const badWorm: ChainVerifyStatus = { ...validWorm, valid: false, broken_seq_num: 2 };
    const w2 = mount(KpiGrid, { props: { summary: SUMMARY, wormStatus: badWorm } });
    expect(w2.text()).toContain('ALTERADA');

    const w3 = mount(KpiGrid, { props: { summary: SUMMARY, wormStatus: null } });
    expect(w3.text()).toContain('SIN VERIFICAR');
  });

  it('filters RepoPostureTable by tier, verdict, and risk, and emits selectRepo', async () => {
    const wrapper = mount(RepoPostureTable, { props: { repositories: REPOS } });
    expect(wrapper.findAll('tbody tr')).toHaveLength(2);

    await wrapper.find('#filter-tier').setValue('enterprise');
    expect(wrapper.findAll('tbody tr')).toHaveLength(1);
    expect(wrapper.text()).toContain('PASS');
    expect(wrapper.text()).toContain('VERIFIED_HMAC');
    expect(wrapper.text()).toContain('COSIGN VERIFIED');

    await wrapper.find('.repo-link-btn').trigger('click');
    expect(wrapper.emitted('selectRepo')?.[0]).toEqual(['repo-1']);

    await wrapper.find('#filter-verdict').setValue('BLOQUEADO');
    expect(wrapper.find('.empty-state').exists()).toBe(true);

    await wrapper.find('#filter-tier').setValue('all');
    await wrapper.find('#filter-risk').setValue('ALTO');
    expect(wrapper.findAll('tbody tr')).toHaveLength(1);
    expect(wrapper.text()).toContain('BLOCKED');
    expect(wrapper.text()).toContain('DRIFT');
  });
});
