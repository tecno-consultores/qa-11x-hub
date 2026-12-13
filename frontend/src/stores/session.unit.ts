// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { createPinia, setActivePinia } from 'pinia';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as apiClient from '@/services/apiClient';
import { useSessionStore } from '@/stores/session';
import type { ChainVerifyStatus, DashboardSummary, RepositorySummary } from '@/types/hub';

const MOCK_SUMMARY: DashboardSummary = {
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
  active_suppressions_total: 0,
  version_drift_count: 0,
  fleet_drift_count: 0,
  verified_hmac_count: 1,
};

const MOCK_REPOS: RepositorySummary[] = [];
const MOCK_CHAIN: ChainVerifyStatus = {
  valid: true,
  checked_entries: 3,
  latest_seq_num: 3,
  latest_hash: 'a'.repeat(64),
  broken_seq_num: null,
  reason: null,
};

describe('useSessionStore in-memory auth and theme', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('stores token only in memory, toggles dark/light theme, and clears on signOut', async () => {
    vi.spyOn(apiClient, 'fetchDashboardSummary').mockResolvedValue(MOCK_SUMMARY);
    vi.spyOn(apiClient, 'fetchRepositories').mockResolvedValue(MOCK_REPOS);
    vi.spyOn(apiClient, 'fetchWormVerifyChain').mockResolvedValue(MOCK_CHAIN);

    const store = useSessionStore();
    await store.refreshPosture(false);
    expect(store.isAuthenticated).toBe(false);

    const setItemSpy = vi.spyOn(Storage.prototype, 'setItem');
    await store.signInWithToken('fake-owner-session-token-11x');
    expect(store.isAuthenticated).toBe(true);
    expect(setItemSpy).not.toHaveBeenCalled();

    store.toggleTheme();
    expect(store.theme).toBe('light');
    expect(document.documentElement.dataset.theme).toBe('light');
    store.toggleTheme();
    expect(store.theme).toBe('dark');

    store.signOut();
    expect(store.isAuthenticated).toBe(false);
    expect(store.apiToken).toBeNull();
  });

  it('rejects short tokens and clears state on failed verification', async () => {
    const store = useSessionStore();
    await expect(store.signInWithToken('short')).rejects.toThrow('12 caracteres');

    vi.spyOn(apiClient, 'fetchDashboardSummary').mockRejectedValue(new Error('Unauthorized'));
    vi.spyOn(apiClient, 'fetchRepositories').mockResolvedValue([]);
    vi.spyOn(apiClient, 'fetchWormVerifyChain').mockResolvedValue(MOCK_CHAIN);

    await expect(store.signInWithToken('fake-invalid-token-12345')).rejects.toThrow('Unauthorized');
    expect(store.apiToken).toBeNull();
    expect(store.errorMessage).toBe('Unauthorized');

    vi.spyOn(apiClient, 'fetchDashboardSummary').mockRejectedValue('raw-error');
    await expect(store.signInWithToken('fake-invalid-token-99999')).rejects.toBe('raw-error');
    expect(store.errorMessage).toContain('Error consultando');
  });
});
