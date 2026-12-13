// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// In-memory API token store: NEVER persists credentials into localStorage or sessionStorage.

import { defineStore } from 'pinia';
import { computed, ref } from 'vue';
import {
  fetchDashboardSummary,
  fetchRepositories,
  fetchWormVerifyChain,
} from '@/services/apiClient';
import type {
  ChainVerifyStatus,
  DashboardSummary,
  RepositorySummary,
  ThemeMode,
} from '@/types/hub';

export const useSessionStore = defineStore('hub-session', () => {
  const apiToken = ref<string | null>(null);
  const theme = ref<ThemeMode>('dark');
  const summary = ref<DashboardSummary | null>(null);
  const repositories = ref<RepositorySummary[]>([]);
  const wormStatus = ref<ChainVerifyStatus | null>(null);
  const loading = ref(false);
  const errorMessage = ref<string | null>(null);
  const lastRefreshedUtc = ref<string | null>(null);

  const isAuthenticated = computed(() => apiToken.value !== null && summary.value !== null);

  function applyTheme(next: ThemeMode): void {
    theme.value = next;
    if (typeof document !== 'undefined') {
      document.documentElement.dataset.theme = next;
    }
  }

  function toggleTheme(): void {
    applyTheme(theme.value === 'dark' ? 'light' : 'dark');
  }

  async function refreshPosture(forceRefresh = false): Promise<void> {
    if (!apiToken.value) {
      return;
    }
    loading.value = true;
    errorMessage.value = null;
    try {
      const token = apiToken.value;
      const [sumData, repoData, chainData] = await Promise.all([
        fetchDashboardSummary(token, forceRefresh),
        fetchRepositories(token, forceRefresh),
        fetchWormVerifyChain(token, forceRefresh),
      ]);
      summary.value = sumData;
      repositories.value = repoData;
      wormStatus.value = chainData;
      lastRefreshedUtc.value = new Date().toISOString();
    } catch (err: unknown) {
      errorMessage.value = err instanceof Error ? err.message : 'Error consultando el Hub';
      throw err;
    } finally {
      loading.value = false;
    }
  }

  async function signInWithToken(rawToken: string): Promise<void> {
    const trimmed = rawToken.trim();
    if (trimmed.length < 12) {
      errorMessage.value = 'El API Token debe tener al menos 12 caracteres.';
      throw new Error(errorMessage.value);
    }
    apiToken.value = trimmed;
    try {
      await refreshPosture(true);
    } catch (err: unknown) {
      apiToken.value = null;
      summary.value = null;
      repositories.value = [];
      wormStatus.value = null;
      throw err;
    }
  }

  function signOut(): void {
    apiToken.value = null;
    summary.value = null;
    repositories.value = [];
    wormStatus.value = null;
    errorMessage.value = null;
    lastRefreshedUtc.value = null;
  }

  return {
    apiToken,
    theme,
    summary,
    repositories,
    wormStatus,
    loading,
    errorMessage,
    lastRefreshedUtc,
    isAuthenticated,
    applyTheme,
    toggleTheme,
    refreshPosture,
    signInWithToken,
    signOut,
  };
});
