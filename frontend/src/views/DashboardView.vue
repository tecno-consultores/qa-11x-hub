<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import KpiGrid from '@/components/KpiGrid.vue';
import RepoPostureTable from '@/components/RepoPostureTable.vue';
import TrendsPanel from '@/components/TrendsPanel.vue';
import { downloadComplianceExport, fetchWormCheckpoint } from '@/services/apiClient';
import { useSessionStore } from '@/stores/session';

const AUTO_REFRESH_MS = 60_000;

const session = useSessionStore();
const router = useRouter();
const exportStatus = ref<string | null>(null);
let timerId: ReturnType<typeof setInterval> | null = null;

async function handleManualRefresh(): Promise<void> {
  exportStatus.value = null;
  try {
    await session.refreshPosture(true);
  } catch {
    // Error is already surfaced via session.errorMessage
  }
}

async function handleExport(format: 'json' | 'csv'): Promise<void> {
  if (!session.apiToken) {
    return;
  }
  exportStatus.value = null;
  try {
    const { filename, blob } = await downloadComplianceExport(session.apiToken, format);
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
    exportStatus.value = `Paquete de cumplimiento ${filename} exportado.`;
  } catch (err: unknown) {
    exportStatus.value = err instanceof Error ? err.message : 'Error exportando cumplimiento.';
  }
}

async function handleCheckpoint(): Promise<void> {
  if (!session.apiToken) {
    return;
  }
  exportStatus.value = null;
  try {
    const cp = await fetchWormCheckpoint(session.apiToken, true);
    const shortSha = cp.checkpoint_sha256.slice(0, 12);
    exportStatus.value = `Checkpoint WORM #${cp.seq_num} (${cp.entry_count} eventos, sha256=${shortSha}).`;
  } catch (err: unknown) {
    exportStatus.value = err instanceof Error ? err.message : 'Error consultando checkpoint WORM.';
  }
}

async function openRepoDetail(repoId: string): Promise<void> {
  await router.push({ name: 'repo-detail', params: { repoId } });
}

onMounted(() => {
  timerId = setInterval(() => {
    session.refreshPosture(false).catch(() => undefined);
  }, AUTO_REFRESH_MS);
});

onUnmounted(() => {
  if (timerId !== null) {
    clearInterval(timerId);
    timerId = null;
  }
});
</script>

<template>
  <div v-if="session.summary">
    <div class="toolbar">
      <div>
        <h1 class="section-title">Tablero Ejecutivo DevSecOps</h1>
        <p class="muted-text">
          Organización: {{ session.summary.tenant_name }} ({{ session.summary.tenant_slug }})
        </p>
      </div>
      <div class="header-actions">
        <button
          type="button"
          class="btn btn-primary"
          :disabled="session.loading"
          @click="handleManualRefresh"
        >
          [ 🔄 Refrescar ]
        </button>
        <button type="button" class="btn" @click="handleExport('json')">Exportar JSON</button>
        <button type="button" class="btn" @click="handleExport('csv')">Exportar CSV</button>
        <button type="button" class="btn" @click="handleCheckpoint">Checkpoint WORM</button>
      </div>
    </div>

    <div role="status" aria-live="polite" class="status-banner">
      <span>
        Última sincronización:
        <strong class="mono">{{ session.lastRefreshedUtc ?? 'pendiente' }}</strong>
      </span>
      <span v-if="exportStatus">{{ exportStatus }}</span>
    </div>

    <div v-if="session.errorMessage" role="alert" class="alert-banner">
      {{ session.errorMessage }}
    </div>

    <KpiGrid :summary="session.summary" :worm-status="session.wormStatus" />
    <TrendsPanel />
    <RepoPostureTable :repositories="session.repositories" @select-repo="openRepoDetail" />
  </div>
</template>
