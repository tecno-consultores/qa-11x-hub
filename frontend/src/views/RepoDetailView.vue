<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import { fetchAuditLog, fetchRepositoryDetail, fetchWormVerifyChain } from '@/services/apiClient';
import { useSessionStore } from '@/stores/session';
import type { AuditLogEntry, ChainVerifyStatus, RepositoryDetail } from '@/types/hub';
import { formatPct, getSignatureBadge, getVerdictBadge } from '@/utils/badges';

const props = defineProps<{
  repoId: string;
}>();

const session = useSessionStore();
const router = useRouter();
const detail = ref<RepositoryDetail | null>(null);
const chain = ref<ChainVerifyStatus | null>(null);
const auditEntries = ref<AuditLogEntry[]>([]);
const loading = ref(false);
const errorMessage = ref<string | null>(null);

async function loadDetail(forceRefresh = false): Promise<void> {
  if (!session.apiToken) {
    return;
  }
  loading.value = true;
  errorMessage.value = null;
  try {
    const token = session.apiToken;
    const [repoData, chainData, logs] = await Promise.all([
      fetchRepositoryDetail(token, props.repoId, forceRefresh),
      fetchWormVerifyChain(token, forceRefresh),
      fetchAuditLog(token, 10),
    ]);
    detail.value = repoData;
    chain.value = chainData;
    auditEntries.value = logs;
  } catch (err: unknown) {
    errorMessage.value =
      err instanceof Error ? err.message : 'No fue posible cargar el detalle del repositorio.';
  } finally {
    loading.value = false;
  }
}

async function goBack(): Promise<void> {
  await router.push('/');
}

onMounted(() => {
  loadDetail(false).catch(() => undefined);
});
</script>

<template>
  <div>
    <div class="toolbar">
      <div class="header-actions">
        <button type="button" class="btn" @click="goBack">← Volver al tablero</button>
        <button type="button" class="btn btn-primary" :disabled="loading" @click="loadDetail(true)">
          [ 🔄 Refrescar ]
        </button>
      </div>
    </div>

    <div v-if="errorMessage" role="alert" class="alert-banner">
      {{ errorMessage }}
    </div>

    <div v-if="detail" class="card">
      <h1 class="section-title">{{ detail.repository.slug }}</h1>
      <p class="muted-text">
        {{ detail.repository.display_name }} · Tier: {{ detail.repository.declared_tier }} · QA-11X
        v{{ detail.repository.qa11x_version }}
      </p>

      <div class="status-banner" role="status" aria-live="polite">
        <span>
          Cadena WORM:
          <strong v-if="chain?.valid">● ÍNTEGRA ({{ chain.checked_entries }} eventos)</strong>
          <strong v-else>✕ VERIFICACIÓN FALLIDA</strong>
        </span>
        <span class="mono">
          Último hash: {{ chain?.latest_hash ? chain.latest_hash.slice(0, 16) : '—' }}
        </span>
      </div>

      <h2 class="section-heading">Historial de Atestaciones Verificadas</h2>
      <div v-if="detail.attestations.length === 0" class="empty-state">
        Sin atestaciones ingeridas para este repositorio.
      </div>
      <div v-else class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Fecha UTC</th>
              <th scope="col">Git SHA</th>
              <th scope="col">Veredicto</th>
              <th scope="col">Firma</th>
              <th scope="col" class="num-col">Líneas</th>
              <th scope="col" class="num-col">Ramas</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="att in detail.attestations" :key="att.id">
              <td class="mono">{{ att.generated_at_utc }}</td>
              <td class="mono">{{ att.git_head_sha.slice(0, 10) }}</td>
              <td>
                <span :class="getVerdictBadge(att.verdict).cssClass">
                  {{ getVerdictBadge(att.verdict).glyph }} {{ getVerdictBadge(att.verdict).label }}
                </span>
              </td>
              <td>
                <span :class="getSignatureBadge(att.signature_status).cssClass">
                  {{ getSignatureBadge(att.signature_status).glyph }}
                  {{ getSignatureBadge(att.signature_status).label }}
                </span>
              </td>
              <td class="num-col">{{ formatPct(att.line_coverage_pct) }}</td>
              <td class="num-col">{{ formatPct(att.branch_coverage_pct) }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2 class="section-heading">Tendencia SARIF y Supresiones qa-11x-ignore</h2>
      <div v-if="detail.sarif_reports.length === 0" class="empty-state">
        Sin reportes SARIF v2.1.0 registrados.
      </div>
      <div v-else class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Herramienta</th>
              <th scope="col" class="num-col">Critical</th>
              <th scope="col" class="num-col">High</th>
              <th scope="col" class="num-col">Medium</th>
              <th scope="col" class="num-col">Supresiones</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="rep in detail.sarif_reports" :key="rep.id">
              <td>{{ rep.tool_name }}</td>
              <td class="num-col">{{ rep.critical_count }}</td>
              <td class="num-col">{{ rep.high_count }}</td>
              <td class="num-col">{{ rep.medium_count }}</td>
              <td class="num-col">{{ rep.suppression_count }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2 class="section-heading">Últimos Eventos WORM</h2>
      <div v-if="auditEntries.length === 0" class="empty-state">Sin eventos WORM registrados.</div>
      <div v-else class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col" class="num-col">Seq</th>
              <th scope="col">Actor</th>
              <th scope="col">Acción</th>
              <th scope="col">Recurso</th>
              <th scope="col">Resultado</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="entry in auditEntries" :key="entry.id">
              <td class="num-col">{{ entry.seq_num }}</td>
              <td>{{ entry.actor_name }} ({{ entry.actor_role }})</td>
              <td class="mono">{{ entry.action }}</td>
              <td class="mono">{{ entry.resource_name }}</td>
              <td>{{ entry.outcome }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
