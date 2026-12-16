<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import TrendsPanel from '@/components/TrendsPanel.vue';
import { fetchAuditLog, fetchRepositoryDetail, fetchWormVerifyChain } from '@/services/apiClient';
import { useSessionStore } from '@/stores/session';
import type { AuditLogEntry, ChainVerifyStatus, RepositoryDetail } from '@/types/hub';
import {
  formatPct,
  getCiGateBadge,
  getCosignBadge,
  getSignatureBadge,
  getVerdictBadge,
} from '@/utils/badges';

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

const repoStacks = computed(() => detail.value?.repository.stacks ?? []);
const ciGateRuns = computed(() => detail.value?.ci_gate_runs ?? []);
const complianceManifests = computed(() => detail.value?.compliance_manifests ?? []);
const suppressionAging = computed(() => detail.value?.suppression_aging ?? []);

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
      <div v-if="repoStacks.length > 0" class="badge-row">
        <span v-for="stack in repoStacks" :key="stack" class="badge badge-accent">{{ stack }}</span>
      </div>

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

      <TrendsPanel :repo-id="props.repoId" />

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
                <div class="badge-row">
                  <span :class="getSignatureBadge(att.signature_status).cssClass">
                    {{ getSignatureBadge(att.signature_status).glyph }}
                    {{ getSignatureBadge(att.signature_status).label }}
                  </span>
                  <span
                    v-if="att.cosign_status === 'VERIFIED_COSIGN'"
                    :class="getCosignBadge(att.cosign_status).cssClass"
                  >
                    {{ getCosignBadge(att.cosign_status).glyph }}
                    {{ getCosignBadge(att.cosign_status).label }}
                  </span>
                </div>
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

      <h2 class="section-heading">Antigüedad de Supresiones Activas (qa-11x-ignore)</h2>
      <div v-if="suppressionAging.length === 0" class="empty-state">
        Sin supresiones activas rastreadas.
      </div>
      <div v-else class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Regla</th>
              <th scope="col">Ruta Relativa</th>
              <th scope="col" class="num-col">Días</th>
              <th scope="col">Justificación</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="sup in suppressionAging" :key="sup.fingerprint">
              <td class="mono">{{ sup.rule_id }}</td>
              <td class="mono">{{ sup.artifact_uri }}</td>
              <td class="num-col">{{ sup.age_days }}</td>
              <td>{{ sup.justification || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2 class="section-heading">Compuertas CI (ci_gate_result.json)</h2>
      <div v-if="ciGateRuns.length === 0" class="empty-state">
        Sin ejecuciones de compuerta CI registradas.
      </div>
      <div v-else class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Proveedor</th>
              <th scope="col">Tier</th>
              <th scope="col">Veredicto</th>
              <th scope="col" class="num-col">MSI Mutación</th>
              <th scope="col" class="num-col">Exit</th>
              <th scope="col" class="num-col">Omitidas</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="gate in ciGateRuns" :key="gate.id">
              <td class="mono">{{ gate.provider }}</td>
              <td>{{ gate.tier }}</td>
              <td>
                <span :class="getCiGateBadge(gate.verdict).cssClass">
                  {{ getCiGateBadge(gate.verdict).glyph }} {{ getCiGateBadge(gate.verdict).label }}
                </span>
              </td>
              <td class="num-col">
                {{ formatPct(gate.mutation_msi_pct ?? null) }}
                <span v-if="gate.mutation_mode" class="muted-text">({{ gate.mutation_mode }})</span>
              </td>
              <td class="num-col">{{ gate.exit_code }}</td>
              <td class="num-col">{{ gate.skipped_gates }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2 class="section-heading">Manifiestos de Cumplimiento (bundle-manifest.json)</h2>
      <div v-if="complianceManifests.length === 0" class="empty-state">
        Sin manifiestos de cumplimiento registrados.
      </div>
      <div v-else class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Versión</th>
              <th scope="col">Veredicto</th>
              <th scope="col">Firma</th>
              <th scope="col" class="num-col">Archivos</th>
              <th scope="col">SHA-256</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="man in complianceManifests" :key="man.id">
              <td class="mono">{{ man.bundle_version }}</td>
              <td>{{ man.verdict }}</td>
              <td>
                <div class="badge-row">
                  <span :class="getSignatureBadge(man.signature_status).cssClass">
                    {{ getSignatureBadge(man.signature_status).glyph }}
                    {{ getSignatureBadge(man.signature_status).label }}
                  </span>
                  <span
                    v-if="man.cosign_status === 'VERIFIED_COSIGN'"
                    :class="getCosignBadge(man.cosign_status).cssClass"
                  >
                    {{ getCosignBadge(man.cosign_status).glyph }}
                    {{ getCosignBadge(man.cosign_status).label }}
                  </span>
                </div>
              </td>
              <td class="num-col">{{ man.files_count }}</td>
              <td class="mono">{{ man.manifest_sha256.slice(0, 16) }}</td>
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
