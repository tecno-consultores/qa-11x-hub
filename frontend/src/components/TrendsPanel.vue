<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import TrendSparkChart, { type SparkSeries } from '@/components/TrendSparkChart.vue';
import {
  fetchCoverageMsiTrend,
  fetchFleetDriftTrend,
  fetchSarifMttrTrend,
  fetchTrendsSummary,
} from '@/services/apiClient';
import { useSessionStore } from '@/stores/session';
import type {
  CoverageMsiTrend,
  FleetDriftTrend,
  SarifMttrTrend,
  TrendWindow,
  TrendsSummary,
} from '@/types/hub';
import { formatPct } from '@/utils/badges';

const props = defineProps<{
  repoId?: string;
}>();

const WINDOWS: readonly TrendWindow[] = ['30d', '90d', '180d'];

const session = useSessionStore();
const activeWindow = ref<TrendWindow>('30d');
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const summary = ref<TrendsSummary | null>(null);
const mttr = ref<SarifMttrTrend | null>(null);
const coverageMsi = ref<CoverageMsiTrend | null>(null);
const fleetDrift = ref<FleetDriftTrend | null>(null);

const mttrSeries = computed<SparkSeries[]>(() => {
  const pts = mttr.value?.points ?? [];
  return [
    {
      id: 'mttr-mean',
      label: 'MTTR Medio',
      tone: 'accent',
      points: pts.map((p) => ({ date: p.bucket_date, value: p.mean_hours })),
    },
    {
      id: 'mttr-median',
      label: 'MTTR Mediana',
      tone: 'warn',
      points: pts.map((p) => ({ date: p.bucket_date, value: p.median_hours })),
    },
  ];
});

const coverageMsiSeries = computed<SparkSeries[]>(() => {
  const pts = coverageMsi.value?.points ?? [];
  return [
    {
      id: 'cov-line',
      label: 'Líneas %',
      tone: 'accent',
      points: pts.map((p) => ({ date: p.bucket_date, value: p.line_coverage_pct })),
    },
    {
      id: 'cov-branch',
      label: 'Ramas %',
      tone: 'pass',
      points: pts.map((p) => ({ date: p.bucket_date, value: p.branch_coverage_pct })),
    },
    {
      id: 'mut-msi',
      label: 'Mutación MSI %',
      tone: 'warn',
      points: pts.map((p) => ({ date: p.bucket_date, value: p.mutation_msi_pct })),
    },
  ];
});

const fleetDriftSeries = computed<SparkSeries[]>(() => {
  const pts = fleetDrift.value?.points ?? [];
  return [
    {
      id: 'fleet-drift',
      label: 'Deriva Flota',
      tone: 'danger',
      points: pts.map((p) => ({ date: p.bucket_date, value: p.fleet_drift_count })),
    },
    {
      id: 'fleet-cosign',
      label: 'Cosign Verificados',
      tone: 'pass',
      points: pts.map((p) => ({ date: p.bucket_date, value: p.cosign_verified_count })),
    },
  ];
});

async function loadTrends(win: TrendWindow): Promise<void> {
  if (!session.apiToken) {
    return;
  }
  loading.value = true;
  errorMessage.value = null;
  try {
    const token = session.apiToken;
    const [sumData, mttrData, covData, driftData] = await Promise.all([
      fetchTrendsSummary(token, win, props.repoId),
      fetchSarifMttrTrend(token, win, props.repoId),
      fetchCoverageMsiTrend(token, win, props.repoId),
      fetchFleetDriftTrend(token, win, props.repoId),
    ]);
    summary.value = sumData;
    mttr.value = mttrData;
    coverageMsi.value = covData;
    fleetDrift.value = driftData;
  } catch (err: unknown) {
    errorMessage.value =
      err instanceof Error ? err.message : 'No fue posible cargar las tendencias.';
  } finally {
    loading.value = false;
  }
}

function selectWindow(win: TrendWindow): void {
  activeWindow.value = win;
  loadTrends(win).catch(() => undefined);
}

onMounted(() => {
  loadTrends(activeWindow.value).catch(() => undefined);
});

watch(
  () => props.repoId,
  () => {
    loadTrends(activeWindow.value).catch(() => undefined);
  }
);
</script>

<template>
  <section class="card trends-section" aria-labelledby="trends-heading">
    <div class="toolbar">
      <div>
        <h2 id="trends-heading" class="section-title">Analítica de Tendencias (SVG · Cero CDN)</h2>
        <p class="muted-text">
          MTTR SARIF, cobertura + mutación MSI y deriva de flota en ventana {{ activeWindow }}
        </p>
      </div>
      <div class="window-toggle-group" role="group" aria-label="Ventana temporal de tendencias">
        <button
          v-for="win in WINDOWS"
          :key="win"
          type="button"
          class="btn"
          :class="{ 'btn-active': activeWindow === win }"
          :aria-pressed="activeWindow === win"
          :disabled="loading"
          @click="selectWindow(win)"
        >
          {{ win }}
        </button>
      </div>
    </div>

    <div v-if="errorMessage" role="alert" class="alert-banner">
      {{ errorMessage }}
    </div>

    <div v-if="summary" class="status-banner" role="status" aria-live="polite">
      <span>
        MTTR Medio:
        <strong class="mono">
          {{ summary.sarif_mttr_mean_hours !== null ? `${summary.sarif_mttr_mean_hours}h` : '—' }}
        </strong>
        · Resueltos: <strong class="mono">{{ summary.sarif_resolved_count }}</strong>
      </span>
      <span>
        MSI Mutación:
        <strong class="mono">{{ formatPct(summary.latest_mutation_msi_pct) }}</strong>
        <span v-if="summary.latest_mutation_mode"> ({{ summary.latest_mutation_mode }})</span>
      </span>
      <span>
        Firmas:
        <strong class="mono">Cosign {{ summary.verification_counts.verified_cosign }}</strong> ·
        <strong class="mono">HMAC {{ summary.verification_counts.verified_hmac }}</strong>
      </span>
    </div>

    <div class="trends-grid">
      <TrendSparkChart
        title="MTTR Hallazgos SARIF (horas)"
        :chart-label="`Tendencia de MTTR SARIF en ventana ${activeWindow}`"
        unit="h"
        :series="mttrSeries"
        empty-message="Sin hallazgos SARIF resueltos en esta ventana."
      />
      <TrendSparkChart
        title="Cobertura y Mutación MSI (%)"
        :chart-label="`Tendencia de cobertura y mutación MSI en ventana ${activeWindow}`"
        unit="%"
        :min-y="0"
        :max-y="100"
        :series="coverageMsiSeries"
        empty-message="Sin muestras de cobertura o MSI registradas en esta ventana."
      />
      <TrendSparkChart
        title="Deriva de Flota y Cosign"
        :chart-label="`Tendencia de deriva de flota y verificaciones Cosign en ventana ${activeWindow}`"
        unit=""
        :min-y="0"
        :series="fleetDriftSeries"
        empty-message="Sin capturas de fleet.lock.json registradas en esta ventana."
      />
    </div>
  </section>
</template>
