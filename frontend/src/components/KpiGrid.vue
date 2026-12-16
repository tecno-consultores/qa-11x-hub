<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import type { ChainVerifyStatus, DashboardSummary } from '@/types/hub';

defineProps<{
  summary: DashboardSummary;
  wormStatus: ChainVerifyStatus | null;
}>();
</script>

<template>
  <section aria-label="Indicadores clave de cumplimiento" class="kpi-grid">
    <article class="kpi-card">
      <p class="kpi-label">Repositorios</p>
      <p class="kpi-value">{{ summary.total_repositories }}</p>
      <p class="kpi-sub">
        E:{{ summary.tier_distribution.enterprise }} · S:{{ summary.tier_distribution.standard }} ·
        B:{{ summary.tier_distribution.starter }}
      </p>
    </article>

    <article class="kpi-card">
      <p class="kpi-label">% Apto para Merge</p>
      <p class="kpi-value">{{ summary.merge_ready_pct.toFixed(1) }}%</p>
      <p class="kpi-sub">
        {{ summary.merge_ready_count }} / {{ summary.total_repositories }} aprobados · HMAC:
        {{ summary.verified_hmac_count }} · Cosign: {{ summary.verified_cosign_count ?? 0 }}
      </p>
    </article>

    <article class="kpi-card">
      <p class="kpi-label">SARIF Critical / High</p>
      <p class="kpi-value">{{ summary.sarif_critical_total }} / {{ summary.sarif_high_total }}</p>
      <p class="kpi-sub">
        Medium: {{ summary.sarif_medium_total }} · Supresiones:
        {{ summary.active_suppressions_total }}
      </p>
    </article>

    <article class="kpi-card">
      <p class="kpi-label">Deriva Versión / Flota</p>
      <p class="kpi-value">{{ summary.version_drift_count }} / {{ summary.fleet_drift_count }}</p>
      <p class="kpi-sub">Estándar vigente: v{{ summary.latest_qa11x_version }}</p>
    </article>

    <article class="kpi-card">
      <p class="kpi-label">Cadena WORM SHA-256</p>
      <p class="kpi-value">
        <span v-if="wormStatus?.valid" class="badge badge-pass">● ÍNTEGRA</span>
        <span v-else-if="wormStatus && !wormStatus.valid" class="badge badge-danger">
          ✕ ALTERADA
        </span>
        <span v-else class="badge">○ SIN VERIFICAR</span>
      </p>
      <p class="kpi-sub">
        {{ wormStatus ? `${wormStatus.checked_entries} registros verificados` : 'Pendiente' }}
      </p>
    </article>
  </section>
</template>
