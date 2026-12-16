<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import { computed, ref } from 'vue';
import type { RepositorySummary } from '@/types/hub';
import {
  formatPct,
  getCosignBadge,
  getDriftBadge,
  getRiskBadge,
  getSignatureBadge,
  getVerdictBadge,
} from '@/utils/badges';

const props = defineProps<{
  repositories: RepositorySummary[];
}>();

const emit = defineEmits<{
  selectRepo: [repoId: string];
}>();

const filterTier = ref('all');
const filterVerdict = ref('all');
const filterRisk = ref('all');

function matchesFilter(selected: string, actual: string | null): boolean {
  return selected === 'all' || actual === selected;
}

function matchesRow(repo: RepositorySummary): boolean {
  return [
    matchesFilter(filterTier.value, repo.declared_tier),
    matchesFilter(filterVerdict.value, repo.latest_verdict),
    matchesFilter(filterRisk.value, repo.latest_risk_level),
  ].every(Boolean);
}

const filteredRepos = computed(() => props.repositories.filter(matchesRow));
</script>

<template>
  <section class="card" aria-labelledby="repos-table-heading">
    <div class="toolbar">
      <div>
        <h2 id="repos-table-heading" class="section-title">Postura Multi-Repositorio</h2>
        <p class="muted-text">
          Mostrando {{ filteredRepos.length }} de {{ repositories.length }} repositorios registrados
        </p>
      </div>
      <div class="filter-group">
        <div class="field">
          <label for="filter-tier">Tier</label>
          <select id="filter-tier" v-model="filterTier" class="select">
            <option value="all">Todos</option>
            <option value="enterprise">Enterprise</option>
            <option value="standard">Standard</option>
            <option value="starter">Starter</option>
          </select>
        </div>
        <div class="field">
          <label for="filter-verdict">Veredicto</label>
          <select id="filter-verdict" v-model="filterVerdict" class="select">
            <option value="all">Todos</option>
            <option value="APTO PARA MERGE">PASS (APTO PARA MERGE)</option>
            <option value="BLOQUEADO">BLOCKED (BLOQUEADO)</option>
          </select>
        </div>
        <div class="field">
          <label for="filter-risk">Riesgo</label>
          <select id="filter-risk" v-model="filterRisk" class="select">
            <option value="all">Todos</option>
            <option value="BAJO">BAJO</option>
            <option value="MEDIO">MEDIO</option>
            <option value="ALTO">ALTO</option>
          </select>
        </div>
      </div>
    </div>

    <div v-if="filteredRepos.length === 0" class="empty-state">
      <p>No hay repositorios que coincidan con los filtros actuales.</p>
    </div>

    <div v-else class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th scope="col">Repositorio</th>
            <th scope="col">Tier / Versión</th>
            <th scope="col">Veredicto</th>
            <th scope="col">Firma</th>
            <th scope="col">Riesgo</th>
            <th scope="col" class="num-col">Cob. L / B</th>
            <th scope="col" class="num-col">SARIF C / H</th>
            <th scope="col">Flota</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="repo in filteredRepos" :key="repo.repository_id">
            <td>
              <button
                type="button"
                class="repo-link-btn"
                @click="emit('selectRepo', repo.repository_id)"
              >
                {{ repo.slug }}
              </button>
              <div class="muted-text">{{ repo.display_name }}</div>
            </td>
            <td>
              <div class="badge-row">
                <span class="badge badge-accent">{{ repo.declared_tier }}</span>
                <span class="mono">v{{ repo.qa11x_version }}</span>
              </div>
            </td>
            <td>
              <span :class="getVerdictBadge(repo.latest_verdict).cssClass">
                {{ getVerdictBadge(repo.latest_verdict).glyph }}
                {{ getVerdictBadge(repo.latest_verdict).label }}
              </span>
            </td>
            <td>
              <div class="badge-row">
                <span :class="getSignatureBadge(repo.latest_signature_status).cssClass">
                  {{ getSignatureBadge(repo.latest_signature_status).glyph }}
                  {{ getSignatureBadge(repo.latest_signature_status).label }}
                </span>
                <span
                  v-if="repo.latest_cosign_status === 'VERIFIED_COSIGN'"
                  :class="getCosignBadge(repo.latest_cosign_status).cssClass"
                >
                  {{ getCosignBadge(repo.latest_cosign_status).glyph }}
                  {{ getCosignBadge(repo.latest_cosign_status).label }}
                </span>
              </div>
            </td>
            <td>
              <span :class="getRiskBadge(repo.latest_risk_level).cssClass">
                {{ getRiskBadge(repo.latest_risk_level).glyph }}
                {{ getRiskBadge(repo.latest_risk_level).label }}
              </span>
            </td>
            <td class="num-col">
              {{ formatPct(repo.latest_line_coverage_pct) }} /
              {{ formatPct(repo.latest_branch_coverage_pct) }}
            </td>
            <td class="num-col">{{ repo.latest_sarif_critical }} / {{ repo.latest_sarif_high }}</td>
            <td>
              <span :class="getDriftBadge(repo.version_drift, repo.fleet_drift_count).cssClass">
                {{ getDriftBadge(repo.version_drift, repo.fleet_drift_count).glyph }}
                {{ getDriftBadge(repo.version_drift, repo.fleet_drift_count).label }}
              </span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
