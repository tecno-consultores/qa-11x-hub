<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import { computed, ref } from 'vue';

export interface SparkSeriesPoint {
  date: string;
  value: number | null;
}

export interface SparkSeries {
  id: string;
  label: string;
  tone: 'accent' | 'pass' | 'warn' | 'danger';
  points: SparkSeriesPoint[];
}

const props = defineProps<{
  title: string;
  chartLabel: string;
  unit: string;
  series: SparkSeries[];
  emptyMessage: string;
  minY?: number;
  maxY?: number;
}>();

const showTable = ref(false);

const VIEW_W = 360;
const VIEW_H = 140;
const PAD_L = 36;
const PAD_R = 14;
const PAD_T = 14;
const PAD_B = 24;
const PLOT_W = VIEW_W - PAD_L - PAD_R;
const PLOT_H = VIEW_H - PAD_T - PAD_B;

const allDates = computed(() => {
  const seen = new Set<string>();
  for (const s of props.series) {
    for (const pt of s.points) {
      seen.add(pt.date);
    }
  }
  return Array.from(seen).sort();
});

const numericValues = computed(() => {
  const vals: number[] = [];
  for (const s of props.series) {
    for (const pt of s.points) {
      if (pt.value !== null) {
        vals.push(pt.value);
      }
    }
  }
  return vals;
});

const bounds = computed(() => {
  const rawMin = props.minY ?? 0;
  const maxVal = numericValues.value.length > 0 ? Math.max(...numericValues.value) : 1;
  const rawMax = props.maxY ?? Math.max(1, Math.ceil(maxVal * 1.15));
  return { min: rawMin, max: rawMax > rawMin ? rawMax : rawMin + 1 };
});

function xForIndex(idx: number, total: number): number {
  if (total <= 1) {
    return PAD_L + PLOT_W / 2;
  }
  return Number((PAD_L + (idx / (total - 1)) * PLOT_W).toFixed(1));
}

function yForValue(val: number): number {
  const clamped = Math.max(bounds.value.min, Math.min(bounds.value.max, val));
  const ratio = (clamped - bounds.value.min) / (bounds.value.max - bounds.value.min);
  return Number((PAD_T + PLOT_H * (1 - ratio)).toFixed(1));
}

const plottedSeries = computed(() => {
  const dates = allDates.value;
  return props.series.map((s) => {
    const byDate = new Map(s.points.map((pt) => [pt.date, pt.value]));
    const coords: { date: string; value: number; x: number; y: number }[] = [];
    dates.forEach((date, idx) => {
      const val = byDate.get(date) ?? null;
      if (val !== null) {
        coords.push({ date, value: val, x: xForIndex(idx, dates.length), y: yForValue(val) });
      }
    });
    return {
      id: s.id,
      label: s.label,
      lineClass: `svg-line-${s.tone}`,
      dotClass: `svg-dot-${s.tone}`,
      swatchClass: `legend-swatch legend-swatch-${s.tone}`,
      polyline: coords.map((c) => `${c.x},${c.y}`).join(' '),
      coords,
    };
  });
});

const tableRows = computed(() =>
  allDates.value.map((date) => {
    const values = props.series.map((s) => {
      const found = s.points.find((pt) => pt.date === date);
      return found?.value ?? null;
    });
    return { date, values };
  })
);

function formatCell(val: number | null): string {
  if (val === null) {
    return '—';
  }
  return `${val}${props.unit}`;
}
</script>

<template>
  <article class="trend-card">
    <div class="trend-card-header">
      <h3 class="trend-card-title">{{ title }}</h3>
      <button
        v-if="allDates.length > 0"
        type="button"
        class="btn"
        :aria-expanded="showTable"
        @click="showTable = !showTable"
      >
        {{ showTable ? 'Ocultar tabla' : 'Ver tabla' }}
      </button>
    </div>

    <div v-if="numericValues.length === 0" class="empty-state">
      <p>{{ emptyMessage }}</p>
    </div>

    <template v-else>
      <svg
        :viewBox="`0 0 ${VIEW_W} ${VIEW_H}`"
        role="img"
        :aria-label="chartLabel"
        class="trend-svg"
      >
        <title>{{ chartLabel }}</title>
        <line :x1="PAD_L" :y1="PAD_T" :x2="VIEW_W - PAD_R" :y2="PAD_T" class="svg-grid-line" />
        <line
          :x1="PAD_L"
          :y1="PAD_T + PLOT_H / 2"
          :x2="VIEW_W - PAD_R"
          :y2="PAD_T + PLOT_H / 2"
          class="svg-grid-line"
        />
        <line
          :x1="PAD_L"
          :y1="PAD_T + PLOT_H"
          :x2="VIEW_W - PAD_R"
          :y2="PAD_T + PLOT_H"
          class="svg-grid-line"
        />

        <text :x="4" :y="PAD_T + 4" class="svg-axis-label">{{ bounds.max }}{{ unit }}</text>
        <text :x="4" :y="PAD_T + PLOT_H + 3" class="svg-axis-label">
          {{ bounds.min }}{{ unit }}
        </text>
        <text v-if="allDates.length > 0" :x="PAD_L" :y="VIEW_H - 6" class="svg-axis-label">
          {{ allDates[0] }}
        </text>
        <text
          v-if="allDates.length > 1"
          :x="VIEW_W - PAD_R - 64"
          :y="VIEW_H - 6"
          class="svg-axis-label"
        >
          {{ allDates[allDates.length - 1] }}
        </text>

        <g v-for="s in plottedSeries" :key="s.id">
          <polyline v-if="s.coords.length > 1" :points="s.polyline" :class="s.lineClass" />
          <circle
            v-for="pt in s.coords"
            :key="`${s.id}-${pt.date}`"
            :cx="pt.x"
            :cy="pt.y"
            r="3.5"
            :class="s.dotClass"
          >
            <title>{{ s.label }} · {{ pt.date }}: {{ pt.value }}{{ unit }}</title>
          </circle>
        </g>
      </svg>

      <div class="trend-legend">
        <span v-for="s in plottedSeries" :key="`leg-${s.id}`" class="legend-item">
          <span :class="s.swatchClass" aria-hidden="true" />
          <span>{{ s.label }}</span>
        </span>
      </div>

      <div v-if="showTable" class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Fecha UTC</th>
              <th v-for="s in series" :key="`th-${s.id}`" scope="col" class="num-col">
                {{ s.label }}
              </th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in tableRows" :key="row.date">
              <td class="mono">{{ row.date }}</td>
              <td v-for="(val, idx) in row.values" :key="`${row.date}-${idx}`" class="num-col">
                {{ formatCell(val) }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </article>
</template>
