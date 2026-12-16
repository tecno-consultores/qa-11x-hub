// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// Traceability: REQ-005

import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { afterEach, describe, expect, it, vi } from 'vitest';
import TrendSparkChart from '@/components/TrendSparkChart.vue';
import TrendsPanel from '@/components/TrendsPanel.vue';
import * as apiClient from '@/services/apiClient';
import { useSessionStore } from '@/stores/session';

describe('TrendSparkChart and TrendsPanel pure-SVG analytics (REQ-005)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders pure inline SVG polylines, accessible table toggle, and empty fallback', async () => {
    const empty = mount(TrendSparkChart, {
      props: {
        title: 'MTTR SARIF',
        chartLabel: 'Tendencia MTTR',
        unit: 'h',
        series: [{ id: 's1', label: 'Medio', tone: 'accent', points: [] }],
        emptyMessage: 'Sin datos',
      },
    });
    expect(empty.text()).toContain('Sin datos');
    expect(empty.find('svg').exists()).toBe(false);

    const chart = mount(TrendSparkChart, {
      props: {
        title: 'Cobertura y MSI',
        chartLabel: 'Tendencia cobertura y MSI',
        unit: '%',
        minY: 0,
        maxY: 100,
        series: [
          {
            id: 'line',
            label: 'Líneas %',
            tone: 'accent',
            points: [
              { date: '2026-12-14', value: 96.5 },
              { date: '2026-12-15', value: 98.2 },
            ],
          },
          {
            id: 'msi',
            label: 'MSI %',
            tone: 'warn',
            points: [
              { date: '2026-12-14', value: null },
              { date: '2026-12-15', value: 88.4 },
            ],
          },
        ],
        emptyMessage: 'Sin datos',
      },
    });

    const svg = chart.find('svg[role="img"]');
    expect(svg.exists()).toBe(true);
    expect(svg.attributes('aria-label')).toBe('Tendencia cobertura y MSI');
    expect(chart.findAll('polyline')).toHaveLength(1);
    expect(chart.findAll('circle')).toHaveLength(3);
    expect(chart.find('table').exists()).toBe(false);

    const toggleBtn = chart.find('button');
    await toggleBtn.trigger('click');
    expect(chart.find('table').exists()).toBe(true);
    expect(chart.text()).toContain('2026-12-15');
    expect(chart.text()).toContain('88.4%');
    expect(chart.text()).toContain('—');

    await toggleBtn.trigger('click');
    expect(chart.find('table').exists()).toBe(false);
  });

  it('loads 30d/90d/180d windows, handles repoId changes, unauth guard, and errors', async () => {
    const pinia = createPinia();
    setActivePinia(pinia);
    const store = useSessionStore();

    // Unauthenticated guard skips API calls
    const unauth = mount(TrendsPanel, { global: { plugins: [pinia] } });
    await flushPromises();
    expect(unauth.find('[role="status"]').exists()).toBe(false);

    store.apiToken = 'fake-trends-token-1234';
    const sumSpy = vi.spyOn(apiClient, 'fetchTrendsSummary').mockResolvedValue({
      window: '30d',
      days: 30,
      repo_id: null,
      generated_at_utc: '2026-12-16T12:00:00Z',
      sarif_mttr_mean_hours: 5.2,
      sarif_mttr_median_hours: 4.5,
      sarif_resolved_count: 3,
      sarif_open_count: 1,
      latest_line_coverage_pct: 98.1,
      latest_branch_coverage_pct: 96.4,
      latest_mutation_msi_pct: 87.0,
      latest_mutation_mode: 'incremental',
      latest_fleet_drift_count: 0,
      verification_counts: {
        verified_cosign: 2,
        verified_hmac: 3,
        verified_sha256_only: 0,
        unsigned_cosign: 1,
      },
    });
    vi.spyOn(apiClient, 'fetchSarifMttrTrend').mockResolvedValue({
      window: '30d',
      days: 30,
      repo_id: null,
      mean_resolution_hours: 5.2,
      median_resolution_hours: 4.5,
      resolved_total: 3,
      open_total: 1,
      points: [
        { bucket_date: '2026-12-14', resolved_count: 1, mean_hours: 6.0, median_hours: 6.0 },
        { bucket_date: '2026-12-15', resolved_count: 2, mean_hours: 4.8, median_hours: 4.5 },
      ],
    });
    vi.spyOn(apiClient, 'fetchCoverageMsiTrend').mockResolvedValue({
      window: '30d',
      days: 30,
      repo_id: null,
      points: [
        {
          bucket_date: '2026-12-15',
          line_coverage_pct: 98.1,
          branch_coverage_pct: 96.4,
          mutation_msi_pct: 87.0,
          mutation_mode: 'incremental',
          samples_count: 2,
        },
      ],
    });
    vi.spyOn(apiClient, 'fetchFleetDriftTrend').mockResolvedValue({
      window: '30d',
      days: 30,
      repo_id: null,
      latest_drift_count: 0,
      max_drift_count: 2,
      points: [
        {
          bucket_date: '2026-12-14',
          fleet_drift_count: 2,
          cosign_verified_count: 1,
          snapshots_count: 1,
        },
        {
          bucket_date: '2026-12-15',
          fleet_drift_count: 0,
          cosign_verified_count: 2,
          snapshots_count: 1,
        },
      ],
    });

    const panel = mount(TrendsPanel, {
      props: { repoId: 'repo-1' },
      global: { plugins: [pinia] },
    });
    await flushPromises();
    expect(panel.text()).toContain('5.2h');
    expect(panel.text()).toContain('87.0%');
    expect(panel.text()).toContain('Cosign 2');
    expect(panel.findAll('svg[role="img"]')).toHaveLength(3);

    const btn90 = panel.findAll('button').find((b) => b.text().trim() === '90d');
    await btn90?.trigger('click');
    await flushPromises();
    expect(sumSpy).toHaveBeenCalledWith('fake-trends-token-1234', '90d', 'repo-1');

    await panel.setProps({ repoId: 'repo-2' });
    await flushPromises();
    expect(sumSpy).toHaveBeenCalledWith('fake-trends-token-1234', '90d', 'repo-2');

    // Error handling paths (Error and non-Error)
    sumSpy.mockRejectedValueOnce(new Error('Trends unavailable'));
    const btn180 = panel.findAll('button').find((b) => b.text().trim() === '180d');
    await btn180?.trigger('click');
    await flushPromises();
    expect(panel.find('[role="alert"]').text()).toContain('Trends unavailable');

    sumSpy.mockRejectedValueOnce('raw-err');
    await btn90?.trigger('click');
    await flushPromises();
    expect(panel.find('[role="alert"]').text()).toContain('No fue posible cargar las tendencias.');
  });
});
