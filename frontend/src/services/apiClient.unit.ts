// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  HubApiError,
  downloadComplianceExport,
  fetchAuditLog,
  fetchCoverageMsiTrend,
  fetchDashboardSummary,
  fetchFleetDriftTrend,
  fetchRepositories,
  fetchRepositoryDetail,
  fetchSarifMttrTrend,
  fetchTrendsSummary,
  fetchWormCheckpoint,
  fetchWormVerifyChain,
} from '@/services/apiClient';

describe('apiClient HTTP contracts', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('sends Bearer authorization and optional refresh=true query across endpoints', async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: () => Promise.resolve({ ok: true }),
        blob: () => Promise.resolve(new Blob(['csv-data'], { type: 'text/csv' })),
      })
    );
    vi.stubGlobal('fetch', fetchMock);

    await fetchDashboardSummary('fake-token-123456', true);
    await fetchRepositories('fake-token-123456', false);
    await fetchRepositoryDetail('fake-token-123456', 'repo-1', true);
    await fetchWormVerifyChain('fake-token-123456', true);
    await fetchWormCheckpoint('fake-token-123456', true);
    await fetchAuditLog('fake-token-123456', 10);
    await fetchTrendsSummary('fake-token-123456', '90d');
    await fetchSarifMttrTrend('fake-token-123456', '30d', 'repo-1');
    await fetchCoverageMsiTrend('fake-token-123456', '180d', 'repo-1');
    await fetchFleetDriftTrend('fake-token-123456', '30d');
    const exp = await downloadComplianceExport('fake-token-123456', 'csv');

    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/dashboard/summary?refresh=true',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer fake-token-123456' }),
      })
    );
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/repositories', expect.any(Object));
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/repositories/repo-1?refresh=true',
      expect.any(Object)
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/audit-log/verify-chain?refresh=true',
      expect.any(Object)
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/audit-log/checkpoint?refresh=true',
      expect.any(Object)
    );
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/audit-log?limit=10', expect.any(Object));
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/trends/summary?window=90d', expect.any(Object));
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/trends/sarif-mttr?window=30d&repo_id=repo-1',
      expect.any(Object)
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/trends/coverage-msi?window=180d&repo_id=repo-1',
      expect.any(Object)
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/trends/fleet-drift?window=30d',
      expect.any(Object)
    );
    expect(exp.filename).toBe('qa-11x-compliance.csv');
  });

  it('throws HubApiError on JSON and non-JSON error responses', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: () => Promise.resolve({ detail: 'Invalid API token' }),
      })
    );
    await expect(fetchDashboardSummary('fake-bad-token-123')).rejects.toThrow(HubApiError);

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce({
        ok: false,
        status: 503,
        json: () => Promise.reject(new Error('not json')),
      })
    );
    await expect(downloadComplianceExport('fake-bad-token-123', 'json')).rejects.toThrow(
      'HTTP 503'
    );
  });
});
