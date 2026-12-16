// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type {
  AuditCheckpoint,
  AuditLogEntry,
  ChainVerifyStatus,
  CoverageMsiTrend,
  DashboardSummary,
  FleetDriftTrend,
  RepositoryDetail,
  RepositorySummary,
  SarifMttrTrend,
  TrendWindow,
  TrendsSummary,
} from '@/types/hub';

export class HubApiError extends Error {
  public readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'HubApiError';
    this.status = status;
  }
}

function buildAuthHeaders(token: string): Record<string, string> {
  return {
    Authorization: `Bearer ${token}`,
    Accept: 'application/json',
  };
}

async function parseErrorMessage(resp: Response): Promise<string> {
  try {
    const body = (await resp.json()) as { detail?: unknown };
    if (typeof body.detail === 'string') {
      return body.detail;
    }
  } catch {
    // Fallback to HTTP status text when response body is non-JSON
  }
  return `HTTP ${resp.status}`;
}

function withRefreshQuery(path: string, forceRefresh: boolean): string {
  return forceRefresh ? `${path}?refresh=true` : path;
}

const apiClient = {
  async get<T>(path: string, token: string, forceRefresh = false): Promise<T> {
    const resp = await fetch(withRefreshQuery(path, forceRefresh), {
      method: 'GET',
      headers: buildAuthHeaders(token),
      cache: 'no-store',
    });
    if (!resp.ok) {
      throw new HubApiError(resp.status, await parseErrorMessage(resp));
    }
    return (await resp.json()) as T;
  },
};

export function fetchDashboardSummary(
  token: string,
  forceRefresh = false
): Promise<DashboardSummary> {
  return apiClient.get<DashboardSummary>('/api/v1/dashboard/summary', token, forceRefresh);
}

export function fetchRepositories(
  token: string,
  forceRefresh = false
): Promise<RepositorySummary[]> {
  return apiClient.get<RepositorySummary[]>('/api/v1/repositories', token, forceRefresh);
}

export function fetchRepositoryDetail(
  token: string,
  repoId: string,
  forceRefresh = false
): Promise<RepositoryDetail> {
  return apiClient.get<RepositoryDetail>(
    `/api/v1/repositories/${encodeURIComponent(repoId)}`,
    token,
    forceRefresh
  );
}

export function fetchWormVerifyChain(
  token: string,
  forceRefresh = false
): Promise<ChainVerifyStatus> {
  return apiClient.get<ChainVerifyStatus>('/api/v1/audit-log/verify-chain', token, forceRefresh);
}

export function fetchWormCheckpoint(token: string, forceRefresh = false): Promise<AuditCheckpoint> {
  return apiClient.get<AuditCheckpoint>('/api/v1/audit-log/checkpoint', token, forceRefresh);
}

export function fetchAuditLog(token: string, limit = 25): Promise<AuditLogEntry[]> {
  return apiClient.get<AuditLogEntry[]>(`/api/v1/audit-log?limit=${limit}`, token, false);
}

function buildTrendQuery(window: TrendWindow, repoId?: string): string {
  const params = new URLSearchParams({ window });
  if (repoId) {
    params.set('repo_id', repoId);
  }
  return params.toString();
}

export function fetchTrendsSummary(
  token: string,
  window: TrendWindow = '30d',
  repoId?: string
): Promise<TrendsSummary> {
  return apiClient.get<TrendsSummary>(
    `/api/v1/trends/summary?${buildTrendQuery(window, repoId)}`,
    token,
    false
  );
}

export function fetchSarifMttrTrend(
  token: string,
  window: TrendWindow = '30d',
  repoId?: string
): Promise<SarifMttrTrend> {
  return apiClient.get<SarifMttrTrend>(
    `/api/v1/trends/sarif-mttr?${buildTrendQuery(window, repoId)}`,
    token,
    false
  );
}

export function fetchCoverageMsiTrend(
  token: string,
  window: TrendWindow = '30d',
  repoId?: string
): Promise<CoverageMsiTrend> {
  return apiClient.get<CoverageMsiTrend>(
    `/api/v1/trends/coverage-msi?${buildTrendQuery(window, repoId)}`,
    token,
    false
  );
}

export function fetchFleetDriftTrend(
  token: string,
  window: TrendWindow = '30d',
  repoId?: string
): Promise<FleetDriftTrend> {
  return apiClient.get<FleetDriftTrend>(
    `/api/v1/trends/fleet-drift?${buildTrendQuery(window, repoId)}`,
    token,
    false
  );
}

export async function downloadComplianceExport(
  token: string,
  format: 'json' | 'csv'
): Promise<{ filename: string; blob: Blob }> {
  const resp = await fetch(`/api/v1/exports/compliance?format=${format}`, {
    method: 'GET',
    headers: { Authorization: `Bearer ${token}` },
    cache: 'no-store',
  });
  if (!resp.ok) {
    throw new HubApiError(resp.status, await parseErrorMessage(resp));
  }
  const blob = await resp.blob();
  return { filename: `qa-11x-compliance.${format}`, blob };
}
