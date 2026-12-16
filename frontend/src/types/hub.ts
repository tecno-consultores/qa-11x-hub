// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

export type ThemeMode = 'dark' | 'light';

export interface TierDistribution {
  starter: number;
  standard: number;
  enterprise: number;
}

export interface DashboardSummary {
  tenant_slug: string;
  tenant_name: string;
  viewer_role: string;
  latest_qa11x_version: string;
  total_repositories: number;
  merge_ready_count: number;
  merge_ready_pct: number;
  tier_distribution: TierDistribution;
  sarif_critical_total: number;
  sarif_high_total: number;
  sarif_medium_total: number;
  active_suppressions_total: number;
  version_drift_count: number;
  fleet_drift_count: number;
  verified_hmac_count: number;
  verified_cosign_count?: number;
}

export interface RepositorySummary {
  repository_id: string;
  slug: string;
  display_name: string;
  declared_tier: 'starter' | 'standard' | 'enterprise';
  qa11x_version: string;
  version_drift: boolean;
  hmac_configured: boolean;
  fleet_lock_sha256: string | null;
  fleet_version: string | null;
  fleet_drift_count: number;
  latest_verdict: 'APTO PARA MERGE' | 'BLOQUEADO' | null;
  latest_risk_level: 'BAJO' | 'MEDIO' | 'ALTO' | null;
  latest_signature_status: string | null;
  latest_line_coverage_pct: number | null;
  latest_branch_coverage_pct: number | null;
  latest_attestation_at: string | null;
  latest_git_head_sha: string | null;
  latest_sarif_critical: number;
  latest_sarif_high: number;
  latest_sarif_medium: number;
  latest_sarif_low: number;
  latest_suppression_count: number;
  stacks?: string[];
  latest_ci_gate_verdict?: 'PASS' | 'FAIL' | 'SKIPPED' | null;
  latest_ci_gate_provider?: string | null;
  latest_ci_gate_at?: string | null;
  latest_compliance_verdict?: string | null;
  latest_compliance_sha256?: string | null;
  latest_compliance_at?: string | null;
  cosign_configured?: boolean;
  latest_cosign_status?: string | null;
  latest_mutation_msi_pct?: number | null;
  latest_mutation_mode?: string | null;
  latest_compliance_cosign_status?: string | null;
}

export interface AttestationItem {
  id: string;
  generated_at_utc: string;
  git_head_sha: string;
  verdict: string;
  risk_level: string;
  signature_status: string;
  cosign_status?: string | null;
  cosign_bundle_sha256?: string | null;
  line_coverage_pct: number | null;
  branch_coverage_pct: number | null;
  release_gate_decision: string;
  breaker_blocked: boolean;
  qa_evidence_stages: string[];
  blocking_reasons: string[];
}

export interface SarifRuleSummary {
  rule_id: string;
  severity: string;
  count: number;
  suppressed: number;
  sample_uri: string;
}

export interface SarifHistoryItem {
  id: string;
  created_at: string;
  tool_name: string;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  suppression_count: number;
  rules_summary: SarifRuleSummary[];
}

export interface SuppressionAgingItem {
  fingerprint: string;
  rule_id: string;
  artifact_uri: string;
  first_seen_at: string;
  last_seen_at: string;
  age_days: number;
  justification: string | null;
}

export interface CiGateHistoryItem {
  id: string;
  created_at: string;
  provider: string;
  tier: string;
  verdict: string;
  exit_code: number;
  skipped_gates: number;
  mutation_msi_pct?: number | null;
  mutation_mode?: string | null;
}

export interface ComplianceManifestHistoryItem {
  id: string;
  created_at: string;
  bundle_version: string;
  verdict: string;
  signature_status: string;
  cosign_status?: string | null;
  cosign_bundle_sha256?: string | null;
  manifest_sha256: string;
  files_count: number;
}

export interface RepositoryDetail {
  repository: RepositorySummary;
  attestations: AttestationItem[];
  sarif_reports: SarifHistoryItem[];
  suppression_aging?: SuppressionAgingItem[];
  ci_gate_runs?: CiGateHistoryItem[];
  compliance_manifests?: ComplianceManifestHistoryItem[];
}

export interface AuditLogEntry {
  id: string;
  seq_num: number;
  actor_name: string;
  actor_role: string;
  resource_name: string;
  action: string;
  outcome: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface ChainVerifyStatus {
  valid: boolean;
  checked_entries: number;
  latest_seq_num: number;
  latest_hash: string | null;
  broken_seq_num: number | null;
  reason: string | null;
}

export interface AuditCheckpoint {
  schema_version: string;
  tenant_id: string;
  valid: boolean;
  seq_num: number;
  entry_count: number;
  latest_hash: string;
  checkpoint_sha256: string;
  generated_at_utc: string;
}

export type TrendWindow = '30d' | '90d' | '180d';

export interface VerificationCounts {
  verified_cosign: number;
  verified_hmac: number;
  verified_sha256_only: number;
  unsigned_cosign: number;
}

export interface TrendsSummary {
  window: TrendWindow;
  days: number;
  repo_id: string | null;
  generated_at_utc: string;
  sarif_mttr_mean_hours: number | null;
  sarif_mttr_median_hours: number | null;
  sarif_resolved_count: number;
  sarif_open_count: number;
  latest_line_coverage_pct: number | null;
  latest_branch_coverage_pct: number | null;
  latest_mutation_msi_pct: number | null;
  latest_mutation_mode: string | null;
  latest_fleet_drift_count: number;
  verification_counts: VerificationCounts;
}

export interface SarifMttrPoint {
  bucket_date: string;
  resolved_count: number;
  mean_hours: number | null;
  median_hours: number | null;
}

export interface SarifMttrTrend {
  window: TrendWindow;
  days: number;
  repo_id: string | null;
  mean_resolution_hours: number | null;
  median_resolution_hours: number | null;
  resolved_total: number;
  open_total: number;
  points: SarifMttrPoint[];
}

export interface CoverageMsiPoint {
  bucket_date: string;
  line_coverage_pct: number | null;
  branch_coverage_pct: number | null;
  mutation_msi_pct: number | null;
  mutation_mode: string | null;
  samples_count: number;
}

export interface CoverageMsiTrend {
  window: TrendWindow;
  days: number;
  repo_id: string | null;
  points: CoverageMsiPoint[];
}

export interface FleetDriftPoint {
  bucket_date: string;
  fleet_drift_count: number;
  cosign_verified_count: number;
  snapshots_count: number;
}

export interface FleetDriftTrend {
  window: TrendWindow;
  days: number;
  repo_id: string | null;
  latest_drift_count: number;
  max_drift_count: number;
  points: FleetDriftPoint[];
}
