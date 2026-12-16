// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// Semantic status badges paired with geometric glyphs (no catch-all else, WCAG colorblind-safe).

export interface BadgeDescriptor {
  label: string;
  glyph: string;
  cssClass: string;
}

const CSS_PASS = 'badge badge-pass';
const CSS_WARN = 'badge badge-warn';
const CSS_DANGER = 'badge badge-danger';

const VERDICT_BADGES: ReadonlyMap<string, BadgeDescriptor> = new Map([
  ['APTO PARA MERGE', { label: 'PASS', glyph: '●', cssClass: CSS_PASS }],
  ['BLOQUEADO', { label: 'BLOCKED', glyph: '✕', cssClass: CSS_DANGER }],
]);

const CI_GATE_BADGES: ReadonlyMap<string, BadgeDescriptor> = new Map([
  ['PASS', { label: 'PASS', glyph: '●', cssClass: CSS_PASS }],
  ['FAIL', { label: 'FAIL', glyph: '✕', cssClass: CSS_DANGER }],
  ['SKIPPED', { label: 'SKIPPED', glyph: '▲', cssClass: CSS_WARN }],
]);

const SIGNATURE_BADGES: ReadonlyMap<string, BadgeDescriptor> = new Map([
  ['VERIFIED_HMAC', { label: 'VERIFIED_HMAC', glyph: '●', cssClass: CSS_PASS }],
  ['VERIFIED_SHA256_ONLY', { label: 'SHA256_ONLY', glyph: '▲', cssClass: CSS_WARN }],
  ['SIGNATURE_MISMATCH', { label: 'MISMATCH', glyph: '✕', cssClass: CSS_DANGER }],
]);

const COSIGN_BADGES: ReadonlyMap<string, BadgeDescriptor> = new Map([
  ['VERIFIED_COSIGN', { label: 'COSIGN VERIFIED', glyph: '●', cssClass: CSS_PASS }],
  ['INVALID_COSIGN', { label: 'COSIGN INVALID', glyph: '✕', cssClass: CSS_DANGER }],
  ['UNSIGNED', { label: 'UNSIGNED', glyph: '○', cssClass: 'badge' }],
]);

const RISK_BADGES: ReadonlyMap<string, BadgeDescriptor> = new Map([
  ['BAJO', { label: 'BAJO', glyph: '●', cssClass: CSS_PASS }],
  ['MEDIO', { label: 'MEDIO', glyph: '▲', cssClass: CSS_WARN }],
  ['ALTO', { label: 'ALTO', glyph: '■', cssClass: CSS_DANGER }],
]);

const PENDING_BADGE: BadgeDescriptor = {
  label: 'PENDING',
  glyph: '○',
  cssClass: 'badge',
};

export function getVerdictBadge(verdict: string | null): BadgeDescriptor {
  if (!verdict) {
    return PENDING_BADGE;
  }
  return VERDICT_BADGES.get(verdict) ?? PENDING_BADGE;
}

export function getCiGateBadge(verdict: string | null | undefined): BadgeDescriptor {
  if (!verdict) {
    return PENDING_BADGE;
  }
  return CI_GATE_BADGES.get(verdict) ?? PENDING_BADGE;
}

export function getSignatureBadge(status: string | null): BadgeDescriptor {
  if (!status) {
    return PENDING_BADGE;
  }
  return SIGNATURE_BADGES.get(status) ?? PENDING_BADGE;
}

export function getCosignBadge(status: string | null | undefined): BadgeDescriptor {
  if (!status) {
    return { label: 'UNSIGNED', glyph: '○', cssClass: 'badge' };
  }
  return COSIGN_BADGES.get(status) ?? { label: 'UNSIGNED', glyph: '○', cssClass: 'badge' };
}

export function getRiskBadge(risk: string | null): BadgeDescriptor {
  if (!risk) {
    return PENDING_BADGE;
  }
  return RISK_BADGES.get(risk) ?? PENDING_BADGE;
}

export function getDriftBadge(versionDrift: boolean, fleetDriftCount: number): BadgeDescriptor {
  if (versionDrift || fleetDriftCount > 0) {
    return { label: 'DRIFT', glyph: '▲', cssClass: CSS_WARN };
  }
  return { label: 'ALIGNED', glyph: '●', cssClass: CSS_PASS };
}

export function formatPct(val: number | null): string {
  return val === null ? '—' : `${val.toFixed(1)}%`;
}
