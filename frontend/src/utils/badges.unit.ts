// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// Traceability: REQ-008, REQ-005

import { describe, expect, it } from 'vitest';
import {
  formatPct,
  getCiGateBadge,
  getCosignBadge,
  getDriftBadge,
  getRiskBadge,
  getSignatureBadge,
  getVerdictBadge,
} from '@/utils/badges';

describe('semantic badges and tabular formatters (REQ-008)', () => {
  it('maps verdict, CI gate, signature, risk, and drift badges without catch-all regressions', () => {
    expect(getVerdictBadge('APTO PARA MERGE').label).toBe('PASS');
    expect(getVerdictBadge('BLOQUEADO').label).toBe('BLOCKED');
    expect(getVerdictBadge(null).label).toBe('PENDING');
    expect(getVerdictBadge('UNKNOWN').label).toBe('PENDING');

    expect(getCiGateBadge('PASS').label).toBe('PASS');
    expect(getCiGateBadge('FAIL').label).toBe('FAIL');
    expect(getCiGateBadge('SKIPPED').label).toBe('SKIPPED');
    expect(getCiGateBadge(null).label).toBe('PENDING');
    expect(getCiGateBadge(undefined).label).toBe('PENDING');
    expect(getCiGateBadge('OTHER').label).toBe('PENDING');

    expect(getSignatureBadge('VERIFIED_HMAC').label).toBe('VERIFIED_HMAC');
    expect(getSignatureBadge('VERIFIED_SHA256_ONLY').label).toBe('SHA256_ONLY');
    expect(getSignatureBadge('SIGNATURE_MISMATCH').label).toBe('MISMATCH');
    expect(getSignatureBadge(null).label).toBe('PENDING');
    expect(getSignatureBadge('OTHER').label).toBe('PENDING');

    expect(getCosignBadge('VERIFIED_COSIGN').label).toBe('COSIGN VERIFIED');
    expect(getCosignBadge('INVALID_COSIGN').label).toBe('COSIGN INVALID');
    expect(getCosignBadge('UNSIGNED').label).toBe('UNSIGNED');
    expect(getCosignBadge(null).label).toBe('UNSIGNED');
    expect(getCosignBadge(undefined).label).toBe('UNSIGNED');
    expect(getCosignBadge('OTHER').label).toBe('UNSIGNED');

    expect(getRiskBadge('BAJO').label).toBe('BAJO');
    expect(getRiskBadge('MEDIO').label).toBe('MEDIO');
    expect(getRiskBadge('ALTO').label).toBe('ALTO');
    expect(getRiskBadge(null).label).toBe('PENDING');
    expect(getRiskBadge('OTHER').label).toBe('PENDING');

    expect(getDriftBadge(true, 0).label).toBe('DRIFT');
    expect(getDriftBadge(false, 2).label).toBe('DRIFT');
    expect(getDriftBadge(false, 0).label).toBe('ALIGNED');

    expect(formatPct(97.55)).toBe('97.5%');
    expect(formatPct(null)).toBe('—');
  });
});
