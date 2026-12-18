// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// Playwright Screenplay + @axe-core/playwright WCAG 2.1 AA E2E suite (dark & light parity at 1280x720).

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import {
  Actor,
  AuthenticateWithToken,
  CurrentThemeAttribute,
  HorizontalOverflowPixels,
  OpenRepositoryDetail,
  ToggleTheme,
  TriggerDualRefresh,
} from './screenplay';

const AUDITOR_TOKEN = process.env.HUB_E2E_TOKEN ?? 'fake-hub-owner-token-11x-qa';
const SEEDED_REPO_SLUG = process.env.HUB_E2E_REPO_SLUG ?? 'tecno-consultores/qa-11x-hub';

interface BoxRect {
  readonly left: number;
  readonly right: number;
  readonly top: number;
  readonly bottom: number;
}

function isPlainHttpCoopNotice(text: string): boolean {
  return text.includes('Cross-Origin-Opener-Policy header has been ignored');
}

function collectPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error' && !isPlainHttpCoopNotice(msg.text())) {
      errors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => errors.push(err.message));
  return errors;
}

async function assertTrendsPanelSvgRendered(
  page: Page,
  expectedWindow: '30d' | '90d'
): Promise<void> {
  await expect(page.getByRole('heading', { name: /Analítica de Tendencias/i })).toBeVisible();
  const svg = page
    .locator(`section.trends-section svg.trend-svg[role="img"][aria-label*="${expectedWindow}"]`)
    .first();
  await expect(svg).toBeVisible();
  const box = await svg.boundingBox();
  expect(box).not.toBeNull();
  expect(box?.width ?? 0).toBeGreaterThan(0);
  expect(box?.height ?? 0).toBeGreaterThan(0);
  expect(await svg.locator('circle').count()).toBeGreaterThan(0);
}

function rectsOverlap(a: BoxRect, b: BoxRect): boolean {
  const horiz = a.left < b.right - 1 && a.right > b.left + 1;
  const vert = a.top < b.bottom - 1 && a.bottom > b.top + 1;
  return horiz && vert;
}

function assertRectDisjointFromRest(current: BoxRect, rest: readonly BoxRect[]): void {
  for (const other of rest) {
    expect(rectsOverlap(current, other)).toBe(false);
  }
}

async function assertElementsWithinViewportWithoutOverlap(
  page: Page,
  selector: string,
  maxRightPx: number
): Promise<void> {
  const rects = await page.locator(selector).evaluateAll((els) =>
    els.map((el) => {
      const r = el.getBoundingClientRect();
      return { left: r.left, right: r.right, top: r.top, bottom: r.bottom };
    })
  );
  expect(rects.length).toBeGreaterThan(0);
  for (const rect of rects) {
    expect(rect.left).toBeGreaterThanOrEqual(0);
    expect(rect.right).toBeLessThanOrEqual(maxRightPx + 1);
  }
  rects.forEach((current, idx) => {
    assertRectDisjointFromRest(current, rects.slice(idx + 1));
  });
}

test.describe('QA-11X Hub Executive Portal (Screenplay + WCAG 2.1 AA)', () => {
  test('authenticates in-memory, verifies dark & light WCAG 2.1 AA (0 violations), TrendsPanel SVG, dual refresh, and repo detail', async ({
    browser,
  }) => {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 720 },
      colorScheme: 'dark',
    });
    const page = await context.newPage();
    const consoleErrors = collectPageErrors(page);

    try {
      const auditor = new Actor('ExecutiveAuditor').whoCanBrowse(page);

      // 1. Auth gate WCAG 2.1 AA check (dark default), Nginx OWASP OSHP headers & /metrics isolation (REQ-005 REQ-008)
      const metricsProbe = await page.request.get('/metrics');
      expect(metricsProbe.status()).toBe(404);
      const rootResponse = await page.goto('/');
      expect(rootResponse?.status()).toBe(200);
      const headers = rootResponse?.headers() ?? {};
      expect(headers['x-frame-options']).toBe('DENY');
      expect(headers['x-content-type-options']).toBe('nosniff');
      expect(headers['strict-transport-security']).toContain('max-age=');
      expect(headers['referrer-policy']).toBe('strict-origin-when-cross-origin');
      expect(headers['permissions-policy']).toContain('camera=()');
      expect(headers['content-security-policy']).toContain("default-src 'self'");
      expect(headers['content-security-policy']).not.toContain('unsafe-inline');
      await expect(page.getByRole('heading', { name: /Acceso por API Token/i })).toBeVisible();
      const authAxe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze();
      expect(authAxe.violations).toEqual([]);

      // 2. Sign in with in-memory Bearer token (verify zero localStorage secret)
      await auditor.attemptsTo(new AuthenticateWithToken(AUDITOR_TOKEN));
      await expect(
        page.getByRole('heading', { name: /Tablero Ejecutivo DevSecOps/i })
      ).toBeVisible();
      const storageCount = await page.evaluate(() => localStorage.length + sessionStorage.length);
      expect(storageCount).toBe(0);

      // 3. Verify dark theme active, zero horizontal overflow, TrendsPanel SVG, and 0 WCAG 2.1 AA violations
      expect(await auditor.asks(new CurrentThemeAttribute())).toBe('dark');
      expect(await auditor.asks(new HorizontalOverflowPixels())).toBe(0);
      await assertTrendsPanelSvgRendered(page, '30d');
      await page.getByRole('button', { name: '90d' }).click();
      await assertTrendsPanelSvgRendered(page, '90d');
      const darkAxe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze();
      expect(darkAxe.violations).toEqual([]);

      // 4. Dual refresh button [ 🔄 Refrescar ] triggers live refresh
      const refreshResponsePromise = page.waitForResponse(
        (resp) =>
          resp.url().includes('/api/v1/dashboard/summary?refresh=true') && resp.status() === 200
      );
      await auditor.attemptsTo(new TriggerDualRefresh());
      await refreshResponsePromise;

      // 5. Switch to Light theme and verify 0 WCAG 2.1 AA violations
      await auditor.attemptsTo(new ToggleTheme('light'));
      expect(await auditor.asks(new CurrentThemeAttribute())).toBe('light');
      const lightAxe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze();
      expect(lightAxe.violations).toEqual([]);

      // 6. Actionable table -> open seeded repository detail and inspect WORM integrity
      await expect(page.getByRole('button', { name: SEEDED_REPO_SLUG })).toBeVisible();
      await auditor.attemptsTo(new OpenRepositoryDetail(SEEDED_REPO_SLUG));
      await expect(page.getByRole('heading', { name: SEEDED_REPO_SLUG })).toBeVisible();
      await expect(page.getByText(/ÍNTEGRA/i)).toBeVisible();

      const detailAxe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze();
      expect(detailAxe.violations).toEqual([]);

      expect(consoleErrors).toEqual([]);
    } finally {
      await context.close();
    }
  });

  test('renders TrendsPanel SVG cleanly on 360x800 mobile viewport with zero overflow or control overlap', async ({
    browser,
  }) => {
    const mobileCtx = await browser.newContext({
      viewport: { width: 360, height: 800 },
      colorScheme: 'dark',
    });
    const page = await mobileCtx.newPage();
    const consoleErrors = collectPageErrors(page);

    try {
      const auditor = new Actor('MobileAuditor').whoCanBrowse(page);
      await auditor.attemptsTo(new AuthenticateWithToken(AUDITOR_TOKEN));
      await expect(
        page.getByRole('heading', { name: /Tablero Ejecutivo DevSecOps/i })
      ).toBeVisible();
      await assertTrendsPanelSvgRendered(page, '30d');

      const layout = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }));
      expect(layout.scrollWidth).toBeLessThanOrEqual(layout.innerWidth);
      expect(await auditor.asks(new HorizontalOverflowPixels())).toBe(0);

      await assertElementsWithinViewportWithoutOverlap(
        page,
        'section.trends-section svg.trend-svg[role="img"]',
        360
      );
      await assertElementsWithinViewportWithoutOverlap(
        page,
        '.app-header .header-actions button',
        360
      );
      await assertElementsWithinViewportWithoutOverlap(page, '.window-toggle-group button', 360);

      const mobileAxe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze();
      expect(mobileAxe.violations).toEqual([]);
      expect(consoleErrors).toEqual([]);
    } finally {
      await mobileCtx.close();
    }
  });

  test('renders cleanly under opposite light colorScheme without console or hydration errors', async ({
    browser,
  }) => {
    const lightCtx = await browser.newContext({
      viewport: { width: 1280, height: 720 },
      colorScheme: 'light',
    });
    const page = await lightCtx.newPage();
    const errors: string[] = [];
    page.on('console', (msg) => {
      if (
        (msg.type() === 'error' || /hydration/i.test(msg.text())) &&
        !isPlainHttpCoopNotice(msg.text())
      ) {
        errors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => errors.push(err.message));

    try {
      await page.goto('/');
      await expect(page.getByRole('heading', { name: /Acceso por API Token/i })).toBeVisible();
      expect(errors).toEqual([]);
    } finally {
      await lightCtx.close();
    }
  });
});
