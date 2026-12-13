// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// Screenplay E2E abstractions for QA-11X Hub (Actor / Ability / Task / Question).

import type { Page } from '@playwright/test';

export interface Question<T> {
  answeredBy(actor: Actor): Promise<T>;
}

export interface Task {
  performAs(actor: Actor): Promise<void>;
}

export class BrowseTheWeb {
  public readonly page: Page;

  constructor(page: Page) {
    this.page = page;
  }
}

export class Actor {
  public readonly name: string;
  private webAbility: BrowseTheWeb | null = null;

  constructor(name: string) {
    this.name = name;
  }

  whoCanBrowse(page: Page): this {
    this.webAbility = new BrowseTheWeb(page);
    return this;
  }

  page(): Page {
    if (!this.webAbility) {
      throw new Error(`${this.name} lacks BrowseTheWeb ability`);
    }
    return this.webAbility.page;
  }

  async attemptsTo(...tasks: Task[]): Promise<void> {
    for (const task of tasks) {
      await task.performAs(this);
    }
  }

  async asks<T>(question: Question<T>): Promise<T> {
    return question.answeredBy(this);
  }
}

export class AuthenticateWithToken implements Task {
  private readonly apiToken: string;

  constructor(apiToken: string) {
    this.apiToken = apiToken;
  }

  async performAs(actor: Actor): Promise<void> {
    const page = actor.page();
    await page.goto('/');
    await page.getByRole('textbox', { name: /API Token de organización/i }).fill(this.apiToken);
    await page.getByRole('button', { name: /Conectar al Hub/i }).click();
  }
}

export class TriggerDualRefresh implements Task {
  async performAs(actor: Actor): Promise<void> {
    const page = actor.page();
    await page.getByRole('button', { name: /Refrescar/i }).click();
  }
}

export class ToggleTheme implements Task {
  private readonly target: 'light' | 'dark';

  constructor(target: 'light' | 'dark') {
    this.target = target;
  }

  async performAs(actor: Actor): Promise<void> {
    const page = actor.page();
    const label = this.target === 'light' ? /Cambiar a tema claro/i : /Cambiar a tema oscuro/i;
    await page.getByRole('button', { name: label }).click();
  }
}

export class OpenRepositoryDetail implements Task {
  private readonly repoSlug: string;

  constructor(repoSlug: string) {
    this.repoSlug = repoSlug;
  }

  async performAs(actor: Actor): Promise<void> {
    const page = actor.page();
    await page.getByRole('button', { name: this.repoSlug }).click();
  }
}

export class HorizontalOverflowPixels implements Question<number> {
  async answeredBy(actor: Actor): Promise<number> {
    const page = actor.page();
    return page.evaluate(() =>
      Math.max(0, document.documentElement.scrollWidth - window.innerWidth)
    );
  }
}

export class CurrentThemeAttribute implements Question<string | null> {
  async answeredBy(actor: Actor): Promise<string | null> {
    return actor.page().evaluate(() => document.documentElement.dataset.theme ?? null);
  }
}
