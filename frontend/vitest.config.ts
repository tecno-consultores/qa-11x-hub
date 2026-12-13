// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { fileURLToPath, URL } from 'node:url';
import { defineConfig } from 'vitest/config';
import vue from '@vitejs/plugin-vue';

export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  test: {
    globals: true,
    environment: 'jsdom',
    include: ['src/**/*.unit.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov', 'cobertura', 'html'],
      include: ['src/**/*.{ts,vue}'],
      thresholds: {
        lines: 95,
        functions: 95,
        branches: 95,
        statements: 95,
      },
      exclude: [
        'src/**/*.unit.ts',
        'src/**/*.d.ts',
        'src/main.ts',
        'src/router/index.ts',
        'src/types/**',
      ],
    },
  },
});
