<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import { onMounted } from 'vue';
import { RouterView } from 'vue-router';
import AppHeader from '@/components/AppHeader.vue';
import TokenAuthGate from '@/components/TokenAuthGate.vue';
import { useSessionStore } from '@/stores/session';

const session = useSessionStore();

onMounted(() => {
  session.applyTheme(session.theme);
});
</script>

<template>
  <div class="app-shell">
    <AppHeader />
    <main class="app-main">
      <TokenAuthGate v-if="!session.isAuthenticated" />
      <RouterView v-else />
    </main>
    <footer class="app-footer">
      <div class="app-footer-inner">
        <span>QA-11X Hub v0.3.0 · Gobernanza DevSecOps Multi-Tenant (PG17 RLS + WORM)</span>
        <span>Licencia MIT · Cero subida de código fuente · Rule Zero Docker</span>
      </div>
    </footer>
  </div>
</template>
