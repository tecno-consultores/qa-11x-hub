<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import { computed } from 'vue';
import { useRouter } from 'vue-router';
import { useSessionStore } from '@/stores/session';

const session = useSessionStore();
const router = useRouter();

const themeLabel = computed(() =>
  session.theme === 'dark' ? 'Cambiar a tema claro' : 'Cambiar a tema oscuro'
);

async function handleSignOut(): Promise<void> {
  session.signOut();
  await router.push('/');
}
</script>

<template>
  <header class="app-header">
    <div class="app-header-inner">
      <router-link to="/" class="brand-mark">
        <span class="brand-dot" aria-hidden="true"></span>
        <span>QA-11X Hub</span>
      </router-link>
      <nav aria-label="Acciones de sesión y apariencia" class="header-actions">
        <span v-if="session.summary" class="badge badge-accent">
          {{ session.summary.tenant_name }} · {{ session.summary.viewer_role }}
        </span>
        <button type="button" class="btn" :aria-label="themeLabel" @click="session.toggleTheme()">
          {{ session.theme === 'dark' ? '☀ Tema Claro' : '☾ Tema Oscuro' }}
        </button>
        <button v-if="session.isAuthenticated" type="button" class="btn" @click="handleSignOut">
          Cerrar sesión
        </button>
      </nav>
    </div>
  </header>
</template>
