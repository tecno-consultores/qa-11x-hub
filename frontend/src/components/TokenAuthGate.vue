<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->
<script setup lang="ts">
import { ref } from 'vue';
import { useSessionStore } from '@/stores/session';

const session = useSessionStore();
const tokenInput = ref('');
const revealToken = ref(false);
const localError = ref<string | null>(null);

async function handleSubmit(): Promise<void> {
  localError.value = null;
  try {
    await session.signInWithToken(tokenInput.value);
    tokenInput.value = '';
  } catch (err: unknown) {
    localError.value = err instanceof Error ? err.message : 'No fue posible validar el API Token.';
  }
}
</script>

<template>
  <section class="auth-container card" aria-labelledby="auth-heading">
    <h1 id="auth-heading" class="section-title">Acceso por API Token</h1>
    <p class="muted-text">
      Tu token se conserva exclusivamente en memoria volátil del navegador y nunca se almacena en
      localStorage.
    </p>
    <div v-if="localError" role="alert" class="alert-banner">
      {{ localError }}
    </div>
    <form class="auth-form" @submit.prevent="handleSubmit">
      <div class="field">
        <label for="hub-api-token">API Token de organización (owner / auditor)</label>
        <input
          id="hub-api-token"
          v-model="tokenInput"
          :type="revealToken ? 'text' : 'password'"
          class="input mono"
          autocomplete="off"
          spellcheck="false"
          required
          placeholder="Ingresa tu Bearer API Token"
        />
      </div>
      <div class="header-actions">
        <button type="submit" class="btn btn-primary" :disabled="session.loading">
          {{ session.loading ? 'Verificando...' : 'Conectar al Hub' }}
        </button>
        <button
          type="button"
          class="btn"
          :aria-pressed="revealToken"
          @click="revealToken = !revealToken"
        >
          {{ revealToken ? 'Ocultar token' : 'Mostrar token' }}
        </button>
      </div>
    </form>
  </section>
</template>
