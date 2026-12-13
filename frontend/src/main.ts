// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { createPinia } from 'pinia';
import { createApp } from 'vue';
import App from './App.vue';
import './assets/tokens.css';
import './assets/main.css';
import { router } from './router';

const app = createApp(App);
app.use(createPinia());
app.use(router);
app.mount('#app');
