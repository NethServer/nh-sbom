//  Copyright (C) 2026 Nethesis S.r.l.
//  SPDX-License-Identifier: GPL-3.0-or-later

import { createApp } from 'vue'
import './assets/main.css'
import App from './App.vue'
import i18n, { initLocale } from './i18n'
import { initTheme } from './lib/theme'
import { createSiteRouter } from './router'

initTheme()
initLocale()
createApp(App).use(i18n).use(createSiteRouter()).mount('#app')
