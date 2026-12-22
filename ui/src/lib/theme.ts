//  Copyright (C) 2026 Nethesis S.r.l.
//  SPDX-License-Identifier: GPL-3.0-or-later

import { ref } from 'vue'
import { loadChoice, saveChoice } from './storage'

export const isDark = ref(false)

function apply(dark: boolean) {
  isDark.value = dark
  document.documentElement.classList.toggle('dark', dark)
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light'
}

/** Uses the saved theme, or the one of the system. */
export function initTheme() {
  const saved = loadChoice('theme')
  apply(saved ? saved === 'dark' : window.matchMedia('(prefers-color-scheme: dark)').matches)
}

export function toggleTheme() {
  apply(!isDark.value)
  saveChoice('theme', isDark.value ? 'dark' : 'light')
}
