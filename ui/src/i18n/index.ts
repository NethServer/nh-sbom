//  Copyright (C) 2026 Nethesis S.r.l.
//  SPDX-License-Identifier: GPL-3.0-or-later

import { createI18n } from 'vue-i18n'
import { loadChoice, saveChoice } from '@/lib/storage'
import en from './en/translation.json'
import it from './it/translation.json'

export const LOCALES = ['en', 'it'] as const
export type Locale = (typeof LOCALES)[number]

function toLocale(value: unknown): Locale | undefined {
  const language = String(value ?? '')
    .split('-')[0]!
    .toLowerCase()
  return LOCALES.find((locale) => locale === language)
}

/** Saved language, or the first language of the browser that the site has, or English. */
export function detectLocale(saved: unknown, browser: readonly string[]): Locale {
  return toLocale(saved) ?? browser.map(toLocale).find(Boolean) ?? 'en'
}

const i18n = createI18n({
  legacy: false,
  locale: 'en',
  fallbackLocale: 'en',
  messages: { en, it },
})

function apply(locale: Locale) {
  i18n.global.locale.value = locale
  document.documentElement.lang = locale
}

export function initLocale() {
  apply(detectLocale(loadChoice('locale'), navigator.languages))
}

export function setLocale(locale: Locale) {
  apply(locale)
  saveChoice('locale', locale)
}

export default i18n
