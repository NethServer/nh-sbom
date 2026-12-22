<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
// Looks like NeDropdown, which cannot be used here: opened with the keyboard, its menu appears in
// the top left corner of the page, and its items cannot tell their language to screen readers.
import { useI18n } from 'vue-i18n'
import { Menu, MenuButton, MenuItem, MenuItems } from '@headlessui/vue'
import { faChevronDown } from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'
import { LOCALES, setLocale } from '@/i18n'
import type { Locale } from '@/i18n'

const { t, locale } = useI18n()
// Each language in its own words, whatever the language of the page
const names: Record<Locale, string> = { en: 'English', it: 'Italiano' }
</script>

<template>
  <Menu as="div" class="relative">
    <MenuButton
      class="flex items-center gap-2 rounded-md px-2.5 py-2 text-sm font-medium text-secondary-neutral focus-ring hover:bg-gray-200 dark:hover:bg-gray-700"
    >
      <span class="sr-only">{{ t('app.language') }}</span>
      <span>{{ names[locale as Locale] }}</span>
      <FontAwesomeIcon :icon="faChevronDown" class="size-3" aria-hidden="true" />
    </MenuButton>
    <MenuItems
      class="absolute right-0 mt-2.5 min-w-40 rounded-md surface-card py-2 shadow-lg ring-1 ring-gray-200 focus:outline-hidden dark:ring-gray-700"
    >
      <MenuItem v-for="id in LOCALES" :key="id" v-slot="{ active }" as="template">
        <button
          type="button"
          :lang="id"
          :aria-current="id === locale ? 'true' : undefined"
          :class="[
            'block w-full px-4 py-2 text-left text-sm',
            active ? 'bg-gray-200 text-primary-neutral dark:bg-gray-700' : 'text-secondary-neutral',
          ]"
          @click="setLocale(id)"
        >
          {{ names[id] }}
        </button>
      </MenuItem>
    </MenuItems>
  </Menu>
</template>
