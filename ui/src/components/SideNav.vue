<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { faBug, faBullhorn, faFileLines } from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'

const { t } = useI18n()
const items = [
  { path: '/vulnerabilities', title: 'vulnerabilities.title', icon: faBug },
  { path: '/documents', title: 'documents.title', icon: faFileLines },
  { path: '/report', title: 'report.title', icon: faBullhorn },
]
</script>

<template>
  <div class="flex grow flex-col overflow-y-auto px-4 pb-4">
    <RouterLink
      to="/vulnerabilities"
      class="flex h-16 shrink-0 items-center rounded-md px-3 text-lg font-medium text-primary-neutral focus-ring focus-visible:ring-inset"
    >
      {{ t('app.name') }}
    </RouterLink>
    <nav :aria-label="t('app.main_menu')" class="mt-2">
      <ul class="space-y-1">
        <li v-for="item in items" :key="item.path">
          <RouterLink
            :to="item.path"
            :aria-current="$route.meta.title === item.title ? 'page' : undefined"
            :class="[
              'flex items-center gap-x-3 rounded-md border-l-4 px-3 py-2 text-sm leading-6 font-medium focus-ring hover:bg-gray-100 dark:hover:bg-gray-800',
              $route.meta.title === item.title
                ? 'border-primary-700 bg-gray-100 text-primary-neutral dark:border-primary-500 dark:bg-gray-800'
                : 'border-transparent text-secondary-neutral',
            ]"
          >
            <FontAwesomeIcon :icon="item.icon" class="h-5 w-6 shrink-0" aria-hidden="true" />
            {{ t(item.title) }}
          </RouterLink>
        </li>
      </ul>
    </nav>
  </div>
</template>
