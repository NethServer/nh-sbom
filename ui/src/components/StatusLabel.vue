<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import {
  faCircleCheck,
  faClock,
  faShieldHalved,
  faTriangleExclamation,
} from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'
import type { Status } from '@/lib/report'

defineProps<{ status: Status }>()
const { t } = useI18n()
const icons = {
  affected: { icon: faTriangleExclamation, color: 'text-amber-700 dark:text-amber-500' },
  under_analysis: { icon: faClock, color: 'text-blue-700 dark:text-blue-500' },
  fixed: { icon: faCircleCheck, color: 'text-green-700 dark:text-green-500' },
  not_affected: { icon: faShieldHalved, color: 'text-green-700 dark:text-green-500' },
}
</script>

<template>
  <span class="inline-flex items-center gap-2 whitespace-nowrap">
    <FontAwesomeIcon
      :icon="icons[status].icon"
      :class="['size-4', icons[status].color]"
      aria-hidden="true"
    />
    {{ t(`status.${status}`) }}
  </span>
</template>
