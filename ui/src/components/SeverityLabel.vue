<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { NeBadgeV2 } from '@nethesis/vue-components'
import type { Severity } from '@/lib/report'

defineProps<{ severity: Severity }>()
const { t } = useI18n()
const kinds = { critical: 'rose', high: 'amber', medium: 'blue', low: 'gray' } as const
</script>

<template>
  <span v-if="severity === 'not_set'" class="whitespace-nowrap">{{ t('severity.not_set') }}</span>
  <NeBadgeV2 v-else :kind="kinds[severity]" class="justify-self-start">
    {{ t(`severity.${severity}`) }}
  </NeBadgeV2>
</template>
