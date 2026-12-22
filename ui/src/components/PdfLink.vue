<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { faCircleArrowDown } from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'
import { NeLink } from '@nethesis/vue-components'

defineProps<{ href: string; name: string }>()
const { t } = useI18n()
</script>

<template>
  <NeLink :href="href" download class="whitespace-nowrap">
    <FontAwesomeIcon :icon="faCircleArrowDown" class="mr-2 size-4" aria-hidden="true" />
    {{ t('documents.download_pdf') }}<span class="sr-only"> {{ name }}</span>
  </NeLink>
</template>
