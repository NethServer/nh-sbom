<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
// Shows a line of a sheet as text, never as HTML. The parts in [brackets] are still to be written.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { NeLink } from '@nethesis/vue-components'
import { parseInline } from '@/lib/markdown'

const { text } = defineProps<{ text: string }>()
const { t, locale } = useI18n()
const parts = computed(() => parseInline(text))
</script>

<!-- prettier-ignore -->
<template>
  <template v-for="(part, i) in parts" :key="i"
    ><mark
      v-if="part.type === 'placeholder'"
      class="rounded bg-amber-100 box-decoration-clone px-1.5 py-0.5 text-amber-800 dark:bg-amber-700 dark:text-amber-50"
      ><span class="font-medium" :lang="locale">{{ t('documents.to_be_defined') }}:</span> {{ part.text }}</mark
    ><span v-else-if="part.type === 'bold'" class="text-primary-neutral font-medium">{{ part.text }}</span
    ><NeLink v-else-if="part.type === 'link'" :href="part.url" target="_blank" rel="noopener noreferrer">{{ part.text }}</NeLink
    ><template v-else>{{ part.text }}</template
  ></template>
</template>
