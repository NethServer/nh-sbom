<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
// Button of the table toolbar that opens a panel of form fields. It looks like NeDropdownFilterV2
// and NeSortDropdown, which do not work with the keyboard: their options cannot be reached.
// TODO: use them when vue-components fixes this
import { ref, useTemplateRef, watch } from 'vue'
import { Popover, PopoverButton, PopoverPanel } from '@headlessui/vue'
import { faChevronDown } from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'
import { NeBadgeV2 } from '@nethesis/vue-components'

const { count = 0, label } = defineProps<{ label: string; count?: number }>()

// The panel starts at the left side of the button, or ends at the right one if it has no room.
// Its content exists only while it is open
const content = useTemplateRef('content')
const alignRight = ref(false)
watch(
  content,
  (element) => {
    const right = element?.parentElement?.getBoundingClientRect().right ?? 0
    alignRight.value = right > document.documentElement.clientWidth
  },
  { flush: 'post' },
)
</script>

<template>
  <Popover class="relative">
    <PopoverButton
      class="flex items-center rounded-md px-2.5 py-1.5 text-sm font-medium text-secondary-neutral shadow-xs ring-1 ring-gray-300 transition-colors duration-200 hover:bg-gray-200/70 focus:outline-hidden focus-visible:ring-2 focus-visible:ring-primary-500 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:ring-gray-500 dark:hover:bg-gray-600/30 dark:focus-visible:ring-primary-300 dark:focus-visible:ring-offset-primary-950"
    >
      {{ label }}
      <NeBadgeV2 v-if="count" size="xs" kind="indigo" class="ml-2">{{ count }}</NeBadgeV2>
      <FontAwesomeIcon :icon="faChevronDown" class="ml-2 size-3" aria-hidden="true" />
    </PopoverButton>
    <PopoverPanel
      :class="[
        'absolute z-20 mt-2.5 w-max min-w-40 rounded-md surface-card p-4 text-sm shadow-lg ring-1 ring-gray-200 focus:outline-hidden dark:ring-gray-700',
        alignRight ? 'right-0' : 'left-0',
      ]"
    >
      <div ref="content" class="space-y-3"><slot /></div>
    </PopoverPanel>
  </Popover>
</template>
