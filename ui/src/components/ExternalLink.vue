<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { faArrowUpRightFromSquare } from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'
import { NeLink } from '@nethesis/vue-components'

defineProps<{ href: string }>()
</script>

<template>
  <NeLink :href="href" target="_blank" rel="noopener noreferrer" class="block w-fit">
    <FontAwesomeIcon :icon="faArrowUpRightFromSquare" class="mr-2 size-4" aria-hidden="true" />
    <slot />
  </NeLink>
</template>
