<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { computed, ref, watch, watchEffect } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'
import { Dialog, DialogPanel, TransitionChild, TransitionRoot } from '@headlessui/vue'
import { faBars, faMoon, faSun, faXmark } from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'
import { NeTooltip } from '@nethesis/vue-components'
import LanguageSwitcher from '@/components/LanguageSwitcher.vue'
import SideNav from '@/components/SideNav.vue'
import { isDark, toggleTheme } from '@/lib/theme'

const { t } = useI18n()
const route = useRoute()
const isMenuOpen = ref(false)
const main = ref<HTMLElement>()

const themeLabel = computed(() => t(isDark.value ? 'app.switch_to_light' : 'app.switch_to_dark'))

watch(
  () => route.path,
  () => (isMenuOpen.value = false),
)
watchEffect(() => {
  document.title = `${t(route.meta.title ?? 'vulnerabilities.title')} - ${t('app.name')}`
})
</script>

<template>
  <button
    type="button"
    class="sr-only top-2 left-2 z-60 rounded-md surface-card px-3 py-2 text-sm font-medium text-primary-neutral focus-ring focus:not-sr-only focus:fixed"
    @click="main?.focus()"
  >
    {{ t('app.skip_to_content') }}
  </button>

  <TransitionRoot as="template" :show="isMenuOpen">
    <Dialog class="relative z-50 lg:hidden" :aria-label="t('app.menu')" @close="isMenuOpen = false">
      <TransitionChild
        as="template"
        enter="transition-opacity duration-300"
        enter-from="opacity-0"
        enter-to="opacity-100"
        leave="transition-opacity duration-200"
        leave-from="opacity-100"
        leave-to="opacity-0"
      >
        <div class="fixed inset-0 bg-gray-900/80" />
      </TransitionChild>
      <div class="fixed inset-0 flex">
        <TransitionChild
          as="template"
          enter="transition duration-300"
          enter-from="-translate-x-full"
          enter-to="translate-x-0"
          leave="transition duration-200"
          leave-from="translate-x-0"
          leave-to="-translate-x-full"
        >
          <DialogPanel class="relative mr-16 flex w-full max-w-xs flex-1 surface-card">
            <button
              type="button"
              class="absolute top-3 left-full ml-3 rounded-md p-2 text-white focus-ring"
              @click="isMenuOpen = false"
            >
              <span class="sr-only">{{ t('app.close') }}</span>
              <FontAwesomeIcon :icon="faXmark" class="size-6" aria-hidden="true" />
            </button>
            <SideNav />
          </DialogPanel>
        </TransitionChild>
      </div>
    </Dialog>
  </TransitionRoot>

  <div
    class="hidden border-r border-layout surface-card lg:fixed lg:inset-y-0 lg:z-40 lg:flex lg:w-72"
  >
    <SideNav />
  </div>

  <div class="lg:pl-72">
    <header
      class="sticky top-0 z-30 flex h-16 items-center gap-x-3 border-b border-layout surface-card px-4 sm:px-6 lg:px-8"
    >
      <button
        type="button"
        class="-ml-2 rounded-md p-2 text-secondary-neutral focus-ring lg:hidden"
        @click="isMenuOpen = true"
      >
        <span class="sr-only">{{ t('app.open_menu') }}</span>
        <FontAwesomeIcon :icon="faBars" class="size-6" aria-hidden="true" />
      </button>
      <span class="h-6 w-px bg-gray-200 lg:hidden dark:bg-gray-700" aria-hidden="true" />
      <span class="font-medium max-sm:text-sm lg:hidden">{{ t('app.name') }}</span>
      <span class="grow" />
      <LanguageSwitcher />
      <NeTooltip trigger-event="mouseenter focus" placement="bottom">
        <template #trigger>
          <button
            type="button"
            class="-mr-2 flex rounded-full p-2 text-secondary-neutral focus-ring hover:bg-gray-200 dark:hover:bg-gray-700"
            @click="toggleTheme"
          >
            <FontAwesomeIcon :icon="isDark ? faSun : faMoon" class="size-6" aria-hidden="true" />
            <span class="sr-only">{{ themeLabel }}</span>
          </button>
        </template>
        <template #content>{{ themeLabel }}</template>
      </NeTooltip>
    </header>
    <main ref="main" tabindex="-1" class="px-4 py-10 focus:outline-hidden sm:px-6 lg:px-8">
      <RouterView :key="route.path" />
    </main>
  </div>
</template>
