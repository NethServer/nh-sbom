<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { faAngleRight, faArrowRight, faFileLines } from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'
import {
  NeButton,
  NeCard,
  NeEmptyState,
  NeHeading,
  NeInlineNotification,
  NeLink,
  NeTable,
  NeTableBody,
  NeTableCell,
  NeTableHead,
  NeTableHeadCell,
  NeTableRow,
  NeTabs,
} from '@nethesis/vue-components'
import InlineText from '@/components/InlineText.vue'
import PdfLink from '@/components/PdfLink.vue'
import { documents } from '@/lib/documents'
import type { SheetLocale } from '@/lib/documents'

const { id } = defineProps<{ id: string }>()
const { t, locale } = useI18n()

const document = computed(() => documents.find((item) => item.id === id))
const name = computed(() => t(document.value ? `document.${id}.name` : 'sheet.unknown'))
const isAvailable = computed(() => !!(document.value?.it.sheet || document.value?.en.sheet))

// Language of the document: the one of the page, until the visitor chooses another tab
const language = ref(locale.value as SheetLocale)
watch(locale, (newLocale) => (language.value = newLocale as SheetLocale))
const tabs = computed(() => [
  { name: 'it', label: t('documents.italian') },
  { name: 'en', label: t('documents.english') },
])
const version = computed(() => document.value?.[language.value])
const sheet = computed(() => version.value?.sheet)
</script>

<template>
  <div>
    <nav
      :aria-label="t('sheet.breadcrumb')"
      class="mb-7 flex flex-wrap items-center gap-2 text-xs text-tertiary-neutral"
    >
      <NeLink href="#/documents">{{ t('documents.title') }}</NeLink>
      <FontAwesomeIcon :icon="faAngleRight" class="size-3" aria-hidden="true" />
      <span aria-current="page">{{ name }}</span>
    </nav>

    <template v-if="!isAvailable">
      <NeHeading tag="h1" class="mb-8 text-3xl!">{{ name }}</NeHeading>
      <NeEmptyState
        :icon="faFileLines"
        :title="t(document ? 'sheet.not_available' : 'sheet.unknown')"
        :description="
          document ? t('sheet.not_available_description', { name }) : t('sheet.unknown_description')
        "
        class="bg-white dark:bg-gray-950"
      >
        <NeLink href="#/documents">
          <FontAwesomeIcon :icon="faArrowRight" class="mr-2 size-4" aria-hidden="true" />
          {{ t('sheet.go_to_documents') }}
        </NeLink>
      </NeEmptyState>
    </template>

    <div v-else class="max-w-4xl">
      <NeTabs
        :tabs="tabs"
        :selected="language"
        :sr-tabs-label="t('app.language')"
        :sr-select-tab-label="t('sheet.select_language')"
        class="mb-8"
        @select-tab="language = $event"
      />

      <template v-if="!sheet">
        <NeHeading tag="h1" class="mb-8 text-3xl!">{{ name }}</NeHeading>
        <NeEmptyState
          v-if="language === 'en'"
          :icon="faFileLines"
          :title="t('sheet.no_english')"
          :description="t('sheet.no_english_description')"
          class="bg-white dark:bg-gray-950"
        >
          <NeButton kind="primary" size="lg" @click="language = 'it'">
            {{ t('sheet.show_italian') }}
          </NeButton>
        </NeEmptyState>
        <NeEmptyState
          v-else
          :icon="faFileLines"
          :title="t('sheet.no_italian')"
          :description="t('sheet.no_italian_description')"
          class="bg-white dark:bg-gray-950"
        >
          <NeButton kind="primary" size="lg" @click="language = 'en'">
            {{ t('sheet.show_english') }}
          </NeButton>
        </NeEmptyState>
      </template>

      <template v-else>
        <div class="mb-8" :lang="language">
          <NeHeading tag="h1" class="text-3xl!">{{ sheet.title }}</NeHeading>
          <p class="mt-3 flex flex-wrap gap-x-6 gap-y-2 text-sm text-secondary-neutral">
            <span v-for="detail in sheet.meta" :key="detail"><InlineText :text="detail" /></span>
          </p>
          <p v-if="version?.pdf" class="mt-4 text-sm" :lang="locale">
            <PdfLink :href="version.pdf" :name="name" />
          </p>
        </div>
        <NeInlineNotification
          v-if="sheet.isDraft"
          kind="warning"
          :title="t('sheet.draft')"
          :description="t('sheet.draft_description')"
          class="mb-8"
        />
        <article :lang="language" class="space-y-6">
          <NeCard v-for="section in sheet.sections" :key="section.title">
            <h2 class="mb-3 text-lg font-medium text-primary-neutral">{{ section.title }}</h2>
            <div class="space-y-4 text-sm leading-6 text-secondary-neutral">
              <template v-for="(block, i) in section.blocks" :key="i">
                <p v-if="block.type === 'text'"><InlineText :text="block.text" /></p>
                <h3
                  v-else-if="block.type === 'heading'"
                  class="text-base font-medium text-primary-neutral"
                >
                  {{ block.text }}
                </h3>
                <component
                  :is="block.ordered ? 'ol' : 'ul'"
                  v-else-if="block.type === 'list'"
                  :class="['space-y-2 pl-5', block.ordered ? 'list-decimal' : 'list-disc']"
                >
                  <li v-for="(item, j) in block.items" :key="j"><InlineText :text="item" /></li>
                </component>
                <NeTable
                  v-else-if="block.type === 'table'"
                  :aria-label="section.title"
                  card-breakpoint="md"
                >
                  <NeTableHead>
                    <NeTableHeadCell v-for="title in block.head" :key="title">
                      {{ title }}
                    </NeTableHeadCell>
                  </NeTableHead>
                  <NeTableBody>
                    <NeTableRow v-for="(row, j) in block.rows" :key="j">
                      <NeTableCell
                        v-for="(text, k) in row"
                        :key="k"
                        :data-label="block.head[k]"
                        class="text-secondary-neutral"
                      >
                        <span class="min-w-0 wrap-break-word"><InlineText :text="text" /></span>
                      </NeTableCell>
                    </NeTableRow>
                  </NeTableBody>
                </NeTable>
              </template>
            </div>
          </NeCard>
        </article>
      </template>
    </div>
  </div>
</template>
