<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { faEye } from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'
import {
  NeButton,
  NeCard,
  NeHeading,
  NeInlineNotification,
  NeTable,
  NeTableBody,
  NeTableCell,
  NeTableHead,
  NeTableHeadCell,
  NeTableRow,
} from '@nethesis/vue-components'
import ExternalLink from '@/components/ExternalLink.vue'
import PdfLink from '@/components/PdfLink.vue'
import { documents, POLICY_ID } from '@/lib/documents'
import type { SecurityDocument, SheetLocale } from '@/lib/documents'

const { t } = useI18n()
const router = useRouter()

const languages: { code: SheetLocale; label: string }[] = [
  { code: 'it', label: 'documents.italian' },
  { code: 'en', label: 'documents.english' },
]
const sheets = documents.filter((document) => document.id !== POLICY_ID)
const policy = documents.find((document) => document.id === POLICY_ID)
const hasDrafts = documents.some(({ it, en }) => it.sheet?.isDraft || en.sheet?.isDraft)

// The Italian version is the official one
const official = (document?: SecurityDocument) => document?.it.sheet ?? document?.en.sheet

/** Version or date of a document. In a draft it can still be a placeholder. */
function detail(document: SecurityDocument, key: 'version' | 'date') {
  const sheet = official(document)
  if (!sheet) return '-'
  return !sheet[key] || sheet[key].startsWith('[') ? t('documents.to_be_defined') : sheet[key]
}

function open(id: string) {
  router.push(`/documents/${id}`)
}

const cell = 'xl:max-2xl:px-4!'
const textCell = [cell, 'text-secondary-neutral']
</script>

<template>
  <div>
    <NeHeading tag="h1" class="text-3xl!">{{ t('documents.title') }}</NeHeading>
    <p class="mt-2 mb-8 max-w-2xl text-tertiary-neutral">{{ t('documents.description') }}</p>
    <NeInlineNotification
      v-if="hasDrafts"
      kind="warning"
      :title="t('documents.drafts')"
      :description="t('documents.drafts_description')"
      class="mb-8"
    />

    <NeHeading tag="h2" class="mb-4 text-xl!">{{ t('documents.sheets') }}</NeHeading>
    <NeTable :aria-label="t('documents.sheets')" card-breakpoint="xl">
      <NeTableHead>
        <NeTableHeadCell :class="cell">{{ t('vulnerabilities.product') }}</NeTableHeadCell>
        <NeTableHeadCell :class="cell">{{ t('documents.version') }}</NeTableHeadCell>
        <NeTableHeadCell :class="cell">{{ t('vulnerabilities.date') }}</NeTableHeadCell>
        <NeTableHeadCell v-for="{ code, label } in languages" :key="code" :class="cell">
          {{ t(label) }}
        </NeTableHeadCell>
        <NeTableHeadCell :class="cell">
          <span class="sr-only">{{ t('vulnerabilities.actions') }}</span>
        </NeTableHeadCell>
      </NeTableHead>
      <NeTableBody>
        <NeTableRow v-for="document in sheets" :key="document.id">
          <NeTableCell :data-label="t('vulnerabilities.product')" :class="textCell">
            <span>
              {{ t(`document.${document.id}.name`) }}
              <span class="block text-tertiary-neutral">
                {{ t(`document.${document.id}.scope`) }}
              </span>
            </span>
          </NeTableCell>
          <NeTableCell :data-label="t('documents.version')" :class="textCell">
            {{ detail(document, 'version') }}
          </NeTableCell>
          <NeTableCell :data-label="t('vulnerabilities.date')" :class="textCell">
            {{ detail(document, 'date') }}
          </NeTableCell>
          <NeTableCell
            v-for="{ code, label } in languages"
            :key="code"
            :data-label="t(label)"
            :class="textCell"
          >
            <PdfLink
              v-if="document[code].pdf"
              :href="document[code].pdf"
              :name="`${t(`document.${document.id}.name`)}, ${t(label)}`"
            />
            <template v-else>
              {{ t(document[code].sheet ? 'documents.available' : 'documents.not_available') }}
            </template>
          </NeTableCell>
          <NeTableCell
            :data-label="t('vulnerabilities.actions')"
            :class="[cell, { 'max-xl:hidden!': !official(document) }]"
          >
            <div v-if="official(document)" class="-ml-2.5 flex xl:ml-0 xl:justify-end">
              <NeButton kind="tertiary" @click="open(document.id)">
                <template #prefix>
                  <FontAwesomeIcon :icon="faEye" class="size-4" aria-hidden="true" />
                </template>
                {{ t('vulnerabilities.details') }}
                <span class="sr-only">{{ t(`document.${document.id}.name`) }}</span>
              </NeButton>
            </div>
          </NeTableCell>
        </NeTableRow>
      </NeTableBody>
    </NeTable>

    <NeHeading tag="h2" class="mt-10 mb-4 text-xl!">{{ t('documents.policy') }}</NeHeading>
    <NeCard>
      <div class="max-w-3xl space-y-4 text-sm text-secondary-neutral">
        <p>{{ t('documents.policy_description') }}</p>
        <template v-if="policy && official(policy)">
          <template v-for="{ code, label } in languages" :key="code">
            <p v-if="policy[code].pdf">
              <PdfLink :href="policy[code].pdf" :name="t(label)" /> - {{ t(label) }}
            </p>
          </template>
          <NeButton kind="tertiary" class="-ml-2.5" @click="open(policy.id)">
            <template #prefix>
              <FontAwesomeIcon :icon="faEye" class="size-4" aria-hidden="true" />
            </template>
            {{ t('vulnerabilities.details') }}
            <span class="sr-only">{{ t('documents.policy') }}</span>
          </NeButton>
        </template>
        <template v-else>
          <p>{{ t('documents.policy_not_available') }}</p>
          <ExternalLink href="https://handbook.nethserver.org/security/">
            {{ t('documents.open_handbook') }}
          </ExternalLink>
        </template>
      </div>
    </NeCard>
  </div>
</template>
