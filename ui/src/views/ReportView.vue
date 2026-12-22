<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { NeCard, NeHeading, NeInlineNotification, NeLink } from '@nethesis/vue-components'
import ExternalLink from '@/components/ExternalLink.vue'

const { t } = useI18n()
const EMAIL = 'sviluppo@nethesis.it'
const include = ['include_product', 'include_problem', 'include_steps', 'include_contact']
const next = ['next_evaluate', 'next_fix', 'next_update', 'next_publish']
const body = 'text-secondary-neutral text-sm'
</script>

<template>
  <div>
    <NeHeading tag="h1" class="text-3xl!">{{ t('report.title') }}</NeHeading>
    <p class="mt-2 mb-8 max-w-2xl text-tertiary-neutral">{{ t('report.description') }}</p>
    <NeInlineNotification
      kind="warning"
      :title="t('report.keep_private')"
      :description="t('report.keep_private_description')"
      class="mb-6"
    />

    <div class="grid gap-6 xl:grid-cols-3">
      <NeCard>
        <template #title>
          <h2 class="text-base font-medium">{{ t('report.email') }}</h2>
        </template>
        <div :class="body" class="space-y-3">
          <p>{{ t('report.email_description') }}</p>
          <NeLink :href="`mailto:${EMAIL}`">{{ EMAIL }}</NeLink>
        </div>
      </NeCard>
      <NeCard>
        <template #title>
          <h2 class="text-base font-medium">{{ t('report.github') }}</h2>
        </template>
        <div :class="body" class="space-y-3">
          <p>{{ t('report.github_description') }}</p>
          <ExternalLink href="https://github.com/NethServer/dev/security/advisories/new">
            {{ t('report.open_github_dev') }}
          </ExternalLink>
          <ExternalLink href="https://github.com/NethServer/nethsecurity/security/advisories/new">
            {{ t('report.open_github_nethsecurity') }}
          </ExternalLink>
        </div>
      </NeCard>
      <NeCard>
        <template #title>
          <h2 class="text-base font-medium">{{ t('report.tickets') }}</h2>
        </template>
        <p :class="body">{{ t('report.tickets_description') }}</p>
      </NeCard>
    </div>

    <NeInlineNotification
      kind="info"
      :title="t('report.office_hours')"
      :description="t('report.office_hours_description')"
      class="mt-6"
    />

    <div class="mt-8 grid gap-6 xl:grid-cols-2">
      <NeCard>
        <template #title>
          <h2 class="text-base font-medium">{{ t('report.what_to_include') }}</h2>
        </template>
        <ul :class="body" class="list-disc space-y-1 pl-5">
          <li v-for="key in include" :key="key">{{ t(`report.${key}`) }}</li>
        </ul>
      </NeCard>
      <NeCard>
        <template #title>
          <h2 class="text-base font-medium">{{ t('report.what_happens_next') }}</h2>
        </template>
        <ol :class="body" class="list-decimal space-y-1 pl-5">
          <li v-for="key in next" :key="key">{{ t(`report.${key}`) }}</li>
        </ol>
      </NeCard>
    </div>
  </div>
</template>
