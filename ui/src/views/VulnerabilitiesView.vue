<!--
  Copyright (C) 2026 Nethesis S.r.l.
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<script setup lang="ts">
import { computed, onMounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import { faBug, faEye, faMagnifyingGlass } from '@fortawesome/free-solid-svg-icons'
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome'
import {
  NeButton,
  NeCard,
  NeCheckbox,
  NeEmptyState,
  NeHeading,
  NeInlineNotification,
  NePaginator,
  NeRadioSelection,
  NeTable,
  NeTableBody,
  NeTableCell,
  NeTableHead,
  NeTableHeadCell,
  NeTableRow,
  NeTextInput,
  NeTooltip,
} from '@nethesis/vue-components'
import type { SortEvent } from '@nethesis/vue-components'
import SeverityLabel from '@/components/SeverityLabel.vue'
import StatusLabel from '@/components/StatusLabel.vue'
import ToolbarMenu from '@/components/ToolbarMenu.vue'
import VulnerabilityDrawer from '@/components/VulnerabilityDrawer.vue'
import {
  applyFilters,
  defaultFilters,
  filtersFromQuery,
  filtersToQuery,
  isFiltered,
  SORT_KEYS,
} from '@/lib/filters'
import type { SortKey } from '@/lib/filters'
import { formatDate } from '@/lib/format'
import {
  entryStatus,
  fetchReport,
  isOutdated,
  MAX_AGE_DAYS,
  productNames,
  SEVERITIES,
  STATUSES,
} from '@/lib/report'
import type { Report } from '@/lib/report'
import { loadChoice, saveChoice } from '@/lib/storage'

const PATH = '/vulnerabilities'
const PAGE_SIZES = [5, 10, 25, 50, 100]

const { t, locale } = useI18n()
const route = useRoute()
const router = useRouter()

// ---- data
const report = shallowRef<Report>()
const hasError = ref(false)
onMounted(async () => {
  try {
    report.value = await fetchReport()
  } catch (error) {
    console.error('Cannot load the list of vulnerabilities:', error)
    hasError.value = true
  }
})
const isLoading = computed(() => !report.value && !hasError.value)
const entries = computed(() => report.value?.entries ?? [])
const updatedOn = computed(() =>
  report.value ? formatDate(report.value.generated_at, locale.value) : '',
)
const outdated = computed(() => !!report.value && isOutdated(report.value.generated_at))

// ---- filters and open entry, kept in the address of the page
const filters = ref(filtersFromQuery(route.query))
const openId = ref(String(route.query.id ?? ''))
const query = computed(() => ({
  ...filtersToQuery(filters.value),
  ...(openId.value ? { id: openId.value } : {}),
}))
watch(query, (newQuery) => {
  if (route.path === PATH) router.replace({ query: newQuery })
})
// The visitor went back or changed the address
watch(
  () => route.query,
  (newQuery) => {
    if (route.path !== PATH) return
    const newFilters = filtersFromQuery(newQuery)
    const asText = (value: typeof newFilters) => JSON.stringify(filtersToQuery(value))
    if (asText(newFilters) !== asText(filters.value)) filters.value = newFilters
    openId.value = String(newQuery.id ?? '')
  },
)

type FilterName = 'product' | 'status' | 'severity'
const filterNames: FilterName[] = ['product', 'status', 'severity']
const options = computed<Record<FilterName, { id: string; label: string }[]>>(() => ({
  product: [...new Set(entries.value.flatMap(productNames))]
    .sort()
    .map((name) => ({ id: name, label: name })),
  status: STATUSES.map((id) => ({ id, label: t(`status.${id}`) })),
  severity: [...SEVERITIES].reverse().map((id) => ({ id, label: t(`severity.${id}`) })),
}))
function isSelected(name: FilterName, id: string) {
  return (filters.value[name] as string[]).includes(id)
}
function select(name: FilterName, id: string, isChosen: boolean) {
  const ids = options.value[name].map((option) => option.id)
  filters.value = {
    ...filters.value,
    [name]: ids.filter((other) => (other === id ? isChosen : isSelected(name, other))),
  }
}
function resetFilters() {
  const { sortKey, sortDescending } = filters.value
  filters.value = { ...defaultFilters(), sortKey, sortDescending }
}

// ---- order
const sortLabels: Record<SortKey, string> = {
  open: 'vulnerabilities.open_first',
  date: 'vulnerabilities.date',
  id: 'vulnerabilities.id',
  title: 'vulnerabilities.vulnerability_title',
  severity: 'vulnerabilities.severity',
  status: 'vulnerabilities.status',
}
const sortOptions = computed(() => SORT_KEYS.map((id) => ({ id, label: t(sortLabels[id]) })))
const directionOptions = computed(() => [
  { id: 'asc', label: t('table.ascending') },
  { id: 'desc', label: t('table.descending') },
])
const sortDirection = computed({
  get: () => (filters.value.sortDescending ? 'desc' : 'asc'),
  set: (direction) => (filters.value.sortDescending = direction === 'desc'),
})
function sort({ key, descending }: SortEvent) {
  filters.value = { ...filters.value, sortKey: key as SortKey, sortDescending: descending }
}

// ---- rows
const savedSize = Number(loadChoice('vulnerabilitiesPageSize'))
const pageSize = ref(PAGE_SIZES.includes(savedSize) ? savedSize : 10)
const page = ref(1)
const filtered = computed(() => applyFilters(entries.value, filters.value))
const rows = computed(() =>
  filtered.value.slice((page.value - 1) * pageSize.value, page.value * pageSize.value),
)
watch([filters, pageSize], () => (page.value = 1), { deep: true })
watch(pageSize, (size) => saveChoice('vulnerabilitiesPageSize', size))

// ---- drawer: it keeps the last entry while it closes, then gives the focus back
let opener: Element | null = null
function openDetails(id: string) {
  opener = document.activeElement
  openId.value = id
}
function closeDetails() {
  openId.value = ''
  // After the closing animation, about 500 ms
  setTimeout(() => (opener as HTMLElement | null)?.focus(), 600)
}
const openEntry = computed(() => entries.value.find((entry) => entry.id === openId.value))
const shownEntry = shallowRef(openEntry.value)
watch(openEntry, (entry) => {
  if (entry) shownEntry.value = entry
})

// Seven columns next to the side menu need narrower cells, until the screen is wide
const cell = 'xl:max-2xl:px-3!'
const textCell = [cell, 'text-secondary-neutral']
</script>

<template>
  <div>
    <div class="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
      <NeHeading tag="h1" class="text-3xl!">{{ t('vulnerabilities.title') }}</NeHeading>
      <p v-if="report" class="text-sm text-tertiary-neutral">
        {{ t('vulnerabilities.updated_on', { date: updatedOn }) }}
      </p>
    </div>
    <p class="mt-2 mb-8 max-w-2xl text-tertiary-neutral">{{ t('vulnerabilities.description') }}</p>

    <NeInlineNotification
      v-if="outdated"
      kind="warning"
      :title="t('vulnerabilities.outdated_title')"
      :description="
        t('vulnerabilities.outdated_description', { date: updatedOn, days: MAX_AGE_DAYS })
      "
      class="mb-8"
    />
    <NeInlineNotification
      v-if="hasError"
      kind="error"
      :title="t('vulnerabilities.cannot_retrieve')"
      :description="t('vulnerabilities.cannot_retrieve_description')"
    />
    <NeEmptyState
      v-else-if="report && !entries.length"
      :icon="faBug"
      :title="t('vulnerabilities.none_yet')"
      :description="t('vulnerabilities.none_yet_description')"
      class="bg-white dark:bg-gray-950"
    />
    <template v-else>
      <div class="mb-6 flex flex-wrap items-center gap-4">
        <NeTextInput
          v-model="filters.text"
          is-search
          :placeholder="t('vulnerabilities.filter')"
          :aria-label="t('vulnerabilities.filter')"
          :clear-search-label="t('table.clear_search')"
          class="w-full sm:w-80"
        />
        <ToolbarMenu
          v-for="name in filterNames"
          :key="name"
          :label="t(`vulnerabilities.${name}`)"
          :count="filters[name].length"
        >
          <NeButton
            kind="tertiary"
            size="sm"
            class="-ml-2"
            :disabled="!filters[name].length"
            @click="filters[name] = []"
          >
            {{ t('table.clear_selection') }}
          </NeButton>
          <NeCheckbox
            v-for="option in options[name]"
            :key="option.id"
            :label="option.label"
            :model-value="isSelected(name, option.id)"
            @update:model-value="select(name, option.id, $event)"
          />
        </ToolbarMenu>
        <ToolbarMenu :label="t('table.sort')">
          <NeRadioSelection
            v-model="filters.sortKey"
            :label="t('table.sort_by')"
            :options="sortOptions"
          />
          <NeRadioSelection
            v-model="sortDirection"
            :label="t('table.sort_direction')"
            :options="directionOptions"
          />
        </ToolbarMenu>
        <NeButton kind="tertiary" :disabled="!isFiltered(filters)" @click="resetFilters">
          {{ t('vulnerabilities.reset_filters') }}
        </NeButton>
      </div>

      <NeEmptyState
        v-if="report && !filtered.length"
        :icon="faMagnifyingGlass"
        :title="t('vulnerabilities.none_found')"
        :description="t('vulnerabilities.none_found_description')"
        class="bg-white dark:bg-gray-950"
      >
        <NeButton kind="tertiary" size="lg" @click="resetFilters">
          {{ t('vulnerabilities.reset_filters') }}
        </NeButton>
      </NeEmptyState>
      <NeTable
        v-else
        :aria-label="t('vulnerabilities.title')"
        card-breakpoint="xl"
        :loading="isLoading"
        :skeleton-rows="10"
        :skeleton-columns="7"
        :sort-key="filters.sortKey"
        :sort-descending="filters.sortDescending"
      >
        <NeTableHead>
          <NeTableHeadCell sortable column-key="id" :class="cell" @sort="sort">
            {{ t('vulnerabilities.id') }}
          </NeTableHeadCell>
          <NeTableHeadCell sortable column-key="title" :class="cell" @sort="sort">
            {{ t('vulnerabilities.vulnerability_title') }}
          </NeTableHeadCell>
          <NeTableHeadCell :class="cell">{{ t('vulnerabilities.products') }}</NeTableHeadCell>
          <NeTableHeadCell sortable column-key="severity" :class="cell" @sort="sort">
            {{ t('vulnerabilities.severity') }}
          </NeTableHeadCell>
          <NeTableHeadCell sortable column-key="status" :class="cell" @sort="sort">
            {{ t('vulnerabilities.status') }}
          </NeTableHeadCell>
          <NeTableHeadCell sortable column-key="date" :class="cell" @sort="sort">
            {{ t('vulnerabilities.date') }}
          </NeTableHeadCell>
          <NeTableHeadCell :class="cell">
            <span class="sr-only">{{ t('vulnerabilities.actions') }}</span>
          </NeTableHeadCell>
        </NeTableHead>
        <NeTableBody>
          <NeTableRow v-for="entry in rows" :key="entry.id">
            <NeTableCell :data-label="t('vulnerabilities.id')" :class="cell">
              <div class="-ml-2.5">
                <NeButton
                  kind="tertiary"
                  class="whitespace-nowrap"
                  aria-haspopup="dialog"
                  @click="openDetails(entry.id)"
                >
                  {{ entry.id }}
                </NeButton>
              </div>
            </NeTableCell>
            <NeTableCell :data-label="t('vulnerabilities.vulnerability_title')" :class="textCell">
              <span class="min-w-0 wrap-break-word" lang="en">{{ entry.title }}</span>
            </NeTableCell>
            <NeTableCell :data-label="t('vulnerabilities.products')" :class="textCell">
              <span>
                <span
                  v-for="name in productNames(entry)"
                  :key="name"
                  class="block xl:whitespace-nowrap"
                >
                  {{ name }}
                </span>
              </span>
            </NeTableCell>
            <NeTableCell :data-label="t('vulnerabilities.severity')" :class="textCell">
              <SeverityLabel :severity="entry.severity" />
            </NeTableCell>
            <NeTableCell :data-label="t('vulnerabilities.status')" :class="textCell">
              <StatusLabel :status="entryStatus(entry)" />
            </NeTableCell>
            <NeTableCell :data-label="t('vulnerabilities.date')" :class="textCell">
              <span class="whitespace-nowrap">{{ formatDate(entry.date, locale) }}</span>
            </NeTableCell>
            <NeTableCell :data-label="t('vulnerabilities.actions')" :class="cell">
              <div class="-ml-2.5 flex xl:ml-0 xl:justify-end">
                <NeButton
                  kind="tertiary"
                  class="xl:max-2xl:hidden!"
                  aria-haspopup="dialog"
                  @click="openDetails(entry.id)"
                >
                  <template #prefix>
                    <FontAwesomeIcon :icon="faEye" class="size-4" aria-hidden="true" />
                  </template>
                  {{ t('vulnerabilities.details') }}<span class="sr-only"> {{ entry.id }}</span>
                </NeButton>
                <NeTooltip trigger-event="mouseenter focus" class="hidden xl:max-2xl:block">
                  <template #trigger>
                    <NeButton
                      kind="tertiary"
                      :aria-label="t('vulnerabilities.details_of', { id: entry.id })"
                      aria-haspopup="dialog"
                      @click="openDetails(entry.id)"
                    >
                      <FontAwesomeIcon :icon="faEye" class="size-4" aria-hidden="true" />
                    </NeButton>
                  </template>
                  <template #content>
                    {{ t('vulnerabilities.details_of', { id: entry.id }) }}
                  </template>
                </NeTooltip>
              </div>
            </NeTableCell>
          </NeTableRow>
        </NeTableBody>
        <template #paginator>
          <NePaginator
            :current-page="page"
            :total-rows="filtered.length"
            :page-size="pageSize"
            :page-sizes="PAGE_SIZES"
            :previous-label="t('table.previous_page')"
            :next-label="t('table.next_page')"
            :nav-pagination-label="t('table.pagination')"
            :range-of-total-label="t('table.of')"
            :page-size-label="t('table.show')"
            @select-page="page = $event"
            @select-page-size="pageSize = $event"
          />
        </template>
      </NeTable>
    </template>
    <p class="sr-only" role="status">{{ isLoading ? t('vulnerabilities.loading') : '' }}</p>

    <NeCard class="mt-8">
      <template #title>
        <h2 class="text-base font-medium">{{ t('vulnerabilities.status_meaning') }}</h2>
      </template>
      <dl class="grid gap-x-8 gap-y-4 text-sm sm:grid-cols-2 2xl:grid-cols-4">
        <div v-for="status in STATUSES" :key="status">
          <dt class="text-primary-neutral"><StatusLabel :status="status" /></dt>
          <dd class="mt-1 text-tertiary-neutral">{{ t(`status_help.${status}`) }}</dd>
        </div>
      </dl>
    </NeCard>

    <VulnerabilityDrawer :entry="shownEntry" :is-shown="!!openEntry" @close="closeDetails" />
  </div>
</template>
