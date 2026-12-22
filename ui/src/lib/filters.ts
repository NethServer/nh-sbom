//  Copyright (C) 2026 Nethesis S.r.l.
//  SPDX-License-Identifier: GPL-3.0-or-later

/** Search, filters and order of the list, kept in the address of the page. */

import type { LocationQuery } from 'vue-router'
import { entryStatus, ghsaIds, productNames, SEVERITIES, STATUSES } from './report'
import type { Entry, Severity, Status } from './report'

// "open" is the default: open cases first, then the newest
export const SORT_KEYS = ['open', 'date', 'id', 'title', 'severity', 'status'] as const
export type SortKey = (typeof SORT_KEYS)[number]

export interface Filters {
  text: string
  product: string[]
  status: Status[]
  severity: Severity[]
  sortKey: SortKey
  sortDescending: boolean
}

export function defaultFilters(): Filters {
  return {
    text: '',
    product: [],
    status: [],
    severity: [],
    sortKey: 'open',
    sortDescending: true,
  }
}

const isOpen = (entry: Entry) => ['affected', 'under_analysis'].includes(entryStatus(entry))
const statusRank = (entry: Entry) => STATUSES.indexOf(entryStatus(entry))

const sortValue: Record<SortKey, (entry: Entry) => string | number> = {
  // The higher, the more urgent; closed cases are all equal
  open: (entry) => (isOpen(entry) ? STATUSES.length - statusRank(entry) : 0),
  date: (entry) => entry.date,
  id: (entry) => entry.id,
  title: (entry) => entry.title.toLowerCase(),
  severity: (entry) => SEVERITIES.indexOf(entry.severity),
  status: statusRank,
}

function compare(a: string | number, b: string | number): number {
  return a < b ? -1 : a > b ? 1 : 0
}

export function applyFilters(entries: Entry[], filters: Filters): Entry[] {
  const text = filters.text.trim().toLowerCase()
  const value = sortValue[filters.sortKey]
  const direction = filters.sortDescending ? -1 : 1
  return entries
    .filter(
      (entry) =>
        (!text ||
          [
            entry.id,
            ...entry.cve_ids,
            ...ghsaIds(entry),
            entry.title,
            ...entry.products.map((product) => product.component),
          ].some((field) => field.toLowerCase().includes(text))) &&
        (!filters.product.length ||
          productNames(entry).some((name) => filters.product.includes(name))) &&
        (!filters.status.length || filters.status.includes(entryStatus(entry))) &&
        (!filters.severity.length || filters.severity.includes(entry.severity)),
    )
    .sort(
      (a, b) =>
        direction * compare(value(a), value(b)) || compare(b.date, a.date) || compare(a.id, b.id),
    )
}

export function isFiltered(filters: Filters): boolean {
  return Boolean(
    filters.text || filters.product.length || filters.status.length || filters.severity.length,
  )
}

export function filtersToQuery(filters: Filters): Record<string, string> {
  const query: Record<string, string> = {}
  if (filters.text) query.q = filters.text
  for (const key of ['product', 'status', 'severity'] as const) {
    if (filters[key].length) query[key] = filters[key].join(',')
  }
  if (filters.sortKey !== 'open' || !filters.sortDescending) {
    query.sort = filters.sortKey
    query.order = filters.sortDescending ? 'desc' : 'asc'
  }
  return query
}

export function filtersFromQuery(query: LocationQuery): Filters {
  const first = (key: string) => {
    const value = query[key]
    return (Array.isArray(value) ? value[0] : value) ?? ''
  }
  const list = (key: string) => first(key).split(',').filter(Boolean)
  const sortKey = SORT_KEYS.find((key) => key === first('sort'))
  return {
    text: first('q'),
    product: list('product'),
    status: STATUSES.filter((status) => list('status').includes(status)),
    severity: SEVERITIES.filter((severity) => list('severity').includes(severity)),
    sortKey: sortKey ?? 'open',
    sortDescending: !sortKey || first('order') !== 'asc',
  }
}
