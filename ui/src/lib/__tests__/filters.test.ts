import { describe, expect, it } from 'vitest'
import {
  applyFilters,
  defaultFilters,
  filtersFromQuery,
  filtersToQuery,
  isFiltered,
} from '../filters'
import type { Filters } from '../filters'
import { entry, product } from './fixtures'

const entries = [
  entry({ id: 'A', title: 'Zebra', severity: 'low', date: '2026-01-01' }),
  entry({
    id: 'B',
    title: 'apple',
    severity: 'critical',
    date: '2026-01-02',
    products: [
      product({
        name: 'NethVoice',
        component: 'example-phone',
        status: 'affected',
        fixed_versions: '',
      }),
    ],
  }),
  entry({
    id: 'CVE-2026-00001',
    cve_ids: ['CVE-2026-00001', 'CVE-2026-00002'],
    title: 'Mango',
    severity: 'not_set',
    date: '2026-01-03',
    products: [
      product({ status: 'under_analysis' }),
      product({ name: 'WebTop', status: 'not_affected' }),
    ],
  }),
  entry({ id: 'D', title: 'Banana', severity: 'high', date: '2026-01-04' }),
]
const ids = (changes: Partial<Filters>) =>
  applyFilters(entries, { ...defaultFilters(), ...changes }).map((e) => e.id)

describe('order', () => {
  it('shows open cases first by default, then the newest', () => {
    expect(ids({})).toEqual(['B', 'CVE-2026-00001', 'D', 'A'])
  })
  it.each([
    ['date', true, ['D', 'CVE-2026-00001', 'B', 'A']],
    ['date', false, ['A', 'B', 'CVE-2026-00001', 'D']],
    ['id', false, ['A', 'B', 'CVE-2026-00001', 'D']],
    ['title', false, ['B', 'D', 'CVE-2026-00001', 'A']],
    ['severity', true, ['B', 'D', 'A', 'CVE-2026-00001']],
    ['status', false, ['B', 'CVE-2026-00001', 'D', 'A']],
  ] as const)('sorts by %s, descending %s', (sortKey, sortDescending, expected) => {
    expect(ids({ sortKey, sortDescending })).toEqual(expected)
  })
  it('puts the newest first when the sorted values are equal', () => {
    const same = [entry({ id: 'A', date: '2026-01-01' }), entry({ id: 'B', date: '2026-01-02' })]
    for (const sortDescending of [true, false]) {
      const sorted = applyFilters(same, {
        ...defaultFilters(),
        sortKey: 'severity',
        sortDescending,
      })
      expect(sorted.map((e) => e.id)).toEqual(['B', 'A'])
    }
  })
  it('does not change the original list', () => {
    const before = [...entries]
    ids({})
    expect(entries).toEqual(before)
  })
})

describe('filters', () => {
  it('searches ID, other CVE and GHSA numbers, title and component, ignoring case', () => {
    expect(ids({ text: 'cve-2026-00002' })).toEqual(['CVE-2026-00001'])
    expect(ids({ text: ' APPLE ' })).toEqual(['B'])
    expect(ids({ text: 'example-phone' })).toEqual(['B'])
    expect(ids({ text: 'ghsa-aaaa' })).toHaveLength(4)
    expect(ids({ text: 'nothing' })).toEqual([])
  })
  it('filters by product, status and severity', () => {
    expect(ids({ product: ['WebTop', 'NethVoice'] })).toEqual(['B', 'CVE-2026-00001'])
    expect(ids({ status: ['fixed'] })).toEqual(['D', 'A'])
    expect(ids({ severity: ['high', 'low'] })).toEqual(['D', 'A'])
    expect(ids({ product: ['NethServer 8'], severity: ['low'] })).toEqual(['A'])
  })
})

describe('address of a filtered view', () => {
  it('is empty by default', () => {
    expect(filtersToQuery(defaultFilters())).toEqual({})
    expect(isFiltered(defaultFilters())).toBe(false)
  })
  it('gives back the same filters', () => {
    const filters: Filters = {
      text: 'a, b & c',
      product: ['NethServer 8', 'NethVoice'],
      status: ['affected'],
      severity: ['high'],
      sortKey: 'title',
      sortDescending: false,
    }
    expect(filtersFromQuery(filtersToQuery(filters))).toEqual(filters)
    expect(isFiltered(filters)).toBe(true)
  })
  it('ignores values that do not exist', () => {
    const query = {
      status: 'fixed,wrong',
      severity: 'wrong',
      sort: 'constructor',
      order: 'x',
      q: ['a', 'b'],
    }
    expect(filtersFromQuery(query)).toEqual({ ...defaultFilters(), text: 'a', status: ['fixed'] })
  })
})
