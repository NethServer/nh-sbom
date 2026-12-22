import { describe, expect, it } from 'vitest'
import { entryStatus, ghsaIds, isGitHubUrl, isOutdated, parseReport, productNames } from '../report'
import { entry, product, report } from './fixtures'

describe('entryStatus', () => {
  it.each([
    [['fixed', 'not_affected'], 'fixed'],
    [['not_affected', 'not_affected'], 'not_affected'],
    [['fixed', 'under_analysis', 'not_affected'], 'under_analysis'],
    [['under_analysis', 'fixed', 'affected'], 'affected'],
  ] as const)('is the most urgent of %j', (statuses, expected) => {
    expect(entryStatus(entry({ products: statuses.map((status) => product({ status })) }))).toBe(
      expected,
    )
  })
})

describe('isOutdated', () => {
  const generated = '2026-04-01T02:02:00Z'
  it('accepts data up to 3 days old', () => {
    expect(isOutdated(generated, new Date('2026-04-04T02:02:00Z'))).toBe(false)
  })
  it('warns after 3 days', () => {
    expect(isOutdated(generated, new Date('2026-04-04T02:02:01Z'))).toBe(true)
  })
})

describe('isGitHubUrl', () => {
  it('accepts only https://github.com/', () => {
    expect(isGitHubUrl('https://github.com/example-org/example/issues/1')).toBe(true)
    for (const url of [
      'http://github.com/x',
      'https://github.com.example.org/x',
      'https://github.com@example.org/x',
      'https://example.org/https://github.com/',
      'javascript:alert(1)//https://github.com/',
      '',
    ]) {
      expect(isGitHubUrl(url), url).toBe(false)
    }
  })
})

describe('productNames', () => {
  it('lists each product once', () => {
    const products = ['A', 'B', 'A'].map((name) => product({ name }))
    expect(productNames(entry({ products }))).toEqual(['A', 'B'])
  })
})

describe('ghsaIds', () => {
  it('finds the advisory IDs that are not the ID of the entry', () => {
    expect(ghsaIds(entry())).toEqual([])
    expect(ghsaIds(entry({ id: 'CVE-2026-00001' }))).toEqual(['GHSA-aaaa-bbbb-cccc'])
  })
})

describe('parseReport', () => {
  it('returns a valid report', () => {
    expect(parseReport(report())).toEqual(report())
  })
  it('refuses other data', () => {
    for (const data of [
      null,
      [],
      {},
      { ...report(), schema_version: 2 },
      { ...report(), generated_at: 'yesterday' },
      { ...report(), entries: {} },
    ]) {
      expect(() => parseReport(data)).toThrow()
    }
  })
  it('shows unknown values as not set and under analysis', () => {
    const odd = entry({
      severity: 'huge' as never,
      products: [product({ status: 'maybe' as never })],
    })
    const parsed = parseReport(report([odd])).entries[0]!
    expect(parsed.severity).toBe('not_set')
    expect(parsed.products[0]!.status).toBe('under_analysis')
  })
})
