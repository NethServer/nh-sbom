import type { Entry, Product, Report } from '../report'

// Made-up data only

export function product(changes: Partial<Product> = {}): Product {
  return {
    name: 'NethServer 8',
    applies_to: '',
    component: 'example-core',
    status: 'fixed',
    affected_versions: '<= 1.0.0',
    fixed_versions: '1.0.1',
    reason: '',
    ...changes,
  }
}

export function entry(changes: Partial<Entry> = {}): Entry {
  return {
    id: 'GHSA-aaaa-bbbb-cccc',
    cve_ids: [],
    title: 'Example flaw',
    severity: 'medium',
    cvss_score: 5.3,
    date: '2026-03-04',
    products: [product()],
    action: '',
    links: [
      {
        type: 'advisory',
        url: 'https://github.com/example-org/example/security/advisories/GHSA-aaaa-bbbb-cccc',
      },
    ],
    ...changes,
  }
}

export function report(
  entries: Entry[] = [entry()],
  generated_at = '2026-04-01T02:02:00Z',
): Report {
  return { schema_version: 1, generated_at, entries }
}
