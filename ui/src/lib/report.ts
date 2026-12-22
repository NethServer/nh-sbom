//  Copyright (C) 2026 Nethesis S.r.l.
//  SPDX-License-Identifier: GPL-3.0-or-later

/** The list of vulnerabilities, written every night by scripts/cve-report.py. */

// From the most to the least urgent
export const STATUSES = ['affected', 'under_analysis', 'fixed', 'not_affected'] as const
// From the least to the most serious
export const SEVERITIES = ['not_set', 'low', 'medium', 'high', 'critical'] as const
export const MAX_AGE_DAYS = 3

export type Status = (typeof STATUSES)[number]
export type Severity = (typeof SEVERITIES)[number]

export interface Product {
  name: string
  applies_to: string
  component: string
  status: Status
  affected_versions: string
  fixed_versions: string
  reason: string
}

export interface Link {
  type: 'advisory' | 'issue' | 'upstream'
  url: string
}

export interface Entry {
  id: string
  cve_ids: string[]
  title: string
  severity: Severity
  cvss_score: number | null
  date: string
  products: Product[]
  action: string
  links: Link[]
}

export interface Report {
  schema_version: 1
  generated_at: string
  entries: Entry[]
}

/** Checks the downloaded data. Throws if they are not a report. */
export function parseReport(data: unknown): Report {
  const report = data as Report | null
  if (
    report?.schema_version !== 1 ||
    Number.isNaN(Date.parse(report.generated_at)) ||
    !Array.isArray(report.entries)
  ) {
    throw new Error('Unexpected data format')
  }
  return {
    ...report,
    entries: report.entries.map((entry) => ({
      ...entry,
      severity: SEVERITIES.includes(entry.severity) ? entry.severity : 'not_set',
      products: entry.products.map((product) => ({
        ...product,
        status: STATUSES.includes(product.status) ? product.status : 'under_analysis',
      })),
    })),
  }
}

export async function fetchReport(): Promise<Report> {
  const response = await fetch(`${import.meta.env.BASE_URL}data/cves.json`, { cache: 'no-cache' })
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return parseReport(await response.json())
}

/** Most urgent status among the products. */
export function entryStatus(entry: Entry): Status {
  return (
    STATUSES.find((status) => entry.products.some((product) => product.status === status)) ??
    'under_analysis'
  )
}

export function productNames(entry: Entry): string[] {
  return [...new Set(entry.products.map((product) => product.name))]
}

/** GitHub advisory IDs of an entry that is listed with its CVE number. */
export function ghsaIds(entry: Entry): string[] {
  return entry.links
    .filter((link) => link.type === 'advisory')
    .map((link) => link.url.split('/').pop() ?? '')
    .filter((id) => id && id !== entry.id)
}

export function isGitHubUrl(url: string): boolean {
  return url.startsWith('https://github.com/')
}

export function isOutdated(generatedAt: string, now = new Date()): boolean {
  return now.getTime() - Date.parse(generatedAt) > MAX_AGE_DAYS * 24 * 60 * 60 * 1000
}
