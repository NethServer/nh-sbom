//  Copyright (C) 2026 Nethesis S.r.l.
//  SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Security documents of the site, built from the files in sheets/it and sheets/en.
 * A document without a file is shown as not available yet.
 */

import { parseSheet } from './markdown'
import type { Sheet } from './markdown'

export const SHEET_IDS = [
  'nethserver8',
  'nethsecurity',
  'nethvoice',
  'webtop',
  'cloud-services',
] as const
export const POLICY_ID = 'vulnerability-policy'

export type SheetLocale = 'it' | 'en'

export interface DocumentVersion {
  sheet?: Sheet
  pdf?: string
}

export interface SecurityDocument {
  id: string
  it: DocumentVersion
  en: DocumentVersion
}

export function buildDocuments(
  sources: Record<string, string>,
  pdfs: Record<string, string>,
): SecurityDocument[] {
  const find = (files: Record<string, string>, name: string) =>
    Object.entries(files).find(([path]) => path.endsWith(`/sheets/${name}`))?.[1]
  const version = (id: string, locale: SheetLocale): DocumentVersion => {
    const source = find(sources, `${locale}/${id}.md`)
    return {
      sheet: source === undefined ? undefined : parseSheet(source),
      pdf: find(pdfs, `${locale}/${id}.pdf`),
    }
  }
  return [...SHEET_IDS, POLICY_ID].map((id) => ({
    id,
    it: version(id, 'it'),
    en: version(id, 'en'),
  }))
}

// Only the names above are published: update both lists together. Vite needs a literal here.
export const documents = buildDocuments(
  import.meta.glob<string>(
    '../../../sheets/{it,en}/{nethserver8,nethsecurity,nethvoice,webtop,cloud-services,vulnerability-policy}.md',
    { query: '?raw', import: 'default', eager: true },
  ),
  import.meta.glob<string>(
    '../../../sheets/{it,en}/{nethserver8,nethsecurity,nethvoice,webtop,cloud-services,vulnerability-policy}.pdf',
    { query: '?url', import: 'default', eager: true },
  ),
)
