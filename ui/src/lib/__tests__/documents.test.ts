import { describe, expect, it } from 'vitest'
import { buildDocuments, documents } from '../documents'

describe('buildDocuments', () => {
  const built = buildDocuments(
    { '../../../sheets/it/nethsecurity.md': '# A', '../../../sheets/TEMPLATE.md': '# T' },
    { '../../../sheets/it/nethsecurity.pdf': '/x.pdf' },
  )
  const find = (id: string) => built.find((d) => d.id === id)!

  it('matches sheets and PDF files by name and language', () => {
    expect(find('nethsecurity').it).toMatchObject({ sheet: { title: 'A' }, pdf: '/x.pdf' })
    expect(find('nethsecurity').en).toEqual({ sheet: undefined, pdf: undefined })
  })
  it('keeps the documents without a file', () => {
    expect(find('nethvoice').it.sheet).toBeUndefined()
  })
})

describe('documents of the repository', () => {
  it('never includes the template', () => {
    expect(JSON.stringify(documents)).not.toContain('[PRODOTTO]')
  })
  it('reads every existing sheet to the end', () => {
    for (const document of documents) {
      for (const { sheet } of [document.it, document.en]) {
        if (sheet) expect(sheet.sections, document.id).toHaveLength(8)
      }
    }
  })
})
