import { describe, expect, it } from 'vitest'
import { parseInline, parseSheet } from '../markdown'

const source = `# Sheet: Example

> BOZZA, not approved.

**Versione:** 0.1 · **Data:** [gg/mm/aaaa]
**Produttore:** Example

## 1. Scope

First line
goes on.

- **In:** a
- b
  goes on

### Detail

1. one
2. two

| Area | What |
|---|:---:|
| Net | a \\| b |
`

describe('parseSheet', () => {
  const sheet = parseSheet(source)
  it('reads title, draft notice and details', () => {
    expect(sheet.title).toBe('Sheet: Example')
    expect(sheet.isDraft).toBe(true)
    expect(sheet.meta).toEqual([
      '**Versione:** 0.1',
      '**Data:** [gg/mm/aaaa]',
      '**Produttore:** Example',
    ])
    expect(sheet.version).toBe('0.1')
    expect(sheet.date).toBe('[gg/mm/aaaa]')
  })
  it('reads the sections', () => {
    expect(sheet.sections).toEqual([
      {
        title: '1. Scope',
        blocks: [
          { type: 'text', text: 'First line goes on.' },
          { type: 'list', ordered: false, items: ['**In:** a', 'b goes on'] },
          { type: 'heading', text: 'Detail' },
          { type: 'list', ordered: true, items: ['one', 'two'] },
          { type: 'table', head: ['Area', 'What'], rows: [['Net', 'a | b']] },
        ],
      },
    ])
  })
  it('reads the English details', () => {
    const english = parseSheet('# X\n\n**Version:** 1.0 · **Date:** 01/02/2026\n')
    expect([english.version, english.date, english.isDraft]).toEqual(['1.0', '01/02/2026', false])
  })
})

describe('parseInline', () => {
  it('splits bold, code and placeholders', () => {
    expect(parseInline('a **b** `c` [d].')).toEqual([
      { type: 'text', text: 'a ' },
      { type: 'bold', text: 'b' },
      { type: 'text', text: ' ' },
      { type: 'code', text: 'c' },
      { type: 'text', text: ' ' },
      { type: 'placeholder', text: 'd' },
      { type: 'text', text: '.' },
    ])
  })
  it('makes links only of https addresses', () => {
    expect(parseInline('[a](https://example.org/)')).toEqual([
      { type: 'link', text: 'a', url: 'https://example.org/' },
    ])
    expect(parseInline('[a](javascript:x)')).toEqual([{ type: 'text', text: 'a' }])
  })
  it('keeps HTML as text', () => {
    expect(parseInline('<b>x</b>')).toEqual([{ type: 'text', text: '<b>x</b>' }])
  })
})
