//  Copyright (C) 2026 Nethesis S.r.l.
//  SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Reads the Markdown of a security sheet: only what sheets/TEMPLATE.md uses. The result is data,
 * that the page shows as text: HTML in a sheet is never interpreted.
 */

export type Block =
  | { type: 'text' | 'heading'; text: string }
  | { type: 'list'; ordered: boolean; items: string[] }
  | { type: 'table'; head: string[]; rows: string[][] }

export interface Section {
  title: string
  blocks: Block[]
}

export interface Sheet {
  title: string
  isDraft: boolean
  version: string
  date: string
  meta: string[]
  sections: Section[]
}

export type Inline =
  | { type: 'text' | 'bold' | 'code' | 'placeholder'; text: string }
  | { type: 'link'; text: string; url: string }

function tableCells(line: string): string[] {
  return line
    .trim()
    .replace(/^\||(?<!\\)\|$/g, '')
    .split(/(?<!\\)\|/)
    .map((cell) => cell.trim().replaceAll('\\|', '|'))
}

export function parseSheet(source: string): Sheet {
  const sheet: Sheet = {
    title: '',
    isDraft: false,
    version: '',
    date: '',
    meta: [],
    sections: [],
  }
  let section: Section | undefined
  let block: Block | undefined

  function add(newBlock: Block) {
    block = newBlock
    section?.blocks.push(newBlock)
  }

  for (const line of source.split(/\r?\n/)) {
    const item = line.match(/^(?:[-*]|(\d+)\.)\s+(.*)/)
    if (!line.trim()) {
      block = undefined
    } else if (line.startsWith('# ')) {
      sheet.title = line.slice(2).trim()
    } else if (line.startsWith('>')) {
      if (/bozza|draft/i.test(line)) sheet.isDraft = true
    } else if (line.startsWith('## ')) {
      section = { title: line.slice(3).trim(), blocks: [] }
      sheet.sections.push(section)
      block = undefined
    } else if (!section) {
      sheet.meta.push(...line.split(' · ').map((part) => part.trim()))
    } else if (line.startsWith('### ')) {
      add({ type: 'heading', text: line.slice(4).trim() })
      block = undefined
    } else if (line.startsWith('|')) {
      const cells = tableCells(line)
      if (block?.type !== 'table') add({ type: 'table', head: cells, rows: [] })
      else if (!cells.every((cell) => /^:?-+:?$/.test(cell))) block.rows.push(cells)
    } else if (item) {
      const ordered = item[1] !== undefined
      const text = item[2] ?? ''
      if (block?.type === 'list' && block.ordered === ordered) block.items.push(text)
      else add({ type: 'list', ordered, items: [text] })
    } else if (block?.type === 'list') {
      block.items.push(`${block.items.pop()} ${line.trim()}`)
    } else if (block?.type === 'text') {
      block.text += ` ${line.trim()}`
    } else {
      add({ type: 'text', text: line.trim() })
    }
  }

  const detail = (names: string) =>
    sheet.meta
      .map((text) => text.match(new RegExp(`^\\*\\*(?:${names}):\\*\\*\\s*(.*)`))?.[1])
      .find(Boolean) ?? ''
  sheet.version = detail('Versione|Version')
  sheet.date = detail('Data|Date')
  return sheet
}

export function parseInline(text: string): Inline[] {
  return text
    .split(/(\*\*.+?\*\*|`[^`]+`|\[[^\]]+\]\([^)]*\)|\[[^\]]+\])/)
    .filter(Boolean)
    .map((part): Inline => {
      const link = part.match(/^\[([^\]]+)\]\(([^)]*)\)$/)
      if (link) {
        const [, label = '', url = ''] = link
        return url.startsWith('https://')
          ? { type: 'link', text: label, url }
          : { type: 'text', text: label }
      }
      if (/^\*\*.+\*\*$/.test(part)) return { type: 'bold', text: part.slice(2, -2) }
      if (/^`.+`$/.test(part)) return { type: 'code', text: part.slice(1, -1) }
      if (/^\[.+\]$/.test(part)) return { type: 'placeholder', text: part.slice(1, -1) }
      return { type: 'text', text: part }
    })
}
