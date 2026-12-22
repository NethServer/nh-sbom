import { describe, expect, it } from 'vitest'
import en from '../en/translation.json'
import itMessages from '../it/translation.json'
import { detectLocale } from '..'

function flatten(messages: object, prefix = ''): Record<string, string> {
  return Object.fromEntries(
    Object.entries(messages).flatMap(([key, value]) =>
      typeof value === 'string'
        ? [[prefix + key, value]]
        : Object.entries(flatten(value, `${prefix}${key}.`)),
    ),
  )
}

describe('translations', () => {
  const english = flatten(en)
  const italian = flatten(itMessages)
  it('have the same keys', () => {
    expect(Object.keys(italian)).toEqual(Object.keys(english))
  })
  it('have the same parameters and links', () => {
    const marks = (text: string) => (text.match(/@?:?\{[^}]*\}/g) ?? []).sort()
    for (const key of Object.keys(english))
      expect(marks(italian[key]!), key).toEqual(marks(english[key]!))
  })
})

describe('detectLocale', () => {
  it('uses the saved language, then the one of the browser, then English', () => {
    expect(detectLocale('en', ['it-IT'])).toBe('en')
    expect(detectLocale(null, ['it-IT', 'en'])).toBe('it')
    expect(detectLocale('xx', ['fr', 'it'])).toBe('it')
    expect(detectLocale(null, ['fr'])).toBe('en')
    expect(detectLocale(null, [])).toBe('en')
  })
})
