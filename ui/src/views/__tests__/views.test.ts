import { flushPromises, mount } from '@vue/test-utils'
import type { VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createMemoryHistory } from 'vue-router'
import App from '@/App.vue'
import i18n, { setLocale } from '@/i18n'
import { entry, product, report } from '@/lib/__tests__/fixtures'
import type { Report } from '@/lib/report'
import { loadChoice } from '@/lib/storage'
import { createSiteRouter } from '@/router'

let app: VueWrapper | undefined

function answer(data: Report | Error, status = 200) {
  vi.stubGlobal(
    'fetch',
    vi.fn(() =>
      data instanceof Error
        ? Promise.reject(data)
        : Promise.resolve(new Response(JSON.stringify(data), { status })),
    ),
  )
}

async function open(path: string) {
  const router = createSiteRouter(createMemoryHistory())
  await router.push(path)
  app = mount(App, { global: { plugins: [i18n, router] }, attachTo: document.body })
  await flushPromises()
  return { app, router }
}

const button = (name: string) =>
  [...document.querySelectorAll<HTMLElement>('main button')].find(
    (element) => element.textContent?.trim() === name,
  )

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-04-01T12:00:00Z') })
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  )
  vi.stubGlobal('scrollTo', () => {})
  localStorage.clear()
  setLocale('en')
})
afterEach(() => {
  app?.unmount()
  document.body.innerHTML = ''
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('vulnerabilities', () => {
  it('shows the entries and the date of the update, with HTML as text', async () => {
    answer(report([entry({ title: '<img src=x onerror=alert(1)>' })]))
    const { app } = await open('/vulnerabilities')
    expect(app.text()).toContain('Updated on 1 Apr 2026')
    expect(app.text()).toContain('<img src=x onerror=alert(1)>')
    expect(document.querySelector('main img')).toBeNull()
    expect(app.text()).not.toContain('Data not up to date')
  })

  it('warns about old data', async () => {
    answer(report([entry()], '2026-03-20T02:02:00Z'))
    const { app } = await open('/vulnerabilities')
    expect(app.text()).toContain('Data not up to date')
  })

  it.each([
    ['the network fails', new Error('down'), 200],
    ['the file is missing', report(), 404],
    ['the data are not valid', { ...report(), schema_version: 9 } as never, 200],
  ])('shows an error when %s', async (_name, data, status) => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    answer(data, status)
    const { app } = await open('/vulnerabilities')
    expect(app.text()).toContain('Cannot retrieve vulnerabilities')
    expect(app.text()).not.toContain('No vulnerabilities')
  })

  it('tells an empty list from filters without results', async () => {
    answer(report([]))
    const first = await open('/vulnerabilities')
    expect(first.app.text()).toContain('No vulnerabilities yet')
    first.app.unmount()
    answer(report())
    const { app, router } = await open('/vulnerabilities?q=nothing')
    expect(app.text()).toContain('No vulnerabilities found')
    button('Reset filters')!.click()
    await flushPromises()
    expect(app.text()).toContain('Example flaw')
    expect(router.currentRoute.value.query).toEqual({})
  })

  it('keeps the search in the address', async () => {
    answer(report())
    const { app, router } = await open('/vulnerabilities')
    await app.find('main input').setValue('flaw')
    await flushPromises()
    expect(router.currentRoute.value.query).toEqual({ q: 'flaw' })
  })

  it('filters from the checkboxes and shows how many are chosen', async () => {
    answer(report([entry(), entry({ id: 'GHSA-aaaa-bbbb-dddd', severity: 'high' })]))
    const { app, router } = await open('/vulnerabilities')
    button('Severity')!.click()
    await flushPromises()
    await app.findAll('input[type=checkbox]')[1]!.setValue(true)
    expect(app.findAll('tbody tr')).toHaveLength(1)
    expect(button('Severity 1')).toBeDefined()
    await flushPromises()
    expect(router.currentRoute.value.query).toEqual({ severity: 'high' })
  })

  it('opens the details from the ID', async () => {
    answer(
      report([
        entry({
          id: 'CVE-2026-00001',
          products: [
            product({ fixed_versions: '>= 1.0.1' }),
            product({ name: 'WebTop', status: 'not_affected', reason: '<b>Not used</b>' }),
          ],
          links: [
            { type: 'issue', url: 'https://github.com/example-org/example/issues/1' },
            { type: 'upstream', url: 'https://example.org/notice' },
          ],
        }),
      ]),
    )
    const { router } = await open('/vulnerabilities')
    button('CVE-2026-00001')!.click()
    await vi.waitFor(() => expect(document.querySelector('[role=dialog]')).not.toBeNull())
    const drawer = document.querySelector('[role=dialog]')!
    expect(drawer.textContent).toContain('Update example-core to version 1.0.1 or later.')
    expect(drawer.textContent).toContain('<b>Not used</b>')
    expect(drawer.textContent).toContain('https://example.org/notice')
    expect([...drawer.querySelectorAll('a')].map((a) => a.href)).toEqual([
      'https://github.com/example-org/example/issues/1',
    ])
    expect(router.currentRoute.value.query.id).toBe('CVE-2026-00001')
  })

  it('opens the details from a shared address', async () => {
    answer(report())
    await open('/vulnerabilities?id=GHSA-aaaa-bbbb-cccc')
    await vi.waitFor(() => expect(document.querySelector('[role=dialog]')).not.toBeNull())
  })
})

describe('language', () => {
  it('changes from the switcher, with dates and titles, and is remembered', async () => {
    answer(report())
    const { app } = await open('/vulnerabilities')
    const switcher = app.findAll('header button').find((b) => b.text().includes('English'))!
    expect(switcher.text()).toContain('Language')
    await switcher.trigger('click')
    await flushPromises()
    const items = [...document.querySelectorAll<HTMLElement>('[role=menuitem]')]
    expect(items.map((item) => item.textContent?.trim())).toEqual(['English', 'Italiano'])
    items[1]!.click()
    await flushPromises()
    expect(app.find('h1').text()).toBe('Vulnerabilità')
    expect(app.text()).toContain('Aggiornato il 1 apr 2026')
    expect(app.find('td [lang=en]').text()).toBe('Example flaw')
    expect(document.documentElement.lang).toBe('it')
    expect(document.title).toBe('Vulnerabilità - Sicurezza Nethesis')
    expect(loadChoice('locale')).toBe('it')
  })
})

describe('security documents', () => {
  it('says which sheets are missing', async () => {
    const { app } = await open('/documents')
    const row = (name: string) => app.findAll('tbody tr').find((r) => r.text().includes(name))!
    expect(row('NethServer 8').text()).toContain('Details')
    expect(row('WebTop').text()).toContain('Not available yet')
    expect(row('WebTop').text()).not.toContain('Details')
    expect(app.text()).not.toContain('Download PDF')
  })

  it('offers the Italian text when there is no English translation', async () => {
    const { app } = await open('/documents/nethserver8')
    expect(app.text()).toContain('English translation not available yet')
    button('Show Italian version')!.click()
    await flushPromises()
    expect(app.text()).toContain('Scheda di Sicurezza: NethServer 8')
    expect(app.find('article').attributes('lang')).toBe('it')
    expect(app.text()).not.toContain('Download PDF')
  })

  it('shows the Italian text at once in the Italian interface', async () => {
    setLocale('it')
    const { app } = await open('/documents/nethsecurity')
    expect(app.text()).toContain('Scheda di Sicurezza: NethSecurity')
    expect(app.text()).toContain('Bozza')
  })

  it('handles missing and unknown documents', async () => {
    const first = await open('/documents/webtop')
    expect(first.app.text()).toContain('Document not available yet')
    first.app.unmount()
    const { app } = await open('/documents/wrong')
    expect(app.text()).toContain('Unknown document')
  })
})

describe('report page', () => {
  it('gives the ways to report, without placeholders', async () => {
    const { app } = await open('/report')
    const links = app.findAll('main a').map((a) => a.attributes('href'))
    expect(links).toEqual([
      'mailto:sviluppo@nethesis.it',
      'https://github.com/NethServer/dev/security/advisories/new',
      'https://github.com/NethServer/nethsecurity/security/advisories/new',
    ])
    expect(app.text()).toContain('Reports are read during office hours.')
    expect(app.text()).not.toMatch(/\[|To be defined/)
  })
})
