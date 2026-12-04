import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { FindingRow } from '@/types/network'
import { finding, findingDetail } from './fixtures'

// A stand-in for the backend: it hands out the detail of the findings it
// was given, counts what it was asked, and can be told to refuse.
const backend = vi.hoisted(() => ({
  findings: [] as FindingRow[],
  asked: [] as number[],
  refuse: false,
}))

vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    if (command !== 'get_finding_detail') throw new Error(`unexpected command ${command}`)
    backend.asked.push(args.id as number)
    if (backend.refuse) throw 'database error: disk I/O error'
    return findingDetail(backend.findings.find((row) => row.id === args.id)!, {
      output: `output of ${args.id as number}`,
    })
  },
}))

import ScanFindings from './ScanFindings.vue'

describe('what a vulnerability scan found, in a device’s panel', () => {
  let wrapper: VueWrapper

  function open(findings: FindingRow[]) {
    backend.findings = findings
    wrapper = mount(ScanFindings, { props: { findings }, attachTo: document.body })
  }

  const rows = () => wrapper.findAll('[data-test="finding"]')
  const names = () => rows().map((row) => row.find('button').text())
  const fold = (key: string) => wrapper.find(`[data-test="fold-${key}"]`)

  beforeEach(() => {
    setActivePinia(createPinia())
    backend.asked = []
    backend.refuse = false
  })

  afterEach(() => wrapper.unmount())

  // As the backend lists them: most severe first.
  const mixed = [
    finding(1, { severity: 4, name: 'Firmware RCE', exploit: true, cvss: 9.8, port: 102 }),
    finding(2, { severity: 3, name: 'Default Credentials' }),
    finding(3, { severity: 3, kind: 'compliance', name: 'Password length', result: 'FAILED' }),
    finding(4, { severity: 2, name: 'Self-Signed Certificate', cves: ['CVE-2000-0001'] }),
    finding(5, { severity: 0, name: 'Scan Information', port: 0 }),
    finding(6, { severity: 0, name: 'SYN scanner' }),
    finding(7, { severity: 0, kind: 'compliance', name: 'Guest account', result: 'PASSED' }),
    finding(8, { severity: 4, name: 'From A Hidden File', display: 'hidden' }),
  ]

  it('counts by severity at a glance and lists the weaknesses, most severe first', () => {
    open(mixed)
    expect(
      wrapper
        .get('[data-test="counts"]')
        .findAll('span')
        .map((chip) => chip.text()),
    ).toEqual(['1 Critical', '1 High', '1 Medium', '2 Info'])
    // The critical and the high ones carry the two colours kept for findings.
    const chips = wrapper.get('[data-test="counts"]').findAll('span')
    expect(chips[0].classes()).toContain('bg-alert')
    expect(chips[1].classes()).toContain('bg-warn')
    expect(chips[2].classes()).not.toContain('bg-warn')

    expect(rows().length).toBe(3)
    expect(names()[0]).toContain('Critical')
    expect(names()[0]).toContain('Firmware RCE')
    // The port, then the scanner's name for the service, as two words.
    expect(names()[0]).toContain('102/tcp www')
    expect(names()[0]).toContain('CVSS 9.8')
    expect(names()[0]).toContain('exploit available')
    expect(names()[1]).toContain('Default Credentials')
    expect(names()[2]).toContain('CVE-2000-0001')
    // What hidden files say is not in the count the section is headed with.
    expect(wrapper.text()).toContain('Scan findings (7)')
  })

  it('folds informational items, an audit’s checks and hidden files’ findings away', async () => {
    open(mixed)
    expect(wrapper.text()).not.toContain('Scan Information')
    expect(wrapper.text()).not.toContain('Password length')
    expect(wrapper.text()).not.toContain('From A Hidden File')
    expect(fold('informational').text()).toContain('Informational (2)')
    expect(fold('compliance').text()).toContain('Compliance checks (2)')
    expect(fold('compliance').text()).toContain('1 failed · 1 passed')
    expect(fold('hidden').text()).toContain('From hidden files (1)')

    await fold('informational').get('button').trigger('click')
    expect(fold('informational').findAll('[data-test="finding"]').length).toBe(2)
    expect(fold('informational').get('button').attributes('aria-expanded')).toBe('true')
    await fold('compliance').get('button').trigger('click')
    const checks = fold('compliance').findAll('[data-test="finding"]')
    expect(checks.map((row) => row.find('button').text())).toEqual([
      expect.stringContaining('FAILED'),
      expect.stringContaining('PASSED'),
    ])
    await fold('informational').get('button').trigger('click')
    expect(fold('informational').findAll('[data-test="finding"]').length).toBe(0)
  })

  it('fetches a finding’s texts when it is opened, and only once', async () => {
    open(mixed)
    expect(backend.asked).toEqual([])
    const first = rows()[0]
    await first.get('button').trigger('click')
    expect(first.get('[data-test="detail"]').text()).toContain('Loading')
    await flushPromises()
    expect(backend.asked).toEqual([1])
    const detail = first.get('[data-test="detail"]').text()
    expect(detail).toContain('Synopsis of finding 1.')
    expect(detail).toContain('Description of finding 1.')
    expect(detail).toContain('Solution to finding 1.')
    expect(detail).toContain('output of 1')
    expect(detail).toContain('station.nessus')

    // Closed and opened again, and after the panel was handed the same
    // list anew (a live capture refreshes it every second): nothing is
    // asked for twice.
    await first.get('button').trigger('click')
    expect(first.find('[data-test="detail"]').exists()).toBe(false)
    await first.get('button').trigger('click')
    await wrapper.setProps({ findings: mixed.map((row) => ({ ...row })) })
    await flushPromises()
    expect(first.get('[data-test="detail"]').text()).toContain('output of 1')
    expect(backend.asked).toEqual([1])

    await rows()[1].get('button').trigger('click')
    await flushPromises()
    expect(backend.asked).toEqual([1, 2])
  })

  it('says so when a finding cannot be fetched, and can be asked again', async () => {
    open(mixed)
    backend.refuse = true
    const first = rows()[0]
    await first.get('button').trigger('click')
    await flushPromises()
    const alert = first.get('[role="alert"]')
    expect(alert.text()).toContain('Couldn’t load this finding')
    expect(alert.text()).toContain('disk I/O error')
    expect(first.text()).not.toContain('Synopsis of finding 1.')

    backend.refuse = false
    await alert.get('button').trigger('click')
    await flushPromises()
    expect(first.find('[role="alert"]').exists()).toBe(false)
    expect(first.get('[data-test="detail"]').text()).toContain('Synopsis of finding 1.')
    expect(backend.asked).toEqual([1, 1])
  })

  it('puts a long list on the page a part at a time', async () => {
    const many = Array.from({ length: 130 }, (_, index) =>
      finding(index + 1, { severity: 2, name: `Weakness ${index + 1}` }),
    )
    open(many)
    expect(rows().length).toBe(25)
    const more = () => wrapper.get('[data-test="more"]')
    expect(more().text()).toBe('Show 25 more (105 not shown)')
    await more().trigger('click')
    expect(rows().length).toBe(50)
    for (let page = 0; page < 3; page++) await more().trigger('click')
    expect(rows().length).toBe(125)
    expect(more().text()).toBe('Show 5 more (5 not shown)')
    await more().trigger('click')
    expect(rows().length).toBe(130)
    expect(wrapper.find('[data-test="more"]').exists()).toBe(false)
  })
})
