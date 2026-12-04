import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { Host, HostDetail, Mark } from '@/types/network'
import { host } from './sidebar/fixtures'
import { finding, script, service } from './device/fixtures'

// An in-memory stand-in for the backend's devices: it records the marks it
// was asked to set, and can be told to refuse.
const backend = vi.hoisted(() => ({
  hosts: [] as Host[],
  marks: [] as Record<string, unknown>[],
  refuse: false,
  // What the sources said about a device, by its id, beyond the device.
  details: {} as Record<number, Partial<HostDetail>>,
}))

// What crosses the IPC boundary is JSON.
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    switch (command) {
      case 'get_host_detail': {
        const detail: HostDetail = {
          host: copy(backend.hosts.find((device) => device.id === args.hostId)!),
          connections: [],
          total_packets: 0,
          total_bytes: 0,
          vlans: [],
          evidence: [],
          services: [],
          scripts: [],
          findings: [],
          sightings: [],
          route: [],
          routes_through: 0,
          ...copy(backend.details[args.hostId as number] ?? {}),
        }
        return detail
      }
      case 'set_host_mark':
        if (backend.refuse) throw 'database error: disk full'
        backend.marks.push(copy(args))
        for (const device of backend.hosts) {
          if ((args.hostIds as number[]).includes(device.id)) {
            device.mark = args.mark as Mark | null
            device.display = device.mark ?? 'shown'
          }
        }
        return null
      case 'get_hosts':
        return copy(backend.hosts)
      case 'get_time_range':
        return [0, 0]
      case 'get_connections':
      case 'get_networks':
      case 'get_findings':
      case 'get_route_links':
      case 'get_questions':
        return []
      // The canvas's own delayed save of where things sit.
      case 'save_bubble_positions':
      case 'save_node_positions':
        return null
      default:
        throw new Error(`unexpected command ${command}`)
    }
  },
}))

import { useAppStore } from '@/stores/app'
import { useTopologyStore } from '@/stores/topology'
import NodeDetailPanel from './NodeDetailPanel.vue'

describe('greying out and hiding a device from its panel', () => {
  let wrapper: VueWrapper

  async function open(id: number) {
    const topology = useTopologyStore()
    topology.buildGraph(copy(backend.hosts), [], [])
    topology.selectNode(id)
    wrapper = mount(NodeDetailPanel, { attachTo: document.body })
    await flushPromises()
  }

  const chip = (label: string) =>
    wrapper.findAll('button').find((button) => button.text() === label)!

  beforeEach(() => {
    setActivePinia(createPinia())
    backend.hosts = [host(1), host(2, { display: 'dimmed' })]
    backend.marks = []
    backend.refuse = false
  })

  afterEach(() => wrapper.unmount())

  it('greys a device out and shows it as usual again', async () => {
    await open(1)
    expect(chip('Grey out').attributes('aria-pressed')).toBe('false')
    await chip('Grey out').trigger('click')
    await flushPromises()
    expect(backend.marks).toEqual([{ hostIds: [1], mark: 'dimmed' }])
    expect(chip('Grey out').attributes('aria-pressed')).toBe('true')
    expect(chip('Hide').attributes('aria-pressed')).toBe('false')

    await chip('Grey out').trigger('click')
    await flushPromises()
    expect(backend.marks[1]).toEqual({ hostIds: [1], mark: null })
    expect(chip('Grey out').attributes('aria-pressed')).toBe('false')
  })

  it('hides a device and closes, leaving the sidebar where the user had it', async () => {
    await open(1)
    useAppStore().sidebarTab = 'findings'
    await chip('Hide').trigger('click')
    await flushPromises()
    expect(backend.marks).toEqual([{ hostIds: [1], mark: 'hidden' }])
    expect(useTopologyStore().selectedNodeId).toBeNull()
    expect(useAppStore().sidebarTab).toBe('findings')
  })

  it('says a device is greyed with its files instead of showing a switch that is not on', async () => {
    await open(2)
    expect(chip('Grey out').attributes('aria-pressed')).toBe('false')
    expect(chip('Hide').attributes('aria-pressed')).toBe('false')
    expect(wrapper.text()).toContain('Greyed out because the files it comes from are.')

    useAppStore().findingsCollapsed = true
    await chip('Show the files').trigger('click')
    expect(useAppStore().sidebarTab).toBe('files')
    expect(useAppStore().findingsCollapsed).toBe(false)
  })

  it('says nothing of the kind about a device the user marked, or one shown as usual', async () => {
    backend.hosts = [host(1), host(2, { mark: 'hidden', display: 'hidden' })]
    await open(2)
    expect(chip('Hide').attributes('aria-pressed')).toBe('true')
    expect(wrapper.text()).not.toContain('because the files it comes from are')
  })

  it('says what went wrong, stays open, and can be tried again', async () => {
    await open(1)
    backend.refuse = true
    await chip('Hide').trigger('click')
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toContain('disk full')
    expect(useTopologyStore().selectedNodeId).toBe(1)
    expect(chip('Hide').attributes('disabled')).toBeUndefined()

    backend.refuse = false
    await chip('Hide').trigger('click')
    await flushPromises()
    expect(backend.marks).toEqual([{ hostIds: [1], mark: 'hidden' }])
    expect(useTopologyStore().selectedNodeId).toBeNull()
  })
})

describe('what scans know about a device, in its panel', () => {
  let wrapper: VueWrapper

  const evidence = (id: number, kind: string, value: string, confidence: number) => ({
    id,
    host_id: 1,
    kind,
    value,
    source_protocol: 'nmap',
    first_seen: 0,
    last_seen: 0,
    confidence,
    count: 1,
    sources: ['station.xml'],
  })

  beforeEach(async () => {
    setActivePinia(createPinia())
    backend.hosts = [host(1, { observed: false, open_ports: 2, findings_critical: 1 })]
    backend.details = {
      1: {
        services: [
          service(102, {
            name: 'iso-tsap',
            app_protocol: 's7comm',
            product: 'Siemens S7 PLC',
            confidence: 0.9,
            scripts: [script('s7-info', '  Module: 6ES7 214-1AG40-0XB0\n  Version: 4.2.3')],
          }),
          service(443, { name: 'https', app_protocol: 'https' }),
        ],
        scripts: [script('smb-os-discovery', '  OS: Windows 10\n  Computer name: HMI-PS4')],
        findings: [
          finding(1, { severity: 4, name: 'Firmware RCE', port: 102 }),
          finding(2, { severity: 0, name: 'Scan Information', port: 0 }),
        ],
        evidence: [
          evidence(1, 'credentialed-scan', 'false', 1),
          evidence(2, 'device-type', 'specialized', 0.8),
          evidence(3, 'distance', '1 hop', 0.9),
          evidence(4, 'os', 'Siemens SIMATIC S7-1200 PLC', 0.8),
          evidence(5, 'os-guess', 'Siemens SIMATIC S7-1200 PLC', 1),
          evidence(6, 'os-guess', 'Wind River VxWorks 6.4', 0.9),
          evidence(7, 'uptime', '5.000 days (since Wed Oct 28 09:21:49 2026)', 0.5),
        ],
        sightings: [
          {
            source_id: 2,
            label: 'station.xml',
            kind: 'scan',
            tool: 'nmap',
            first_seen: 1_793_610_848,
            last_seen: 1_793_611_290,
          },
        ],
      },
    }
    const topology = useTopologyStore()
    topology.buildGraph(copy(backend.hosts), [], [])
    topology.selectNode(1)
    wrapper = mount(NodeDetailPanel, { attachTo: document.body })
    await flushPromises()
  })

  afterEach(() => {
    wrapper.unmount()
    backend.details = {}
  })

  it('puts the open ports and the findings before the evidence and the traffic', () => {
    const text = wrapper.text()
    const at = (heading: string) => {
      const index = text.indexOf(heading)
      expect(index, heading).toBeGreaterThan(-1)
      return index
    }
    const order = [
      at('Identity'),
      at('Open ports (2)'),
      at('Scan findings (2)'),
      at('Host scripts (1)'),
      at('Evidence (7)'),
      at('Conversations (0)'),
    ]
    expect(order).toEqual([...order].sort((a, b) => a - b))
  })

  it('says everything about each port, script output included', () => {
    const ports = wrapper.findAll('[data-test="port"]')
    expect(ports.length).toBe(2)
    expect(ports[0].text()).toContain('102/tcp')
    expect(ports[0].text()).toContain('s7comm (iso-tsap)')
    expect(ports[0].text()).toContain('Siemens S7 PLC')
    expect(ports[0].text()).toContain('probed · nmap · station.xml')
    expect(ports[0].text()).toContain('s7-info')
    expect(ports[1].text()).toContain('named by its port number')
  })

  it('lists the findings, the informational ones folded away', () => {
    const rows = wrapper.findAll('[data-test="finding"]')
    expect(rows.length).toBe(1)
    expect(rows[0].text()).toContain('Firmware RCE')
    expect(wrapper.get('[data-test="counts"]').text()).toContain('1 Critical')
    expect(wrapper.get('[data-test="fold-informational"]').text()).toContain('Informational (1)')
  })

  it('says with the identity what the scan made of the device as a whole', () => {
    const system = wrapper.get('[data-test="scan-os"]').text()
    expect(system).toContain('Siemens SIMATIC S7-1200 PLC · 100%')
    expect(system).toContain('Wind River VxWorks 6.4 · 90%')
    const text = wrapper.text()
    expect(text).toContain('Device typespecialized')
    expect(text).toContain('5.000 days (since Wed Oct 28 09:21:49 2026)')
    expect(text).toContain('1 hop from the scanner')
    const visit = wrapper.get('[data-test="scan-visit"]').text()
    expect(visit).toContain('by nmap, without logging in')
  })
})
