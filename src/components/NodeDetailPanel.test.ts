import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { Host, HostDetail, Mark } from '@/types/network'
import { host } from './sidebar/fixtures'

// An in-memory stand-in for the backend's devices: it records the marks it
// was asked to set, and can be told to refuse.
const backend = vi.hoisted(() => ({
  hosts: [] as Host[],
  marks: [] as Record<string, unknown>[],
  refuse: false,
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
          sightings: [],
          route: [],
          routes_through: 0,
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
