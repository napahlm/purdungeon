import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'
import type { Connection, Host } from '@/types/network'
import { host } from './sidebar/fixtures'

// The panel reads what the store holds. The store's own delayed save of
// where things sit is all that reaches the backend.
vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string) => {
    if (command === 'save_bubble_positions' || command === 'save_node_positions') return null
    throw new Error(`unexpected command ${command}`)
  },
}))

import { useTimelineStore } from '@/stores/timeline'
import { useTopologyStore } from '@/stores/topology'
import OutsideDetailPanel from './OutsideDetailPanel.vue'

function outside(id: number, ip: string, over: Partial<Host> = {}): Host {
  return host(id, { ip_address: ip, is_external: true, network: null, networks: [], ...over })
}

function conn(id: number, src: number, dst: number, over: Partial<Connection> = {}): Connection {
  return {
    id,
    src_host_id: src,
    dst_host_id: dst,
    src_port: 40000,
    dst_port: 443,
    protocol: 'TCP',
    app_protocol: 'tls',
    vlan_id: null,
    packet_count: 10,
    byte_count: 1000,
    first_seen: 0,
    last_seen: 10,
    display: 'shown',
    ...over,
  }
}

/**
 * Three devices behind a router, and four outside addresses: two reached
 * through the router, one whose way out is not known, and one that nothing
 * was seen talking to.
 */
function session(): { hosts: Host[]; connections: Connection[] } {
  return {
    hosts: [
      host(1, { role: 'network-gear', gateway_to: ['external'] }),
      host(2),
      host(3),
      host(4),
      outside(10, '8.8.8.8', { hostname: 'dns.google', via: 1 }),
      outside(11, '1.1.1.1', { via: 1 }),
      outside(12, '9.9.9.9'),
      outside(13, '203.0.113.7'),
    ],
    connections: [
      conn(1, 2, 10, { byte_count: 500 }),
      conn(2, 3, 10, { byte_count: 2500, first_seen: 50, last_seen: 60 }),
      conn(3, 2, 11, { byte_count: 9000 }),
      conn(4, 4, 12, { byte_count: 100 }),
      conn(5, 4, 2),
    ],
  }
}

/** What an element says, piece by piece: a space wherever one piece of
 *  text ends and the next begins, as the eye reads a row of columns. */
function words(element: Element): string {
  const pieces: string[] = []
  const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT)
  while (walker.nextNode()) {
    const piece = walker.currentNode.textContent?.replace(/\s+/g, ' ').trim()
    if (piece) pieces.push(piece)
  }
  return pieces.join(' ')
}

describe("the Outside node's panel", () => {
  let wrapper: VueWrapper

  async function open(what: 'all' | number = 'all') {
    const topology = useTopologyStore()
    const { hosts, connections } = session()
    topology.buildGraph(hosts, connections, [])
    topology.selectOutside(what)
    wrapper = mount(OutsideDetailPanel, { attachTo: document.body })
    await nextTick()
    return topology
  }

  const section = (label: string) =>
    wrapper.findAll('div.px-4').find((el) => el.text().startsWith(label))!
  const rows = (label: string) =>
    section(label)
      .findAll('button')
      .map((el) => words(el.element))
  const button = (text: string) => wrapper.findAll('button').find((el) => el.text().includes(text))!

  beforeEach(() => setActivePinia(createPinia()))
  afterEach(() => wrapper.unmount())

  it('says how much is outside, which devices lead there, and lists the addresses by traffic', async () => {
    await open()
    const text = words(wrapper.element)
    expect(text).toContain('Addresses 4')
    expect(text).toContain('Conversations 4')
    expect(text).toContain('40 packets · 11.8 KB')

    // The router, and the one device whose way out is not known.
    expect(rows('Ways out (2)')).toEqual([
      '10.0.1.1 2 addresses 11.7 KB',
      '10.0.1.4 1 address 100 B',
    ])
    // Busiest first, with its name where one is known and who talks to it,
    // busiest first; the one nothing talks to comes last.
    expect(rows('Addresses (4)')).toEqual([
      '1.1.1.1 8.8 KB with 10.0.1.2',
      '8.8.8.8 2.9 KB dns.google with 10.0.1.3, 10.0.1.2',
      '9.9.9.9 100 B with 10.0.1.4',
      '203.0.113.7 -',
    ])
    // With a way out known, the lines need no explaining.
    expect(text).not.toContain('do not say which device')
  })

  it('explains the lines when no address says which device it was reached through', async () => {
    const topology = await open()
    const { hosts, connections } = session()
    for (const address of hosts.slice(4)) address.via = null
    topology.mergeGraph(hosts, connections, [])
    await nextTick()
    expect(rows('Ways out (3)').length).toBe(3)
    expect(words(wrapper.element)).toContain('do not say which device')
  })

  it('opens an address in its own panel, and comes back to the list from there', async () => {
    const topology = await open()
    await button('8.8.8.8').trigger('click')
    // The address is not drawn, and has its panel all the same.
    expect(topology.nodesByHostId.has(10)).toBe(false)
    expect(topology.selectedNodeId).toBe(10)
    // Closing that panel lets go of the device, and the node is still selected.
    topology.selectNode(null)
    expect(topology.selectedOutside).toBe('all')
  })

  it('is about what one device carries when opened from its line', async () => {
    const topology = await open(1)
    const text = words(wrapper.element)
    expect(text).toContain('Addresses 2')
    expect(text).toContain('Conversations 3')
    expect(rows('Through')[0]).toBe('10.0.1.1 Network Gear')
    expect(rows('Addresses (2)')).toEqual([
      '1.1.1.1 8.8 KB with 10.0.1.2',
      '8.8.8.8 2.9 KB dns.google with 10.0.1.3, 10.0.1.2',
    ])

    await button('Show everything outside').trigger('click')
    expect(topology.selectedOutside).toBe('all')
    expect(rows('Addresses (4)').length).toBe(4)

    // A way out in the list narrows it down again, and its device opens
    // from there.
    await button('10.0.1.4').trigger('click')
    expect(topology.selectedOutside).toBe(4)
    await section('Through').get('button').trigger('click')
    expect(topology.selectedNodeId).toBe(4)
    expect(topology.selectedOutside).toBeNull()
  })

  it('follows the time window', async () => {
    await open()
    const timeline = useTimelineStore()
    timeline.setFullRange(0, 100)
    timeline.setFilterRange(40, 100)
    await nextTick()
    expect(words(wrapper.element)).toContain('Conversations 1')
    expect(rows('Addresses (1)')).toEqual(['8.8.8.8 2.4 KB dns.google with 10.0.1.3'])
  })

  it('shows every address on request, and closes', async () => {
    const topology = await open()
    await button('Show every address').trigger('click')
    expect(topology.collapseExternal).toBe(false)
    expect(topology.nodesByHostId.has(10)).toBe(true)
    // There is no node left for the panel to be about.
    expect(topology.selectedOutside).toBeNull()

    topology.setCollapseExternal(true)
    topology.selectOutside('all')
    await wrapper.get('button[aria-label="Close panel"]').trigger('click')
    expect(topology.selectedOutside).toBeNull()
  })
})
