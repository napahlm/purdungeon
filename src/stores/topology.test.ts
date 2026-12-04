import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { Connection, Host, NetworkInfo } from '@/types/network'
import { TUNING } from '@/canvas/bubbles/tuning'

// The store reads and writes positions through `invoke`; a small in-memory
// project answers here and keeps what it was told.
const backend = vi.hoisted(() => ({
  bubbles: new Map<string, [number, number]>(),
  nodes: { network: new Map<number, [number, number]>(), purdue: new Map() } as Record<
    string,
    Map<number, [number, number]>
  >,
  calls: [] as string[],
}))

vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    backend.calls.push(command)
    const layout = args.layout as string
    switch (command) {
      case 'get_bubble_positions':
        return [...backend.bubbles].map(([key, [x, y]]) => [key, x, y])
      case 'save_bubble_positions':
        for (const [key, x, y] of args.positions as [string, number, number][]) {
          backend.bubbles.set(key, [x, y])
        }
        return null
      case 'get_node_positions':
        return [...backend.nodes[layout]].map(([id, [x, y]]) => [id, x, y])
      case 'save_node_positions':
        for (const [id, x, y] of args.positions as [number, number, number][]) {
          backend.nodes[layout].set(id, [x, y])
        }
        return null
      case 'save_node_position':
        backend.nodes[layout].set(args.hostId as number, [args.x as number, args.y as number])
        return null
      default:
        throw new Error(`unexpected command ${command}`)
    }
  },
}))

import { useTopologyStore, outsideKey, pairKey } from './topology'
import { useTimelineStore } from './timeline'
import { useTauri } from '@/composables/useTauri'
import { PROJECT } from '@/components/sidebar/fixtures'

function host(id: number, ip: string | null, extra: Partial<Host> = {}): Host {
  const network = ip ? `${ip.split('.').slice(0, 3).join('.')}.0/24` : null
  return {
    id,
    mac_address: `00:00:00:00:00:${id.toString(16).padStart(2, '0')}`,
    ip_address: ip,
    hostname: null,
    vendor: null,
    role: 'unknown',
    role_confidence: 0,
    role_evidence: null,
    purdue_level: 2,
    role_override: null,
    level_override: null,
    protocols: '',
    link_protocols: '',
    is_external: false,
    first_seen: 0,
    last_seen: 0,
    services: '',
    observed: true,
    addresses: [],
    network,
    networks: network ? [network] : [],
    gateway_to: [],
    via: null,
    mark: null,
    display: 'shown',
    open_ports: 0,
    open_ports_display: 'shown',
    findings_critical: 0,
    findings_high: 0,
    findings_display: 'shown',
    ...extra,
  }
}

function conn(id: number, src: number, dst: number, extra: Partial<Connection> = {}): Connection {
  return {
    id,
    src_host_id: src,
    dst_host_id: dst,
    src_port: 40000,
    dst_port: 502,
    protocol: 'TCP',
    app_protocol: 'modbus',
    vlan_id: null,
    packet_count: 10,
    byte_count: 1000,
    first_seen: 0,
    last_seen: 10,
    display: 'shown',
    ...extra,
  }
}

const NETWORKS: NetworkInfo[] = [
  { cidr: '10.0.1.0/24', name: 'Control', also: [], color: null, origin: 'declared', devices: 4 },
  { cidr: '10.0.2.0/24', name: null, also: [], color: null, origin: 'inferred', devices: 3 },
]

/**
 * A small site: three controllers and a router in one network, two
 * workstations in the next with the router's other address, one host
 * outside, one device without an address, and broadcast noise.
 */
function site(): { hosts: Host[]; connections: Connection[] } {
  const hosts = [
    host(1, '10.0.1.10', { role: 'plc' }),
    host(2, '10.0.1.11', { role: 'plc' }),
    host(3, '10.0.1.12', { role: 'plc' }),
    host(4, '10.0.1.1', {
      role: 'network-gear',
      networks: ['10.0.1.0/24', '10.0.2.0/24'],
      gateway_to: ['external', '172.16.9.0/24'],
    }),
    host(5, '10.0.2.20', { role: 'hmi' }),
    host(6, '10.0.2.21'),
    host(7, '8.8.8.8', { is_external: true, network: null, networks: [] }),
    host(8, null),
    host(9, '10.0.1.255', { role: 'broadcast' }),
  ]
  const connections = [conn(1, 5, 1), conn(2, 5, 2), conn(3, 5, 3), conn(4, 6, 7), conn(5, 1, 9)]
  return { hosts, connections }
}

/** What crosses the IPC boundary is fresh objects every time. */
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

/** The small site with every outside address drawn as a device, in the
 *  External bubble: the picture before the outside was folded into one node,
 *  and the one most of these tests are about. */
function open() {
  const store = useTopologyStore()
  store.collapseExternal = false
  const { hosts, connections } = site()
  store.buildGraph(hosts, connections, NETWORKS)
  return store
}

/**
 * A site that talks to the outside: the small site, with a second outside
 * address and more said to both. `via` is the device the outside addresses
 * were reached through, as far as the capture knows.
 */
function talkative(via: number | null = null): { hosts: Host[]; connections: Connection[] } {
  const { hosts, connections } = site()
  hosts[6] = { ...hosts[6], via }
  hosts.push(host(10, '1.1.1.1', { is_external: true, network: null, networks: [], via }))
  connections.push(
    conn(6, 5, 7, {
      app_protocol: 'tls',
      dst_port: 443,
      byte_count: 4000,
      first_seen: 20,
      last_seen: 30,
    }),
    conn(7, 5, 10, {
      app_protocol: 'dns',
      dst_port: 53,
      byte_count: 200,
      first_seen: 40,
      last_seen: 50,
    }),
    conn(8, 10, 1, { byte_count: 9000, first_seen: 60, last_seen: 70 }),
  )
  return { hosts, connections }
}

/** Open a session as a project does by default: the outside as one node. */
function openFolded(session = talkative()) {
  const store = useTopologyStore()
  store.buildGraph(session.hosts, session.connections, NETWORKS)
  return store
}

function outsideLink(store: ReturnType<typeof useTopologyStore>, carrierId: number) {
  const link = store.outsideLinks.find((l) => l.key === outsideKey(carrierId))
  if (!link) throw new Error(`no line to the outside from ${carrierId}`)
  return link
}

function bubbleOf(store: ReturnType<typeof useTopologyStore>, key: string) {
  const bubble = store.bubbles.find((b) => b.key === key)
  if (!bubble) throw new Error(`no bubble ${key}`)
  return bubble
}

function nodeOf(store: ReturnType<typeof useTopologyStore>, id: number) {
  const node = store.nodesByHostId.get(id)
  if (!node) throw new Error(`no node ${id}`)
  return node
}

beforeEach(() => {
  setActivePinia(createPinia())
  vi.useFakeTimers()
  backend.bubbles.clear()
  backend.nodes.network.clear()
  backend.nodes.purdue.clear()
  backend.calls = []
})

afterEach(() => {
  vi.useRealTimers()
})

describe('the network view', () => {
  it('draws one bubble per network, outside hosts and addressless devices apart', () => {
    const store = open()
    expect(store.bubbles.map((b) => [b.key, b.title])).toEqual([
      ['external', 'External'],
      ['net:10.0.1.0/24', 'Control · 10.0.1.0/24'],
      ['net:10.0.2.0/24', '10.0.2.0/24'],
      ['no-address', 'No address'],
    ])
    expect(store.bands).toEqual([])
    // Broadcast noise stays out.
    expect(store.nodesByHostId.has(9)).toBe(false)
    // Every device is one neutral colour here.
    expect(new Set(store.nodes.map((n) => n.color)).size).toBe(1)
  })

  it('seats devices inside their bubble', () => {
    const store = open()
    const control = bubbleOf(store, 'net:10.0.1.0/24')
    for (const id of [1, 2, 3]) {
      const node = nodeOf(store, id)
      expect(node.ties).toBeNull()
      expect(Math.hypot(node.x - control.x, node.y - control.y)).toBeLessThan(
        control.r - TUNING.rimPad + TUNING.labelShift + 1,
      )
    }
    expect(store.bubbleCounts.get('net:10.0.1.0/24')).toBe(4)
    expect(store.bubbleCounts.get('net:10.0.2.0/24')).toBe(3)
  })

  it('floats a router between the networks it joins, with a leg to each', () => {
    const store = open()
    const router = nodeOf(store, 4)
    expect(router.ties).toEqual([
      { bubble: 'net:10.0.1.0/24', kind: 'member' },
      { bubble: 'net:10.0.2.0/24', kind: 'member' },
      { bubble: 'external', kind: 'gateway' },
      { bubble: 'net:172.16.9.0/24', kind: 'gateway' },
    ])
    for (const bubble of store.bubbles) {
      expect(Math.hypot(router.x - bubble.x, router.y - bubble.y)).toBeGreaterThan(bubble.r)
    }
    // Solid where it has an address, dashed where it only forwards, and
    // nothing toward a network that is not on the canvas.
    expect(store.legs.map((leg) => [leg.bubble.key, leg.kind])).toEqual([
      ['net:10.0.1.0/24', 'member'],
      ['net:10.0.2.0/24', 'member'],
      ['external', 'gateway'],
    ])
  })

  it('lists the bubbles in the legend, and hides one from there', () => {
    const store = open()
    expect(store.legend.map((g) => [g.label, g.count])).toEqual([
      ['External', 1],
      ['Control · 10.0.1.0/24', 4],
      ['10.0.2.0/24', 3],
      ['No address', 1],
    ])

    store.toggleBand('net:10.0.2.0/24')
    expect(store.shownBubbles.map((b) => b.key)).not.toContain('net:10.0.2.0/24')
    const shown = store.filteredNodes.map((n) => n.host.id)
    expect(shown).not.toContain(5)
    // The router has an address in a network still showing: it stays, and
    // loses only the leg to the one that went.
    expect(shown).toContain(4)
    expect(store.legs.map((leg) => leg.bubble.key)).toEqual(['net:10.0.1.0/24', 'external'])
    expect(store.links.some((l) => l.key === pairKey(5, 1))).toBe(false)

    store.toggleBand('net:10.0.1.0/24')
    expect(store.filteredNodes.map((n) => n.host.id)).not.toContain(4)
  })

  it('gives the same picture for the same session', () => {
    const first = open()
    const where = first.nodes.map((n) => [n.host.id, n.x, n.y])
    setActivePinia(createPinia())
    const second = open()
    expect(second.nodes.map((n) => [n.host.id, n.x, n.y])).toEqual(where)
  })
})

describe('remembering the arrangement', () => {
  it('writes a first layout once it has come to rest, bubbles and devices', async () => {
    const store = open()
    expect(backend.calls).toEqual([])
    await vi.advanceTimersByTimeAsync(1000)
    expect(backend.calls).toEqual(['save_bubble_positions', 'save_node_positions'])

    for (const bubble of store.bubbles) {
      expect(backend.bubbles.get(bubble.key)).toEqual([bubble.x, bubble.y])
    }
    // A device inside a bubble is stored as its offset from the bubble's
    // centre; one between bubbles as where it is.
    const control = bubbleOf(store, 'net:10.0.1.0/24')
    const plc = nodeOf(store, 1)
    const [dx, dy] = backend.nodes.network.get(1)!
    expect(control.x + dx).toBeCloseTo(plc.x, 9)
    expect(control.y + dy).toBeCloseTo(plc.y, 9)
    const router = nodeOf(store, 4)
    expect(backend.nodes.network.get(4)).toEqual([router.x, router.y])
  })

  it('opens a saved arrangement exactly as it was left, and writes nothing', async () => {
    const before = open()
    await vi.advanceTimersByTimeAsync(1000)
    const where = before.nodes.map((n) => [n.host.id, n.x, n.y])
    const bubbles = before.bubbles.map((b) => [b.key, b.x, b.y, b.r])
    backend.calls = []

    setActivePinia(createPinia())
    const store = useTopologyStore()
    store.collapseExternal = false
    const { hosts, connections } = site()
    store.buildGraph(
      hosts,
      connections,
      NETWORKS,
      [...backend.nodes.network].map(([id, [x, y]]) => [id, x, y]),
      [],
      [...backend.bubbles].map(([key, [x, y]]) => [key, x, y]),
    )
    expect(store.nodes.map((n) => [n.host.id, n.x, n.y])).toEqual(where)
    expect(store.bubbles.map((b) => [b.key, b.x, b.y, b.r])).toEqual(bubbles)
    // Nothing is left to move, and nothing new to write.
    expect(store.advanceLayout().moving).toBe(false)
    await vi.advanceTimersByTimeAsync(1000)
    expect(backend.calls).toEqual([])
  })

  it('keeps a dragged bubble where it is dropped and writes only what moved', async () => {
    const store = open()
    await vi.advanceTimersByTimeAsync(1000)
    backend.calls = []
    const wake = store.layoutWake
    const loose = bubbleOf(store, 'no-address')
    const device = nodeOf(store, 8)
    const offset = { x: device.x - loose.x, y: device.y - loose.y }

    const changes = store.dragBubble('no-address', loose.x + 4000, loose.y + 2500)
    expect(changes.bubbles).toContain(loose)
    expect(changes.nodes).toContain(device)
    expect(store.layoutWake).toBeGreaterThan(wake)
    const dropped = { x: loose.x, y: loose.y }
    store.dropBubble()
    store.settleLayout()
    expect({ x: loose.x, y: loose.y }).toEqual(dropped)
    expect(device.x - loose.x).toBeCloseTo(offset.x, 9)
    expect(device.y - loose.y).toBeCloseTo(offset.y, 9)

    await vi.advanceTimersByTimeAsync(1000)
    expect(backend.calls).toEqual(['save_bubble_positions'])
    expect(backend.bubbles.get('no-address')).toEqual([dropped.x, dropped.y])
  })

  it('does not let a device be dragged out of its bubble', () => {
    const store = open()
    const control = bubbleOf(store, 'net:10.0.1.0/24')
    store.moveNode(1, control.x + 9000, control.y)
    const plc = nodeOf(store, 1)
    expect(Math.hypot(plc.x - control.x, plc.y - control.y)).toBeLessThan(control.r)
    store.dropNode(1)
    store.settleLayout()
    expect(Math.hypot(plc.x - control.x, plc.y - control.y)).toBeLessThan(control.r)
    // The router goes wherever it is put.
    store.moveNode(4, control.x, control.y - control.r - 400)
    expect(nodeOf(store, 4).y).toBe(control.y - control.r - 400)
    store.dropNode(4)
  })
})

describe('folding in a newer snapshot', () => {
  it('changes nothing when the snapshot says nothing new', () => {
    const store = open()
    const { hosts, connections } = site()
    const before = {
      nodes: store.nodes,
      edges: store.edges,
      links: store.links,
      bubbles: store.bubbles,
      wake: store.layoutWake,
      version: store.layoutVersion,
    }
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    expect(store.nodes).toBe(before.nodes)
    expect(store.edges).toBe(before.edges)
    expect(store.links).toBe(before.links)
    expect(store.bubbles).toBe(before.bubbles)
    expect(store.layoutWake).toBe(before.wake)
    expect(store.layoutVersion).toBe(before.version)
  })

  it('follows traffic counters without touching the devices', () => {
    const store = open()
    const { hosts, connections } = site()
    const nodes = store.nodes
    const width = store.links.find((l) => l.key === pairKey(5, 1))!.width
    connections[0].byte_count = 5_000_000
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    expect(store.nodes).toBe(nodes)
    expect(store.links.find((l) => l.key === pairKey(5, 1))!.width).toBeGreaterThan(width)
    expect(store.advanceLayout().moving).toBe(false)
  })

  it('seats a new device in its bubble, in place, without re-fitting', () => {
    const store = open()
    const { hosts, connections } = site()
    const version = store.layoutVersion
    const wake = store.layoutWake
    const kept = nodeOf(store, 5)
    const radius = bubbleOf(store, 'net:10.0.2.0/24').r
    const others = store.bubbles.filter((b) => b.key !== 'net:10.0.2.0/24')
    const where = others.map((b) => ({ x: b.x, y: b.y }))

    hosts.push(host(20, '10.0.2.22'))
    connections.push(conn(9, 20, 1))
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))

    expect(store.layoutVersion).toBe(version)
    expect(store.layoutWake).toBeGreaterThan(wake)
    expect(nodeOf(store, 5)).toBe(kept)
    store.settleLayout()
    const office = bubbleOf(store, 'net:10.0.2.0/24')
    const fresh = nodeOf(store, 20)
    expect(Math.hypot(fresh.x - office.x, fresh.y - office.y)).toBeLessThan(office.r)
    expect(store.links.some((l) => l.key === pairKey(20, 1))).toBe(true)
    // The bubble grew to hold it, and its neighbours gave way by no more
    // than that.
    const growth = office.r - radius
    expect(growth).toBeGreaterThan(0)
    others.forEach((b, i) => {
      expect(Math.hypot(b.x - where[i].x, b.y - where[i].y)).toBeLessThanOrEqual(growth * 2 + 1)
    })
  })

  it('adds a bubble for a network that appears', () => {
    const store = open()
    const { hosts, connections } = site()
    hosts.push(host(30, '192.168.7.5'), host(31, '192.168.7.6'))
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    store.settleLayout()
    const fresh = bubbleOf(store, 'net:192.168.7.0/24')
    expect(fresh.r).toBeGreaterThan(0)
    for (const other of store.bubbles) {
      if (other === fresh) continue
      expect(Math.hypot(other.x - fresh.x, other.y - fresh.y)).toBeGreaterThanOrEqual(
        other.r + fresh.r + TUNING.bubbleGap - 0.1,
      )
    }
  })

  it('takes a hidden device off the canvas with its links, and gives it its place back', () => {
    const store = open()
    const { hosts, connections } = site()
    const hmi = nodeOf(store, 5)
    const place = { x: hmi.x, y: hmi.y }

    hosts[4] = { ...hosts[4], mark: 'hidden', display: 'hidden' }
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    store.settleLayout()
    expect(store.nodesByHostId.has(5)).toBe(false)
    expect(store.links.some((l) => l.source.host.id === 5 || l.target.host.id === 5)).toBe(false)
    expect(store.bubbleCounts.get('net:10.0.2.0/24')).toBe(2)
    // The detail panels can still resolve it.
    expect(store.hostsById.get(5)?.display).toBe('hidden')

    hosts[4] = { ...hosts[4], mark: null, display: 'shown' }
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    store.settleLayout()
    const back = nodeOf(store, 5)
    expect(back.x).toBeCloseTo(place.x, 6)
    expect(back.y).toBeCloseTo(place.y, 6)
  })

  it('greys out a dimmed device and what it said', () => {
    const store = open()
    const { hosts, connections } = site()
    hosts[4] = { ...hosts[4], mark: 'dimmed', display: 'dimmed' }
    connections[3] = { ...connections[3], display: 'dimmed' }
    connections[1] = { ...connections[1], display: 'hidden' }
    const node = nodeOf(store, 5)
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))

    expect(nodeOf(store, 5)).toBe(node)
    expect(node.dimmed).toBe(true)
    // Greyed with its device.
    expect(store.links.find((l) => l.key === pairKey(5, 1))?.dimmed).toBe(true)
    // Greyed on its own account: every conversation in it is.
    expect(store.links.find((l) => l.key === pairKey(6, 7))?.dimmed).toBe(true)
    // A hidden conversation is not drawn at all.
    expect(store.links.some((l) => l.key === pairKey(5, 2))).toBe(false)
    expect(store.connectionsById.has(2)).toBe(true)
  })

  it('lays the first devices of an empty canvas out and fits the view once', () => {
    const store = useTopologyStore()
    const { hosts, connections } = site()
    const version = store.layoutVersion
    store.mergeGraph([], [], [])
    expect(store.layoutVersion).toBe(version)
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    expect(store.layoutVersion).toBe(version + 1)
    expect(store.bubbles.length).toBe(4)
    expect(store.advanceLayout().moving).toBe(false)

    // From then on, in place.
    hosts.push(host(40, '10.0.1.40'))
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    expect(store.layoutVersion).toBe(version + 1)
  })
})

describe('the Purdue view', () => {
  it('still lays devices out in bands by level', async () => {
    const store = useTopologyStore()
    await store.setViewMode('purdue')
    const { hosts, connections } = site()
    hosts[0] = { ...hosts[0], purdue_level: 1 }
    store.buildGraph(hosts, connections, NETWORKS)

    expect(store.bubbles).toEqual([])
    expect(store.legs).toEqual([])
    expect(store.bands.map((b) => b.key)).toEqual(['l2', 'l1'])
    expect(store.legend.map((g) => g.label)).toEqual([
      'Level 2 · Supervisory',
      'Level 1 · Basic Control',
    ])
    const plc = nodeOf(store, 1)
    expect(plc.bandKey).toBe('l1')
    expect(plc.ties).toBeNull()
    expect(plc.y).toBe(store.bands[1].y + store.bands[1].height / 2)

    // A drag keeps to the band, and the spot is saved for this view.
    store.moveNode(1, 640, -5000)
    expect(plc.x).toBe(640)
    expect(plc.y).toBeGreaterThan(store.bands[1].y)
    store.dropNode(1)
    await vi.advanceTimersByTimeAsync(0)
    expect(backend.nodes.purdue.get(1)).toEqual([plc.x, plc.y])
  })

  it('puts a device that was hidden back where it sat', async () => {
    const store = useTopologyStore()
    await store.setViewMode('purdue')
    const { hosts, connections } = site()
    store.buildGraph(hosts, connections, NETWORKS)
    store.moveNode(6, 1234, store.bands[0].y + 60)
    const place = { x: nodeOf(store, 6).x, y: nodeOf(store, 6).y }

    hosts[5] = { ...hosts[5], display: 'hidden' }
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    expect(store.nodesByHostId.has(6)).toBe(false)
    hosts[5] = { ...hosts[5], display: 'shown' }
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    expect({ x: nodeOf(store, 6).x, y: nodeOf(store, 6).y }).toEqual(place)
  })

  it('switches to the network view at the saved arrangement and back', async () => {
    const store = open()
    await vi.advanceTimersByTimeAsync(1000)
    const where = store.nodes.map((n) => [n.host.id, n.x, n.y])
    const version = store.layoutVersion

    store.toggleBand('external')
    await store.setViewMode('purdue')
    expect(store.viewMode).toBe('purdue')
    expect(store.bubbles).toEqual([])
    expect(store.bands.length).toBeGreaterThan(0)
    expect(store.hiddenBands.size).toBe(0)

    await store.setViewMode('network')
    expect(store.layoutVersion).toBe(version + 2)
    expect(store.nodes.map((n) => [n.host.id, n.x, n.y])).toEqual(where)
  })
})

describe('the outside as one node', () => {
  it('draws no outside address as a device: one Outside node stands for them all', () => {
    const store = openFolded()
    expect(store.nodes.map((n) => n.host.id)).toEqual([1, 2, 3, 4, 5, 6, 8])
    // It is the bubble the addresses would be in, folded: the same key, so
    // the same saved place.
    expect(store.bubbles.map((b) => [b.key, b.title, b.fold])).toEqual([
      ['external', 'Outside', 'folded'],
      ['net:10.0.1.0/24', 'Control · 10.0.1.0/24', null],
      ['net:10.0.2.0/24', '10.0.2.0/24', null],
      ['no-address', 'No address', null],
    ])
    const outside = store.outside!
    expect(outside.key).toBe('external')
    expect(outside.r).toBe(TUNING.foldedRadius)
    expect(store.outsideHosts.map((h) => h.id)).toEqual([7, 10])
    expect(store.bubbleCounts.get('external')).toBe(2)
    expect(store.legend[0]).toMatchObject({ label: 'Outside', count: 2, fold: 'folded' })
    // It keeps clear of the networks like a small bubble.
    for (const bubble of store.bubbles) {
      if (bubble === outside) continue
      expect(Math.hypot(bubble.x - outside.x, bubble.y - outside.y)).toBeGreaterThanOrEqual(
        bubble.r + outside.r + TUNING.bubbleGap - 0.1,
      )
    }
    // The detail panels still resolve an address that is not drawn.
    expect(store.hostsById.get(7)?.ip_address).toBe('8.8.8.8')
  })

  it('draws one line when the way out is known, however many talk to however many', () => {
    const store = openFolded(talkative(4))
    expect(store.outsideLinks.map((l) => l.key)).toEqual([outsideKey(4)])
    const line = outsideLink(store, 4)
    expect(line.carrier.host.id).toBe(4)
    expect(line.conversationCount).toBe(4)
    // The header counts them with the ones drawn between devices: folding
    // the outside changes how they are drawn, not how many there are.
    expect(store.conversationCount).toBe(store.edges.length + 4)
    const folded = store.conversationCount
    store.setCollapseExternal(false)
    expect(store.conversationCount).toBe(store.edges.length)
    store.setCollapseExternal(true)
    expect(store.conversationCount).toBe(folded)
    expect(line.edges.map((e) => [e.inside.host.id, e.outside.id])).toEqual([
      [6, 7],
      [5, 7],
      [5, 10],
      [1, 10],
    ])
    // Most of what it carries is Modbus, by bytes.
    expect(line.dominantFamily).toBe('modbus')
    // No pair of devices has a link of its own to an outside address.
    expect(store.links.map((l) => l.key).sort()).toEqual(
      [pairKey(5, 1), pairKey(5, 2), pairKey(5, 3)].sort(),
    )
    // That line is the router's way out: its dashed leg would be a second one.
    expect(store.legs.map((leg) => leg.bubble.key)).toEqual(['net:10.0.1.0/24', 'net:10.0.2.0/24'])
    // The node sits by the router that leads to it.
    const router = nodeOf(store, 4)
    const outside = store.outside!
    expect(Math.hypot(router.x - outside.x, router.y - outside.y)).toBeLessThan(
      outside.r + TUNING.legRest + 40,
    )
  })

  it('gives each device that talks outside a line of its own when no way out is known', () => {
    const store = openFolded(talkative(null))
    expect(store.outsideLinks.map((l) => [l.key, l.conversationCount]).sort()).toEqual([
      [outsideKey(1), 1],
      [outsideKey(5), 2],
      [outsideKey(6), 1],
    ])
    // The router is still known to lead outside, and nothing says so but its leg.
    expect(store.legs.map((leg) => [leg.bubble.key, leg.kind])).toContainEqual([
      'external',
      'gateway',
    ])
  })

  it('draws a line per way out when there are two', () => {
    const session = talkative(4)
    session.hosts.push(host(11, '10.0.2.1', { role: 'network-gear', gateway_to: ['external'] }))
    session.hosts[9] = { ...session.hosts[9], via: 11 }
    const store = openFolded(session)
    expect(store.outsideLinks.map((l) => [l.key, l.conversationCount]).sort()).toEqual([
      [outsideKey(11), 2],
      [outsideKey(4), 2],
    ])
  })

  it('starts the line at the device itself when the way out is not on the canvas', () => {
    const session = talkative(4)
    session.hosts[3] = { ...session.hosts[3], display: 'hidden' }
    const store = openFolded(session)
    expect(store.nodesByHostId.has(4)).toBe(false)
    expect(store.outsideLinks.map((l) => l.key).sort()).toEqual(
      [outsideKey(1), outsideKey(5), outsideKey(6)].sort(),
    )
  })

  it('leaves out what two outside addresses said to each other', () => {
    const session = talkative(4)
    session.connections.push(conn(20, 7, 10, { byte_count: 1_000_000 }))
    const store = openFolded(session)
    expect(outsideLink(store, 4).conversationCount).toBe(4)
    expect(store.links.some((l) => l.key === pairKey(7, 10))).toBe(false)
    expect(store.connectionsById.has(20)).toBe(true)
  })

  it('counts what the time window leaves, and keeps the way out while others talk through it', () => {
    const store = openFolded(talkative(4))
    const timeline = useTimelineStore()
    timeline.setFullRange(0, 100)
    const full = outsideLink(store, 4)

    timeline.setFilterRange(0, 35)
    const early = outsideLink(store, 4)
    expect(early.edges.map((e) => e.connection.id)).toEqual([4, 6])
    expect(early.width).toBeLessThan(full.width)
    // Web traffic was most of it in that window.
    expect(early.dominantFamily).toBe('it')
    // Only one of the two addresses was talked to then.
    expect(store.bubbleCounts.get('external')).toBe(1)
    expect(store.outsideInView.map((h) => h.id)).toEqual([7])
    // The router said nothing itself, and is where the line starts.
    expect(store.filteredNodes.map((n) => n.host.id)).toContain(4)

    timeline.setFilterRange(80, 100)
    expect(store.outsideLinks).toEqual([])
    expect(store.bubbleCounts.get('external')).toBe(0)
    // The node stays, as an empty bubble would.
    expect(store.outside).not.toBeNull()

    timeline.resetFilter()
    expect(outsideLink(store, 4).conversationCount).toBe(4)
  })

  it('counts what the protocol filter leaves', () => {
    const store = openFolded(talkative(4))
    expect(store.presentFamilies).toEqual(['modbus', 'it'])
    const full = outsideLink(store, 4)

    store.toggleFamily('modbus')
    const web = outsideLink(store, 4)
    expect(web.edges.map((e) => e.connection.id)).toEqual([6, 7])
    expect(web.dominantFamily).toBe('it')
    expect(web.width).toBeLessThan(full.width)
    expect(store.bubbleCounts.get('external')).toBe(2)
    // A device whose only traffic was the kind hidden goes with it.
    expect(store.filteredNodes.map((n) => n.host.id)).not.toContain(6)

    store.toggleFamily('it')
    expect(store.outsideLinks).toEqual([])
    expect(store.bubbleCounts.get('external')).toBe(0)
  })

  it('leaves a hidden address out, and lets a greyed one count without greying the line', () => {
    const session = talkative(4)
    session.hosts[9] = { ...session.hosts[9], mark: 'hidden', display: 'hidden' }
    const store = openFolded(session)
    expect(store.outsideHosts.map((h) => h.id)).toEqual([7])
    expect(outsideLink(store, 4).edges.map((e) => e.connection.id)).toEqual([4, 6])

    session.hosts[9] = { ...session.hosts[9], mark: 'dimmed', display: 'dimmed' }
    store.mergeGraph(copy(session.hosts), copy(session.connections), copy(NETWORKS))
    expect(store.bubbleCounts.get('external')).toBe(2)
    expect(outsideLink(store, 4).conversationCount).toBe(4)
    expect(outsideLink(store, 4).dimmed).toBe(false)

    // Greyed only when all of it is.
    session.hosts[6] = { ...session.hosts[6], mark: 'dimmed', display: 'dimmed' }
    store.mergeGraph(copy(session.hosts), copy(session.connections), copy(NETWORKS))
    expect(outsideLink(store, 4).dimmed).toBe(true)
  })

  it('matches a search on an address or on what was said to it', () => {
    const store = openFolded(talkative(4))
    store.searchQuery = '8.8.8'
    expect([...store.matchedNodeIds]).toEqual([7])
    expect(store.matchedLinkKeys.size).toBe(0)

    // A protocol lights the line that carried it, the device it starts at
    // and the pair that spoke it.
    store.searchQuery = 'dns'
    expect([...store.matchedLinkKeys]).toEqual([outsideKey(4)])
    expect([...store.matchedNodeIds].sort((a, b) => a - b)).toEqual([4, 5, 10])

    // A subnet that holds both ends of a conversation lights its line too.
    store.searchQuery = '0.0.0.0/0'
    expect(store.matchedLinkKeys.has(outsideKey(4))).toBe(true)
  })

  it('goes from the canvas with its lines when it is switched off in the legend', () => {
    const store = openFolded(talkative(null))
    store.toggleBand('external')
    expect(store.outside).toBeNull()
    expect(store.outsideLinks).toEqual([])
    expect(store.legs.some((leg) => leg.bubble.key === 'external')).toBe(false)
    expect(store.legend[0]).toMatchObject({ label: 'Outside', count: null })
    // Its devices are no less there for it.
    expect(store.filteredNodes.map((n) => n.host.id)).toContain(6)

    store.toggleBand('external')
    expect(store.outside).not.toBeNull()
    expect(store.outsideLinks.length).toBe(3)
  })

  it('takes a new outside address in by counting it, and creates nothing', () => {
    const session = talkative(4)
    const store = openFolded(session)
    const before = {
      nodes: new Map(store.nodesByHostId),
      bubbles: store.bubbles,
      at: { x: store.outside!.x, y: store.outside!.y },
      wake: store.layoutWake,
      version: store.layoutVersion,
      width: outsideLink(store, 4).width,
    }

    session.hosts.push(
      host(12, '9.9.9.9', { is_external: true, network: null, networks: [], via: 4 }),
    )
    session.connections.push(conn(9, 6, 12, { byte_count: 2_000_000 }))
    store.mergeGraph(copy(session.hosts), copy(session.connections), copy(NETWORKS))

    expect(store.bubbleCounts.get('external')).toBe(3)
    expect(outsideLink(store, 4).conversationCount).toBe(5)
    expect(outsideLink(store, 4).width).toBeGreaterThan(before.width)
    expect(store.outsideLinks.length).toBe(1)
    // No device, no bubble, and nothing moved or was laid out again.
    expect(store.nodesByHostId.size).toBe(before.nodes.size)
    for (const [id, node] of before.nodes) expect(store.nodesByHostId.get(id)).toBe(node)
    expect(store.bubbles).toBe(before.bubbles)
    expect({ x: store.outside!.x, y: store.outside!.y }).toEqual(before.at)
    expect(store.layoutWake).toBe(before.wake)
    expect(store.layoutVersion).toBe(before.version)
    expect(store.advanceLayout().moving).toBe(false)
  })

  it('opens into the External bubble where it sat, and folds back there', async () => {
    const store = openFolded(talkative(4))
    // Somewhere with room to open, so that nothing has to give way.
    store.dragBubble('external', store.outside!.x - 3000, store.outside!.y - 2000)
    store.dropBubble()
    store.settleLayout()
    await vi.advanceTimersByTimeAsync(1000)
    const at = { x: store.outside!.x, y: store.outside!.y }
    expect(backend.bubbles.get('external')).toEqual([at.x, at.y])
    const kept = nodeOf(store, 5)
    const version = store.layoutVersion
    const framed = store.fitRequest

    store.setCollapseExternal(false)
    store.settleLayout()
    expect(store.outside).toBeNull()
    const external = bubbleOf(store, 'external')
    expect(external).toMatchObject({ title: 'External', fold: 'open', ...at })
    expect(external.r).toBeGreaterThan(TUNING.foldedRadius)
    for (const id of [7, 10]) {
      const address = nodeOf(store, id)
      expect(Math.hypot(address.x - external.x, address.y - external.y)).toBeLessThan(external.r)
    }
    // Every pair has its own link again, and there is no line to a node.
    expect(store.outsideLinks).toEqual([])
    expect(store.links.some((l) => l.key === pairKey(6, 7))).toBe(true)
    // In place: the devices that were there are the same ones. The picture
    // has another shape now, so it asks to be framed whole again.
    expect(nodeOf(store, 5)).toBe(kept)
    expect(store.layoutVersion).toBe(version)
    expect(store.fitRequest).toBe(framed + 1)

    store.setCollapseExternal(true)
    store.settleLayout()
    // Folded, the picture is smaller again, and framed again.
    expect(store.fitRequest).toBe(framed + 2)
    expect(store.nodesByHostId.has(7)).toBe(false)
    expect({ x: store.outside!.x, y: store.outside!.y }).toEqual(at)
    await vi.advanceTimersByTimeAsync(1000)
    expect(backend.bubbles.get('external')).toEqual([at.x, at.y])

    // A project opened either way finds it at that place.
    for (const collapse of [true, false]) {
      setActivePinia(createPinia())
      const again = useTopologyStore()
      again.collapseExternal = collapse
      const session = talkative(4)
      again.buildGraph(
        session.hosts,
        session.connections,
        NETWORKS,
        [...backend.nodes.network].map(([id, [x, y]]) => [id, x, y]),
        [],
        [...backend.bubbles].map(([key, [x, y]]) => [key, x, y]),
      )
      expect(bubbleOf(again, 'external')).toMatchObject(at)
    }
  })

  it('draws the addresses as they are when nothing is on the site', () => {
    // A capture of nothing but public addresses: there is no inside for an
    // Outside node to stand beside, so nothing is folded and nothing offers to.
    const store = useTopologyStore()
    const hosts = [
      host(7, '8.8.8.8', { is_external: true, network: null, networks: [] }),
      host(10, '1.1.1.1', { is_external: true, network: null, networks: [] }),
      host(9, '224.0.0.251', { role: 'broadcast', network: null, networks: [] }),
    ]
    store.buildGraph(hosts, [conn(1, 7, 10), conn(2, 7, 9)], [])
    expect(store.collapseExternal).toBe(true)
    expect(store.nodes.map((n) => n.host.id)).toEqual([7, 10])
    expect(store.outside).toBeNull()
    expect(store.outsideLinks).toEqual([])
    expect(store.links.map((l) => l.key)).toEqual([pairKey(7, 10)])
    expect(store.bubbles.map((b) => [b.key, b.title, b.fold])).toEqual([
      ['external', 'External', null],
    ])
    expect(store.legend[0]).toMatchObject({ label: 'External', count: 2, fold: null })
    expect(store.conversationCount).toBe(1)

    // The first device on the site gives the outside something to be
    // outside of, and it folds as the project says.
    store.mergeGraph(
      [...copy(hosts), host(1, '10.0.1.10', { role: 'plc' })],
      [conn(1, 7, 10), conn(2, 7, 9), conn(3, 1, 7)],
      NETWORKS,
    )
    expect(store.nodes.map((n) => n.host.id)).toEqual([1])
    expect(store.outside).not.toBeNull()
    expect(store.outsideLinks.map((l) => l.key)).toEqual([outsideKey(1)])
    expect(store.bubbleCounts.get('external')).toBe(2)
  })

  it('is the choice of the project, and of the network view alone', async () => {
    const store = useTopologyStore()
    useTauri().adoptSettings({ ...PROJECT.settings, collapse_external: false })
    expect(store.collapseExternal).toBe(false)
    useTauri().adoptSettings(PROJECT.settings)
    expect(store.collapseExternal).toBe(true)

    // The Purdue view draws every device in its band, folded or not.
    await store.setViewMode('purdue')
    const { hosts, connections } = talkative(4)
    store.buildGraph(hosts, connections, NETWORKS)
    expect(store.nodesByHostId.has(7)).toBe(true)
    expect(store.outsideHosts).toEqual([])
    expect(store.outsideLinks).toEqual([])
    expect(store.links.some((l) => l.key === pairKey(6, 7))).toBe(true)
    expect(store.legend.every((g) => g.fold === null)).toBe(true)
  })

  it('says the other ranges of a network beside its name', () => {
    const store = useTopologyStore()
    const { hosts, connections } = site()
    const networks: NetworkInfo[] = [{ ...NETWORKS[0], also: ['fd00:1::/64'] }, NETWORKS[1]]
    store.buildGraph(hosts, connections, networks)
    expect(bubbleOf(store, 'net:10.0.1.0/24').also).toEqual(['fd00:1::/64'])
    expect(store.legend[1]).toMatchObject({
      label: 'Control · 10.0.1.0/24',
      also: ['fd00:1::/64'],
    })
    // A range learnt later is taken in place.
    const before = bubbleOf(store, 'net:10.0.2.0/24')
    store.mergeGraph(copy(hosts), copy(connections), [
      networks[0],
      { ...NETWORKS[1], also: ['fd00:2::/64'] },
    ])
    expect(bubbleOf(store, 'net:10.0.2.0/24')).toBe(before)
    expect(before.also).toEqual(['fd00:2::/64'])
  })
})

describe('the name and the colour of a bubble', () => {
  it('gives a network the colour its settings name, and nothing else any', () => {
    const store = useTopologyStore()
    const { hosts, connections } = site()
    store.collapseExternal = false
    store.buildGraph(hosts, connections, [
      { ...NETWORKS[0], color: 'green' },
      // A colour of a newer build, which this one draws as the neutral.
      { ...NETWORKS[1], color: 'deep-blue' },
    ])
    expect(store.bubbles.map((b) => [b.key, b.network, b.color])).toEqual([
      ['external', null, null],
      ['net:10.0.1.0/24', '10.0.1.0/24', 'green'],
      ['net:10.0.2.0/24', '10.0.2.0/24', null],
      ['no-address', null, null],
    ])
    // The legend says the same, and which of its lines are networks.
    expect(store.legend.map((g) => [g.label, g.network, g.swatch])).toEqual([
      ['External', null, null],
      ['Control · 10.0.1.0/24', '10.0.1.0/24', 'green'],
      ['10.0.2.0/24', '10.0.2.0/24', null],
      ['No address', null, null],
    ])

    // The Purdue view has no bubbles to colour, and no line that is a network.
    store.viewMode = 'purdue'
    store.buildGraph(hosts, connections, [{ ...NETWORKS[0], color: 'green' }, NETWORKS[1]])
    expect(store.legend.every((g) => g.network === null && g.swatch === null)).toBe(true)
  })

  it('takes a new name or colour from a newer snapshot in place', () => {
    const store = open()
    const { hosts, connections } = site()
    store.settleLayout()
    const control = bubbleOf(store, 'net:10.0.1.0/24')
    const before = {
      nodes: store.nodes,
      edges: store.edges,
      at: store.bubbles.map((b) => [b.key, b.x, b.y, b.r]),
      nodesAt: store.nodes.map((n) => [n.host.id, n.x, n.y]),
      wake: store.layoutWake,
      version: store.layoutVersion,
    }

    // Named and coloured from the canvas, or from the project's settings.
    store.mergeGraph(copy(hosts), copy(connections), [
      { ...NETWORKS[0], name: 'Plant floor', color: 'cyan' },
      NETWORKS[1],
    ])
    expect(bubbleOf(store, 'net:10.0.1.0/24')).toBe(control)
    expect(control).toMatchObject({ title: 'Plant floor · 10.0.1.0/24', color: 'cyan' })
    expect(store.legend[1]).toMatchObject({ label: 'Plant floor · 10.0.1.0/24', swatch: 'cyan' })
    // The colour alone, then neither.
    store.mergeGraph(copy(hosts), copy(connections), [
      { ...NETWORKS[0], name: 'Plant floor', color: 'pink' },
      NETWORKS[1],
    ])
    expect(control).toMatchObject({ title: 'Plant floor · 10.0.1.0/24', color: 'pink' })
    store.mergeGraph(copy(hosts), copy(connections), [
      { ...NETWORKS[0], name: null, color: null },
      NETWORKS[1],
    ])
    expect(control).toMatchObject({ title: '10.0.1.0/24', color: null })

    // Nothing was rebuilt, laid out again, moved or set going.
    expect(store.nodes).toBe(before.nodes)
    expect(store.edges).toBe(before.edges)
    expect(store.bubbles.map((b) => [b.key, b.x, b.y, b.r])).toEqual(before.at)
    expect(store.nodes.map((n) => [n.host.id, n.x, n.y])).toEqual(before.nodesAt)
    expect(store.layoutWake).toBe(before.wake)
    expect(store.layoutVersion).toBe(before.version)
    expect(store.advanceLayout().moving).toBe(false)
  })
})

describe('selecting', () => {
  it('selects one thing at a time with a plain click, as it always did', () => {
    const store = open()
    store.selectNode(1)
    expect(store.selectedNodeId).toBe(1)
    store.selectLink(pairKey(5, 1))
    expect(store.selectedNodeId).toBeNull()
    expect(store.selectedLinkKey).toBe(pairKey(5, 1))
    expect(store.selectedSeveral).toBe(false)
    // A conversation opened from the link keeps the link under it.
    store.selectEdge(1)
    expect(store.selectedLinkKey).toBe(pairKey(5, 1))
    store.selectEdge(null)
    store.selectLink(null)
    expect(store.selectionCount).toBe(0)
  })

  it('adds to the selection and takes out of it with a toggle', () => {
    const store = open()
    store.selectNode(1)
    store.toggleNode(2)
    // Several: no one of them has the panel.
    expect(store.selectedSeveral).toBe(true)
    expect(store.selectedNodeId).toBeNull()
    expect([...store.selectedNodeIds]).toEqual([1, 2])

    store.toggleLink(pairKey(5, 1))
    expect(store.selectionCount).toBe(3)
    expect(store.selectedLinkKey).toBeNull()

    // Down to one again, it is selected as one always was.
    store.toggleNode(1)
    store.toggleNode(2)
    expect(store.selectedSeveral).toBe(false)
    expect(store.selectedLinkKey).toBe(pairKey(5, 1))
    store.toggleLink(pairKey(5, 1))
    expect(store.selectionCount).toBe(0)

    // A plain selection takes the place of several.
    store.toggleNode(1)
    store.toggleNode(2)
    store.selectNode(3)
    expect([...store.selectedNodeIds]).toEqual([3])
    store.toggleNode(1)
    store.clearSelection()
    expect(store.selectionCount).toBe(0)
  })

  it('lets go of a conversation, the Outside node and a device not drawn when toggling', () => {
    const store = openFolded(talkative(4))
    store.selectLink(pairKey(5, 1))
    store.selectEdge(1)
    store.toggleNode(2)
    expect(store.selectedEdgeId).toBeNull()
    expect(store.selectionCount).toBe(2)

    // The Outside node is selected alone or not at all.
    store.selectOutside('all')
    expect(store.selectionCount).toBe(0)
    store.toggleNode(1)
    expect(store.selectedOutside).toBeNull()
    expect(store.selectedNodeId).toBe(1)

    // An address opened from the node's list is not on the canvas.
    store.selectOutside(4)
    store.openOutsideAddress(7)
    expect(store.selectedNodeId).toBe(7)
    expect(store.selectedOutside).toBe(4)
    store.toggleNode(2)
    expect([...store.selectedNodeIds]).toEqual([2])
  })

  it('returns from an address to the list of the Outside node it was opened from', () => {
    const store = openFolded(talkative(4))
    store.selectOutside('all')
    store.openOutsideAddress(10)
    store.selectEdge(7)
    expect(store.selectedNodeId).toBeNull()
    store.selectEdge(null)
    expect(store.selectedOutside).toBe('all')
    // Any other selection lets the node go.
    store.selectNode(5)
    expect(store.selectedOutside).toBeNull()
  })

  it('drops from several what leaves the canvas, with the links that ended at it', () => {
    const store = open()
    const { hosts, connections } = site()
    store.toggleNode(1)
    store.toggleNode(2)
    store.toggleLink(pairKey(5, 1))
    hosts[0] = { ...hosts[0], mark: 'hidden', display: 'hidden' }
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    expect([...store.selectedNodeIds]).toEqual([2])
    expect(store.selectedLinkKeys.size).toBe(0)
    // What is left is one thing, selected as one.
    expect(store.selectedNodeId).toBe(2)

    // One thing selected stays when it is hidden: its panel is open on it.
    hosts[1] = { ...hosts[1], mark: 'hidden', display: 'hidden' }
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    expect(store.selectedNodeId).toBe(2)
  })
})
