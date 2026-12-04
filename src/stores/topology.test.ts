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

import { useTopologyStore, pairKey } from './topology'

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
  { cidr: '10.0.1.0/24', name: 'Control', also: [], origin: 'declared', devices: 4 },
  { cidr: '10.0.2.0/24', name: null, also: [], origin: 'inferred', devices: 3 },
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

function open() {
  const store = useTopologyStore()
  const { hosts, connections } = site()
  store.buildGraph(hosts, connections, NETWORKS)
  return store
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
