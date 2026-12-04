import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { mount, type VueWrapper } from '@vue/test-utils'
import { nextTick } from 'vue'
import Konva from 'konva'
import type { Connection, Host, NetworkInfo } from '@/types/network'
import type { Highlight, HighlightDraft } from '@/types/project'
import { UI } from '@/ui/tokens'

// The canvas talks to the backend only to save positions and highlights.
const backend = vi.hoisted(() => ({ calls: [] as string[] }))
vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    backend.calls.push(command)
    if (command === 'save_highlight') {
      const draft = args.highlight as HighlightDraft
      return { ...draft, id: draft.id ?? 1 } satisfies Highlight
    }
    if (command === 'get_node_positions' || command === 'get_bubble_positions') return []
    return null
  },
}))

// Which keys add to a selection depends on the platform, which the tests
// choose.
const platform = vi.hoisted(() => ({ mac: false }))
vi.mock('@/ui/platform', async (original) => ({
  ...(await original<typeof import('@/ui/platform')>()),
  get isMac() {
    return platform.mac
  },
}))

import TopologyCanvas from './TopologyCanvas.vue'
import { findingKey, useTopologyStore, outsideKey, pairKey } from '@/stores/topology'
import { useHighlightsStore } from '@/stores/highlights'
import { useTimelineStore } from '@/stores/timeline'
import { OUTSIDE_RADIUS } from '@/canvas/CanvasOutside'
import { BOWS, bowedCurve, computeBows } from '@/canvas/bows'

/**
 * There is no canvas to draw on here, and what Konva draws is not what is
 * tested: the scene it is told to hold is. So it gets a drawing context
 * that accepts every call and measures text by its length.
 */
const CONTEXT_CALLS = [
  'save',
  'restore',
  'scale',
  'rotate',
  'translate',
  'transform',
  'setTransform',
  'resetTransform',
  'beginPath',
  'closePath',
  'moveTo',
  'lineTo',
  'bezierCurveTo',
  'quadraticCurveTo',
  'arc',
  'arcTo',
  'ellipse',
  'rect',
  'roundRect',
  'fill',
  'stroke',
  'clip',
  'clearRect',
  'fillRect',
  'strokeRect',
  'fillText',
  'strokeText',
  'drawImage',
  'setLineDash',
  'putImageData',
]

function fakeContext(canvas: HTMLCanvasElement): Record<string, unknown> {
  const context: Record<string, unknown> = {
    canvas,
    measureText: (text: string) => ({ width: text.length * 6 }),
    getImageData: () => ({ data: new Uint8ClampedArray(4) }),
    getLineDash: () => [],
  }
  for (const name of CONTEXT_CALLS) context[name] = () => {}
  return context
}

const WIDTH = 1200
const HEIGHT = 800

beforeAll(() => {
  HTMLCanvasElement.prototype.getContext = function (this: HTMLCanvasElement) {
    return fakeContext(this)
  } as unknown as HTMLCanvasElement['getContext']
  // Nothing is laid out here either: the canvas is as large as it is told.
  Object.defineProperty(HTMLElement.prototype, 'clientWidth', { get: () => WIDTH })
  Object.defineProperty(HTMLElement.prototype, 'clientHeight', { get: () => HEIGHT })
  // Konva keeps hold of the frame clock it found when it loaded. Give it the
  // one in force when it asks, so its tweens run on the tests' time.
  Konva.Util.requestAnimFrame = (callback: () => void) => {
    requestAnimationFrame(callback)
  }
  // The tokens come from the stylesheet in the app; here, names will do.
  for (const key of Object.keys(UI) as (keyof typeof UI)[]) UI[key] = `token-${key}`
})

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
  { cidr: '10.0.1.0/24', name: 'Control', also: [], color: null, origin: 'declared', devices: 4 },
  { cidr: '10.0.2.0/24', name: null, also: [], color: null, origin: 'inferred', devices: 3 },
]

function site(): { hosts: Host[]; connections: Connection[] } {
  return {
    hosts: [
      host(1, '10.0.1.10', { role: 'plc', purdue_level: 1 }),
      host(2, '10.0.1.11', { role: 'plc', purdue_level: 1 }),
      host(3, '10.0.1.12', { role: 'plc', purdue_level: 1 }),
      host(4, '10.0.1.1', {
        role: 'network-gear',
        networks: ['10.0.1.0/24', '10.0.2.0/24'],
        gateway_to: ['external'],
      }),
      host(5, '10.0.2.20', { role: 'hmi' }),
      host(6, '10.0.2.21'),
      host(7, '8.8.8.8', { is_external: true, network: null, networks: [] }),
    ],
    connections: [conn(1, 5, 1), conn(2, 5, 2), conn(3, 5, 1, { dst_port: 80 }), conn(4, 6, 7)],
  }
}

/**
 * The same site with the outside busier: two addresses, talked to by three
 * devices. `via` is the device they were reached through, as far as the
 * capture knows.
 */
function talkative(via: number | null): { hosts: Host[]; connections: Connection[] } {
  const { hosts, connections } = site()
  hosts[6] = { ...hosts[6], via }
  hosts.push(host(10, '1.1.1.1', { is_external: true, network: null, networks: [], via }))
  connections.push(
    conn(6, 5, 7, { app_protocol: 'tls', dst_port: 443, byte_count: 4000, last_seen: 30 }),
    conn(7, 5, 10, { app_protocol: 'dns', dst_port: 53, first_seen: 40, last_seen: 50 }),
    conn(8, 10, 1, { byte_count: 9000, first_seen: 60, last_seen: 70 }),
  )
  return { hosts, connections }
}

const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

let wrapper: VueWrapper | null = null

function stage(): Konva.Stage {
  return Konva.stages[Konva.stages.length - 1]
}

function group(id: string): Konva.Group {
  const found = stage().findOne(`#${id}`) as Konva.Group | undefined
  if (!found) throw new Error(`nothing drawn as ${id}`)
  return found
}

function drawn(prefix: string): string[] {
  return stage()
    .find((node: Konva.Node) => node.id().startsWith(prefix))
    .map((node) => node.id())
    .sort()
}

interface Keys {
  metaKey?: boolean
  ctrlKey?: boolean
  shiftKey?: boolean
}

/** Click something drawn, with whatever keys are held. */
function click(target: Konva.Node, keys: Keys = {}) {
  target.fire('click', { evt: { metaKey: false, ctrlKey: false, shiftKey: false, ...keys } })
}

/** What WebKit sends for a Ctrl-click on macOS: a request for the context
 *  menu. Returns the event, to see whether the menu was held back. */
function contextMenu(target: Konva.Node) {
  const evt = { metaKey: false, ctrlKey: true, shiftKey: false, preventDefault: vi.fn() }
  target.fire('mousedown', { evt })
  target.fire('contextmenu', { evt }, true)
  return evt
}

function link(key: string): Konva.Line {
  const found = stage().findOne(`#link-${key}`) as Konva.Line | undefined
  if (!found) throw new Error(`no link drawn as ${key}`)
  return found
}

/** Let watchers run and the layout loop take its frames. */
async function frames(ms = 100) {
  await nextTick()
  await vi.advanceTimersByTimeAsync(ms)
  await nextTick()
}

/** Mount the canvas on a session. Unless asked for folded, every outside
 *  address is drawn as a device in the External bubble: the picture most
 *  of these tests are about. */
async function show(view: 'network' | 'purdue' = 'network', session = site(), collapse = false) {
  const store = useTopologyStore()
  store.viewMode = view
  store.collapseExternal = collapse
  store.buildGraph(session.hosts, session.connections, NETWORKS)
  wrapper = mount(TopologyCanvas)
  await frames()
  return store
}

/** Mount the canvas the way a project opens by default: the outside as one
 *  node. */
function showFolded(via: number | null = 4) {
  return show('network', talkative(via), true)
}

beforeEach(() => {
  setActivePinia(createPinia())
  vi.useFakeTimers({
    toFake: [
      'setTimeout',
      'clearTimeout',
      'requestAnimationFrame',
      'cancelAnimationFrame',
      'performance',
      'Date',
    ],
  })
  backend.calls = []
  platform.mac = false
})

afterEach(async () => {
  wrapper?.unmount()
  wrapper = null
  // Let Konva's animation loop take the frame in which it finds nothing
  // left to animate and stops, before the clock it runs on goes away.
  await vi.advanceTimersByTimeAsync(1000)
  vi.useRealTimers()
})

describe('the network view on the canvas', () => {
  it('draws the bubbles, the devices, their links and the legs of what sits between', async () => {
    const store = await show()
    expect(drawn('bubble-')).toEqual([
      'bubble-external',
      'bubble-net:10.0.1.0/24',
      'bubble-net:10.0.2.0/24',
    ])
    expect(drawn('node-')).toEqual([1, 2, 3, 4, 5, 6, 7].map((id) => `node-${id}`))
    expect(drawn('link-')).toEqual(
      [pairKey(5, 1), pairKey(5, 2), pairKey(6, 7)].map((key) => `link-${key}`).sort(),
    )
    // Two conversations between the same pair get a badge with their number.
    expect(drawn('badge-')).toEqual([`badge-${pairKey(5, 1)}`])
    expect(drawn('leg-')).toEqual([
      'leg-4>external',
      'leg-4>net:10.0.1.0/24',
      'leg-4>net:10.0.2.0/24',
    ])
    // No bands in this view.
    expect(
      stage()
        .find('Text')
        .some((t) => (t as Konva.Text).text() === 'IT / OT BOUNDARY'),
    ).toBe(false)

    // Each thing sits where the store says it is.
    const control = store.bubbles.find((b) => b.key === 'net:10.0.1.0/24')!
    const disc = group('bubble-net:10.0.1.0/24').findOne('.bubble-disc') as Konva.Circle
    expect(group('bubble-net:10.0.1.0/24').position()).toEqual({ x: control.x, y: control.y })
    expect(disc.radius()).toBe(control.r)
    const plc = store.nodesByHostId.get(1)!
    expect(group('node-1').position()).toEqual({ x: plc.x, y: plc.y })

    // The label rides on the rim and says what and how many.
    const label = group('bubble-net:10.0.1.0/24').findOne('.bubble-label') as Konva.Group
    expect(label.y()).toBe(-control.r)
    expect((label.findOne('.bubble-title') as Konva.Text).text()).toBe('Control · 10.0.1.0/24')
    expect((label.findOne('.bubble-count') as Konva.Text).text()).toBe('4 devices')

    // A dashed leg to where the router only forwards, a solid one otherwise.
    const dashed = group('leg-4>external').findOne('.leg-line') as Konva.Line
    const solid = group('leg-4>net:10.0.1.0/24').findOne('.leg-line') as Konva.Line
    expect(dashed.dash()).toEqual([5, 5])
    expect(solid.dash()).toBeUndefined()
    // It ends on the rim.
    const [, , x, y] = solid.points()
    expect(Math.hypot(x - control.x, y - control.y)).toBeCloseTo(control.r, 6)
  })

  it('fits the view to the bubbles once, beside the findings panel', async () => {
    await show()
    await frames(600)
    const s = stage()
    expect(s.scaleX()).toBeGreaterThan(0.1)
    expect(s.scaleX()).toBeLessThanOrEqual(1.4)
    // Every bubble is inside the window.
    for (const id of drawn('bubble-')) {
      const box = group(id).getClientRect()
      expect(box.x).toBeGreaterThanOrEqual(0)
      expect(box.y).toBeGreaterThanOrEqual(0)
      expect(box.x + box.width).toBeLessThanOrEqual(WIDTH)
      expect(box.y + box.height).toBeLessThanOrEqual(HEIGHT)
    }
  })

  it('takes a new device in without rebuilding what is drawn or moving the view', async () => {
    const store = await show()
    await frames(600)
    const s = stage()
    const view = { x: s.x(), y: s.y(), scale: s.scaleX() }
    const kept = {
      node: group('node-5'),
      bubble: group('bubble-net:10.0.2.0/24'),
      link: s.findOne(`#link-${pairKey(5, 1)}`),
      leg: group('leg-4>net:10.0.2.0/24'),
    }

    const { hosts, connections } = site()
    hosts.push(host(20, '10.0.2.22'))
    connections.push(conn(9, 20, 3))
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    await frames(3000)

    expect(drawn('node-')).toContain('node-20')
    expect(drawn('link-')).toContain(`link-${pairKey(20, 3)}`)
    expect(group('node-5')).toBe(kept.node)
    expect(group('bubble-net:10.0.2.0/24')).toBe(kept.bubble)
    expect(s.findOne(`#link-${pairKey(5, 1)}`)).toBe(kept.link)
    expect(group('leg-4>net:10.0.2.0/24')).toBe(kept.leg)
    expect({ x: s.x(), y: s.y(), scale: s.scaleX() }).toEqual(view)

    // The bubble grew to hold it, and everything drawn followed the layout.
    const office = store.bubbles.find((b) => b.key === 'net:10.0.2.0/24')!
    const disc = kept.bubble.findOne('.bubble-disc') as Konva.Circle
    expect(disc.radius()).toBe(office.r)
    expect(kept.bubble.position()).toEqual({ x: office.x, y: office.y })
    for (const node of store.nodes) {
      expect(group(`node-${node.host.id}`).position()).toEqual({ x: node.x, y: node.y })
    }
    const count = kept.bubble.findOne('.bubble-count') as Konva.Text
    expect(count.text()).toBe('4 devices')
  })

  it('runs the layout only while something moves', async () => {
    const store = await show()
    await frames(600)
    const raf = vi.spyOn(globalThis, 'requestAnimationFrame')
    await frames(1000)
    expect(raf).not.toHaveBeenCalled()

    // The same snapshot again: still nothing.
    const { hosts, connections } = site()
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    await frames(1000)
    expect(raf).not.toHaveBeenCalled()

    // A new device: frames until it has settled, then none.
    hosts.push(host(21, '10.0.1.40'))
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    await frames(5000)
    expect(raf).toHaveBeenCalled()
    raf.mockClear()
    await frames(1000)
    expect(raf).not.toHaveBeenCalled()
    raf.mockRestore()
  })

  it('carries a bubble with its devices, and their links follow', async () => {
    const store = await show()
    await frames(600)
    const bubble = store.bubbles.find((b) => b.key === 'external')!
    const dragged = group('bubble-external')
    const from = { x: bubble.x, y: bubble.y }
    const node = store.nodesByHostId.get(7)!
    const offset = { x: node.x - bubble.x, y: node.y - bubble.y }
    backend.calls = []

    dragged.fire('dragstart')
    dragged.position({ x: from.x + 900, y: from.y - 650 })
    dragged.fire('dragmove')
    expect({ x: bubble.x, y: bubble.y }).toEqual({ x: from.x + 900, y: from.y - 650 })
    expect(group('node-7').position()).toEqual({
      x: bubble.x + offset.x,
      y: bubble.y + offset.y,
    })
    const link = stage().findOne(`#link-${pairKey(6, 7)}`) as Konva.Line
    const points = link.points()
    const ends = [points.slice(0, 2), points.slice(-2)]
    expect(ends).toContainEqual([node.x, node.y])
    // The leg from the router follows the rim.
    const leg = group('leg-4>external').findOne('.leg-line') as Konva.Line
    const [, , x, y] = leg.points()
    expect(Math.hypot(x - bubble.x, y - bubble.y)).toBeCloseTo(bubble.r, 6)

    dragged.fire('dragend')
    await frames(5000)
    expect({ x: bubble.x, y: bubble.y }).toEqual({ x: from.x + 900, y: from.y - 650 })
    expect(dragged.position()).toEqual({ x: bubble.x, y: bubble.y })
    expect(backend.calls).toContain('save_bubble_positions')
  })

  it('keeps a dragged device inside its bubble', async () => {
    const store = await show()
    await frames(600)
    const control = store.bubbles.find((b) => b.key === 'net:10.0.1.0/24')!
    const dragged = group('node-2')
    dragged.position({ x: control.x + 5000, y: control.y })
    dragged.fire('dragmove')
    expect(Math.hypot(dragged.x() - control.x, dragged.y() - control.y)).toBeLessThan(control.r)
    dragged.fire('dragend')
    await frames(5000)
    const node = store.nodesByHostId.get(2)!
    expect(dragged.position()).toEqual({ x: node.x, y: node.y })
    expect(Math.hypot(node.x - control.x, node.y - control.y)).toBeLessThan(control.r)
  })

  it('hides and shows a bubble from the legend without moving the others', async () => {
    const store = await show()
    await frames(600)
    const others = store.bubbles.map((b) => [b.key, b.x, b.y])
    store.toggleBand('net:10.0.2.0/24')
    await frames()
    expect(drawn('bubble-')).not.toContain('bubble-net:10.0.2.0/24')
    expect(drawn('node-')).not.toContain('node-5')
    expect(drawn('leg-')).toEqual(['leg-4>external', 'leg-4>net:10.0.1.0/24'])
    store.toggleBand('net:10.0.2.0/24')
    await frames()
    expect(drawn('bubble-')).toContain('bubble-net:10.0.2.0/24')
    expect(drawn('node-')).toContain('node-5')
    expect(store.bubbles.map((b) => [b.key, b.x, b.y])).toEqual(others)
  })
})

describe('how devices and links stand', () => {
  it('leaves a hidden device out and greys a dimmed one with its links', async () => {
    const store = await show()
    const { hosts, connections } = site()
    hosts[0] = { ...hosts[0], display: 'hidden' }
    hosts[5] = { ...hosts[5], display: 'dimmed' }
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    await frames(3000)

    expect(drawn('node-')).not.toContain('node-1')
    expect(drawn('link-')).not.toContain(`link-${pairKey(5, 1)}`)
    expect(drawn('badge-')).toEqual([])
    const greyed = group('node-6')
    expect(greyed.opacity()).toBeCloseTo(0.45)
    expect((greyed.findOne('.node-shape') as Konva.Shape).fill()).toBe(UI.textMuted)
    const link = stage().findOne(`#link-${pairKey(6, 7)}`) as Konva.Line
    expect(link.stroke()).toBe(UI.textMuted)
    expect(link.opacity()).toBeLessThan(0.5)
    expect(group('node-5').opacity()).toBe(1)
  })

  it('shows a highlight in the accent and steps everything else back', async () => {
    const store = await show()
    const highlights = useHighlightsStore()
    highlights.list = [{ id: 3, name: 'HMI to PLC', note: '', host_ids: [5], links: [[1, 5]] }]
    highlights.show(3)
    await frames()

    const hmi = group('node-5')
    expect(hmi.opacity()).toBe(1)
    expect(hmi.findOne('.node-halo')?.visible()).toBe(true)
    expect((hmi.findOne('.node-ring') as Konva.Circle).stroke()).toBe(UI.accent)
    // The other end of the highlighted connection stays in the picture.
    expect(group('node-1').opacity()).toBe(1)
    expect(group('node-1').findOne('.node-halo')?.visible()).toBe(false)
    expect(group('node-2').opacity()).toBeCloseTo(0.18)
    const lit = stage().findOne(`#link-${pairKey(1, 5)}`) as Konva.Line
    expect(lit.stroke()).toBe(UI.accent)
    expect(lit.opacity()).toBe(1)
    expect((stage().findOne(`#link-${pairKey(6, 7)}`) as Konva.Line).opacity()).toBeCloseTo(0.06)
    // A bubble with nothing of the highlight in it steps back too.
    expect(group('bubble-external').opacity()).toBeLessThan(1)
    expect(group('bubble-net:10.0.2.0/24').opacity()).toBe(1)
    expect(group('bubble-net:10.0.1.0/24').opacity()).toBe(1)
    // And so does the router's leg, with the router.
    expect(group('leg-4>external').opacity()).toBeLessThan(0.5)

    // A search on top of it lights its matches as well.
    store.searchQuery = '8.8.8.8'
    await frames()
    expect(group('node-7').opacity()).toBe(1)
    expect(group('node-5').findOne('.node-halo')?.visible()).toBe(true)

    store.searchQuery = ''
    highlights.show(null)
    await frames()
    expect(group('node-2').opacity()).toBe(1)
    expect(group('bubble-external').opacity()).toBe(1)
    expect(lit.stroke()).not.toBe(UI.accent)
  })

  it('puts clicks into the highlight being edited instead of selecting', async () => {
    const store = await show()
    const highlights = useHighlightsStore()
    highlights.list = [{ id: 3, name: 'Path', note: '', host_ids: [], links: [] }]

    click(group('node-2'))
    expect(store.selectedNodeId).toBe(2)
    store.clearSelection()

    highlights.edit(3)
    await frames()
    click(group('node-2'))
    // A key that would add to a selection changes nothing about that.
    click(link(pairKey(6, 7)), { shiftKey: true })
    await frames()
    expect(store.selectedNodeId).toBeNull()
    expect(store.selectedLinkKey).toBeNull()
    expect(highlights.list[0].host_ids).toEqual([2])
    expect(highlights.list[0].links).toEqual([[6, 7]])
    expect(group('node-2').findOne('.node-halo')?.visible()).toBe(true)

    // A click on a bubble's disc clears the selection, like empty canvas.
    highlights.edit(null)
    store.selectNode(1)
    click(group('bubble-external'))
    expect(store.selectedNodeId).toBeNull()
  })

  it('brings devices asked for into view', async () => {
    const store = await show()
    await frames(600)
    const s = stage()
    s.position({ x: -9000, y: -9000 })
    store.focus([7])
    await frames(600)
    const at = group('node-7').getAbsolutePosition()
    expect(at.x).toBeGreaterThan(300)
    expect(at.x).toBeLessThan(WIDTH)
    expect(at.y).toBeGreaterThan(0)
    expect(at.y).toBeLessThan(HEIGHT)
  })
})

describe('how lines run between devices', () => {
  /** What the canvas should have drawn for every link, worked out from where
   *  the store says the devices are. */
  function expected(store: ReturnType<typeof useTopologyStore>): Map<string, number[]> {
    const ordered = store.links.map((l) => {
      const [from, to] =
        l.source.host.id < l.target.host.id ? [l.source, l.target] : [l.target, l.source]
      return { key: l.key, from, to }
    })
    const bows = computeBows(
      ordered.map(({ key, from, to }) => ({
        key,
        a: { id: from.host.id, x: from.x, y: from.y },
        b: { id: to.host.id, x: to.x, y: to.y },
      })),
      store.filteredNodes.map((n) => ({ id: n.host.id, x: n.x, y: n.y })),
    )
    return new Map(
      ordered.map(({ key, from, to }) => [key, bowedCurve(from, to, bows.get(key) ?? 0)]),
    )
  }

  /** How far off the straight line between its ends a curve's first control
   *  point is: nothing for a straight line. */
  function bowOf(points: number[]): number {
    const [x0, y0, x1, y1, , , x3, y3] = points
    const length = Math.hypot(x3 - x0, y3 - y0)
    return ((x1 - x0) * -(y3 - y0) + (y1 - y0) * (x3 - x0)) / length
  }

  /** The point of a curve at `t` along it. */
  function at(points: number[], t: number): { x: number; y: number } {
    const [x0, y0, x1, y1, x2, y2, x3, y3] = points
    const u = 1 - t
    return {
      x: u * u * u * x0 + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3,
      y: u * u * u * y0 + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y3,
    }
  }

  it('draws every link by what is in its way, and one with nothing in its way straight', async () => {
    const store = await show()
    await frames(600)
    const lines = expected(store)
    expect(lines.size).toBe(3)
    for (const [key, points] of lines) {
      const drawn = link(key).points()
      drawn.forEach((value, i) => expect(value).toBeCloseTo(points[i], 6))
    }
    // Nothing sits between the workstation and the address it talks to.
    expect(bowOf(link(pairKey(6, 7)).points())).toBeCloseTo(0, 6)
  })

  it('bows a link around a device that is moved into its way, though the link is not its own', async () => {
    // Three devices of one network, two of them talking.
    const store = await show('network', {
      hosts: [host(1, '10.0.1.10'), host(2, '10.0.1.11'), host(3, '10.0.1.12')],
      connections: [conn(1, 1, 2)],
    })
    await frames(600)
    const key = pairKey(1, 2)
    const line = link(key)
    const from = store.nodesByHostId.get(1)!
    const to = store.nodesByHostId.get(2)!

    // The third is carried onto the middle of their link. Between two
    // devices of a bubble is inside the bubble, so it can be put there.
    const carried = group('node-3')
    const middle = { x: (from.x + to.x) / 2, y: (from.y + to.y) / 2 }
    carried.position(middle)
    carried.fire('dragmove')
    const where = carried.position()
    expect(Math.hypot(where.x - middle.x, where.y - middle.y)).toBeLessThan(1)

    // The link was redrawn although neither of its devices moved: bowed, and
    // clear of the device where it passes it.
    const bowed = line.points()
    expect(Math.abs(bowOf(bowed))).toBeGreaterThan(1)
    const passing = at(bowed, 0.5)
    expect(
      Math.hypot(passing.x - where.x, passing.y - (where.y + BOWS.labelDrop)),
    ).toBeGreaterThanOrEqual(BOWS.clearance - 0.5)

    // Dropped there, the layout makes room, and every line is what the
    // picture it comes to rest in asks for.
    carried.fire('dragend')
    await frames(5000)
    for (const [linkKey, points] of expected(store)) {
      const drawn = link(linkKey).points()
      drawn.forEach((value, i) => expect(value).toBeCloseTo(points[i], 6))
    }
  })

  it('draws the links of the Purdue view by the same rule', async () => {
    const store = await show('purdue')
    await frames(600)
    for (const [key, points] of expected(store)) {
      const drawn = link(key).points()
      drawn.forEach((value, i) => expect(value).toBeCloseTo(points[i], 6))
    }
  })

  it('draws the line to the Outside node straight when nothing is in its way', async () => {
    const store = await showFolded()
    await frames(600)
    const line = link(outsideKey(4))
    const router = store.nodesByHostId.get(4)!
    const outside = store.outside!
    const points = line.points()
    expect([points[0], points[1]]).toEqual([router.x, router.y])
    expect([points[6], points[7]]).toEqual([outside.x, outside.y])
    expect(bowOf(points)).toBeCloseTo(0, 6)
  })
})

describe('the Purdue view on the canvas', () => {
  it('draws bands and no bubbles, and switches to bubbles and back', async () => {
    const store = await show('purdue')
    expect(drawn('bubble-')).toEqual([])
    expect(drawn('leg-')).toEqual([])
    expect(drawn('node-').length).toBe(7)
    const texts = stage()
      .find('Text')
      .map((t) => (t as Konva.Text).text())
    expect(texts).toContain('LEVEL 2 · SUPERVISORY')
    expect(texts).toContain('LEVEL 1 · BASIC CONTROL')

    await store.setViewMode('network')
    await frames(600)
    expect(drawn('bubble-').length).toBe(3)
    expect(drawn('leg-').length).toBe(3)
    const now = stage()
      .find('Text')
      .map((t) => (t as Konva.Text).text())
    expect(now).not.toContain('LEVEL 2 · SUPERVISORY')

    await store.setViewMode('purdue')
    await frames(600)
    expect(drawn('bubble-')).toEqual([])
    expect(drawn('leg-')).toEqual([])
  })
})

describe('trackpad and mouse', () => {
  function wheel(fields: Record<string, unknown>) {
    const s = stage()
    s.setPointersPositions({ clientX: 600, clientY: 400 })
    const evt = {
      deltaX: 0,
      deltaY: 0,
      deltaMode: 0,
      ctrlKey: false,
      metaKey: false,
      timeStamp: 0,
      preventDefault: vi.fn(),
      ...fields,
    }
    s.fire('wheel', { evt })
    return evt
  }

  it('pans with two fingers and zooms with a pinch about the pointer', async () => {
    await show()
    await frames(600)
    const s = stage()
    const before = { x: s.x(), y: s.y(), scale: s.scaleX() }

    const slide = wheel({ deltaX: 30, deltaY: -12, wheelDeltaY: 36, timeStamp: 10 })
    expect(slide.preventDefault).toHaveBeenCalled()
    expect(s.scaleX()).toBe(before.scale)
    expect({ x: s.x(), y: s.y() }).toEqual({ x: before.x - 30, y: before.y + 12 })

    const pointer = s.getPointerPosition()!
    const under = {
      x: (pointer.x - s.x()) / s.scaleX(),
      y: (pointer.y - s.y()) / s.scaleX(),
    }
    wheel({ deltaY: -20, wheelDeltaY: 120, ctrlKey: true, timeStamp: 20 })
    expect(s.scaleX()).toBeGreaterThan(before.scale)
    // What was under the pointer still is.
    expect(pointer.x - under.x * s.scaleX()).toBeCloseTo(s.x(), 6)
    expect(pointer.y - under.y * s.scaleX()).toBeCloseTo(s.y(), 6)
  })

  it('zooms with a mouse wheel and with the pinch WebKit reports', async () => {
    await show()
    await frames(600)
    const s = stage()
    const before = s.scaleX()
    wheel({ deltaY: -100, wheelDeltaY: 120, timeStamp: 5000 })
    expect(s.scaleX()).toBeCloseTo(before * 1.1, 9)

    const container = s.container()
    const gesture = (type: string, scale: number) => {
      const event = new Event(type, { cancelable: true })
      Object.assign(event, { scale, clientX: 500, clientY: 300 })
      container.dispatchEvent(event)
      return event
    }
    const from = s.scaleX()
    expect(gesture('gesturestart', 1).defaultPrevented).toBe(true)
    expect(gesture('gesturechange', 1.5).defaultPrevented).toBe(true)
    expect(s.scaleX()).toBeCloseTo(from * 1.5, 9)
    gesture('gesturechange', 0.5)
    expect(s.scaleX()).toBeCloseTo(from * 0.5, 9)
    gesture('gestureend', 0.5)
  })
})

describe('the outside as one node on the canvas', () => {
  function outsideText(name: 'title' | 'count'): string {
    return (group('outside').findOne(`.outside-${name}`) as Konva.Text).text()
  }

  function badgeText(key: string): string {
    return ((group(`badge-${key}`) as unknown as Konva.Label).getText() as Konva.Text).text()
  }

  it('draws a globe in place of the External bubble, and one line to it from the way out', async () => {
    const store = await showFolded()
    expect(drawn('bubble-')).toEqual(['bubble-net:10.0.1.0/24', 'bubble-net:10.0.2.0/24'])
    // No outside address is a device.
    expect(drawn('node-')).toEqual([1, 2, 3, 4, 5, 6].map((id) => `node-${id}`))
    expect(drawn('link-')).toEqual(
      [pairKey(5, 1), pairKey(5, 2), outsideKey(4)].map((key) => `link-${key}`).sort(),
    )
    // The line is the router's way out: no dashed leg beside it.
    expect(drawn('leg-')).toEqual(['leg-4>net:10.0.1.0/24', 'leg-4>net:10.0.2.0/24'])

    const at = store.outside!
    const outside = group('outside')
    expect(outside.position()).toEqual({ x: at.x, y: at.y })
    // A globe from plain shapes: an outline dashed like an outside address,
    // a meridian, the equator and two parallels.
    const outline = outside.findOne('.outside-line') as Konva.Circle
    expect(outline.dash()).toEqual([4, 3])
    expect(outline.stroke()).toBe(UI.textSecondary)
    expect(outside.find('Ellipse').length).toBe(1)
    expect(outside.find('Line').length).toBe(3)
    expect(outside.find('Image').length).toBe(0)
    expect(outsideText('title')).toBe('Outside')
    expect(outsideText('count')).toBe('2 addresses')

    // The one line runs from the router to the node, and says how many
    // conversations it stands for.
    const router = store.nodesByHostId.get(4)!
    const points = link(outsideKey(4)).points()
    expect(points.slice(0, 2)).toEqual([router.x, router.y])
    expect(points.slice(-2)).toEqual([at.x, at.y])
    expect(badgeText(outsideKey(4))).toBe('4')
  })

  it('draws a line per device that talks outside when no way out is known', async () => {
    const store = await showFolded(null)
    expect(drawn('link-').filter((id) => id.endsWith('>outside'))).toEqual(
      [1, 5, 6].map((id) => `link-${outsideKey(id)}`),
    )
    // The router is still known to lead there, and its leg ends on the globe.
    const leg = group('leg-4>external').findOne('.leg-line') as Konva.Line
    expect(leg.dash()).toEqual([5, 5])
    const [, , x, y] = leg.points()
    expect(Math.hypot(x - store.outside!.x, y - store.outside!.y)).toBeCloseTo(OUTSIDE_RADIUS, 6)
  })

  it('lights up for an address a search matches, a finding names or a highlight holds', async () => {
    const store = await showFolded()
    const highlights = useHighlightsStore()
    const outside = group('outside')
    const ring = outside.findOne('.node-ring') as Konva.Circle
    const halo = outside.findOne('.node-halo') as Konva.Circle
    const line = link(outsideKey(4))
    expect(ring.visible()).toBe(false)

    store.searchQuery = '1.1.1.1'
    await frames()
    expect(ring.visible()).toBe(true)
    expect(ring.stroke()).toBe(UI.accent)
    expect(outside.opacity()).toBe(1)
    expect(group('node-2').opacity()).toBeCloseTo(0.18)
    // A search about something else steps it back with the rest.
    store.searchQuery = '10.0.1.10'
    await frames()
    expect(ring.visible()).toBe(false)
    expect(outside.opacity()).toBeCloseTo(0.18)
    store.searchQuery = ''

    store.findings = [
      {
        id: 1,
        kind: 'outside-access',
        severity: 'high',
        title: 'Talks to the outside',
        detail: '',
        host_ids: [5, 7],
        connection_ids: [6],
      },
    ]
    store.activeFindingKey = findingKey(store.findings[0])
    await frames()
    expect(ring.visible()).toBe(true)
    expect(outside.opacity()).toBe(1)
    // The line that carries the conversation it names is lit, the rest fade.
    expect(line.opacity()).toBe(1)
    expect(link(pairKey(5, 2)).opacity()).toBeCloseTo(0.06)
    store.activeFindingKey = null

    // In a highlight: an address by itself, and a connection to another.
    highlights.list = [{ id: 3, name: 'Resolvers', note: '', host_ids: [10], links: [[5, 7]] }]
    highlights.show(3)
    await frames()
    expect(halo.visible()).toBe(true)
    expect(ring.stroke()).toBe(UI.accent)
    expect(line.stroke()).toBe(UI.accent)
    // The device that spoke and the one that carried it stay in the picture.
    expect(group('node-5').opacity()).toBe(1)
    expect(group('node-4').opacity()).toBe(1)
    expect(group('node-2').opacity()).toBeCloseTo(0.18)

    highlights.show(null)
    await frames()
    expect(halo.visible()).toBe(false)
    expect(ring.visible()).toBe(false)
    expect(outside.opacity()).toBe(1)
    expect(line.stroke()).not.toBe(UI.accent)
  })

  it('is what is brought into view for an address folded into it', async () => {
    const store = await showFolded()
    await frames(600)
    stage().position({ x: -9000, y: -9000 })
    store.focus([10])
    await frames(600)
    const at = group('outside').getAbsolutePosition()
    expect(at.x).toBeGreaterThan(300)
    expect(at.x).toBeLessThan(WIDTH)
    expect(at.y).toBeGreaterThan(0)
    expect(at.y).toBeLessThan(HEIGHT)
  })

  it('counts what the time window leaves, on its label and on its line', async () => {
    const store = await showFolded()
    const timeline = useTimelineStore()
    timeline.setFullRange(0, 100)
    const width = link(outsideKey(4)).strokeWidth()

    timeline.setFilterRange(0, 35)
    await frames()
    expect(outsideText('count')).toBe('1 address')
    expect(badgeText(outsideKey(4))).toBe('2')
    expect(link(outsideKey(4)).strokeWidth()).toBeLessThan(width)
    // The router stays, to start the line at.
    expect(drawn('node-')).toContain('node-4')

    store.toggleFamily('modbus')
    store.toggleFamily('it')
    await frames()
    expect(drawn('link-')).toEqual([])
    expect(outsideText('count')).toBe('0 addresses')
  })

  it('takes a new outside address in by its count and its line, and draws nothing new', async () => {
    const store = await showFolded()
    await frames(600)
    const s = stage()
    const view = { x: s.x(), y: s.y(), scale: s.scaleX() }
    const kept = {
      outside: group('outside'),
      at: group('outside').position(),
      line: link(outsideKey(4)),
      width: link(outsideKey(4)).strokeWidth(),
      nodes: drawn('node-'),
      bubbles: drawn('bubble-'),
    }

    const { hosts, connections } = talkative(4)
    hosts.push(host(12, '9.9.9.9', { is_external: true, network: null, networks: [], via: 4 }))
    connections.push(conn(9, 6, 12, { byte_count: 2_000_000 }))
    store.mergeGraph(copy(hosts), copy(connections), copy(NETWORKS))
    await frames(3000)

    expect(outsideText('count')).toBe('3 addresses')
    expect(badgeText(outsideKey(4))).toBe('5')
    expect(link(outsideKey(4))).toBe(kept.line)
    expect(kept.line.strokeWidth()).toBeGreaterThan(kept.width)
    expect(group('outside')).toBe(kept.outside)
    expect(kept.outside.position()).toEqual(kept.at)
    expect(drawn('node-')).toEqual(kept.nodes)
    expect(drawn('bubble-')).toEqual(kept.bubbles)
    expect(drawn('link-').length).toBe(3)
    expect({ x: s.x(), y: s.y(), scale: s.scaleX() }).toEqual(view)
  })

  it('is carried like a bubble, its line following, and remembered where it was dropped', async () => {
    const store = await showFolded()
    await frames(600)
    const dragged = group('outside')
    const from = dragged.position()
    const to = { x: from.x + 900, y: from.y - 650 }
    backend.calls = []

    dragged.fire('dragstart')
    dragged.position(to)
    dragged.fire('dragmove')
    expect({ x: store.outside!.x, y: store.outside!.y }).toEqual(to)
    expect(link(outsideKey(4)).points().slice(-2)).toEqual([to.x, to.y])

    dragged.fire('dragend')
    await frames(5000)
    expect(dragged.position()).toEqual(to)
    // The router went along a little: it sits between its networks and it.
    const router = store.nodesByHostId.get(4)!
    expect(link(outsideKey(4)).points().slice(0, 2)).toEqual([router.x, router.y])
    expect(backend.calls).toContain('save_bubble_positions')
  })

  it('opens into the External bubble and folds back from its title, in place', async () => {
    const store = await showFolded()
    await frames(600)
    const kept = group('node-5')
    store.selectNode(1)
    // Looking somewhere else entirely when it opens.
    stage().position({ x: -9000, y: -9000 })

    store.setCollapseExternal(false)
    await frames(5000)
    expect(stage().findOne('#outside')).toBeUndefined()
    expect(drawn('bubble-')).toContain('bubble-external')
    expect(drawn('node-')).toEqual([1, 10, 2, 3, 4, 5, 6, 7].map((id) => `node-${id}`))
    expect(drawn('link-')).toContain(`link-${pairKey(6, 7)}`)
    expect(drawn('link-')).not.toContain(`link-${outsideKey(4)}`)
    expect(drawn('leg-')).toContain('leg-4>external')
    expect(group('node-5')).toBe(kept)
    const external = store.bubbles.find((b) => b.key === 'external')!
    expect(group('bubble-external').position()).toEqual({ x: external.x, y: external.y })
    // The networks gave way to the bubble, and the view was framed once
    // they had: every bubble is inside the window, not where it used to be.
    for (const id of drawn('bubble-')) {
      const box = group(id).getClientRect()
      expect(box.x).toBeGreaterThanOrEqual(0)
      expect(box.y).toBeGreaterThanOrEqual(0)
      expect(box.x + box.width).toBeLessThanOrEqual(WIDTH)
      expect(box.y + box.height).toBeLessThanOrEqual(HEIGHT)
    }

    // Only this bubble's title carries the way back.
    expect(group('bubble-net:10.0.1.0/24').findOne('.bubble-collapse')).toBeUndefined()
    const collapse = group('bubble-external').findOne('.bubble-collapse') as Konva.Text
    expect(collapse.text()).toBe('Collapse')
    click(collapse)
    await frames(5000)
    expect(store.collapseExternal).toBe(true)
    expect(drawn('bubble-')).not.toContain('bubble-external')
    expect(drawn('node-')).not.toContain('node-7')
    expect(group('outside').position()).toEqual({ x: store.outside!.x, y: store.outside!.y })
    expect(drawn('link-')).toContain(`link-${outsideKey(4)}`)
    // That click was the control's, not one on the bubble behind it.
    expect(store.selectedNodeId).toBe(1)
  })

  it('goes with its lines when the legend switches it off', async () => {
    const store = await showFolded(null)
    store.toggleBand('external')
    await frames()
    expect(stage().findOne('#outside')).toBeUndefined()
    expect(drawn('link-').some((id) => id.endsWith('>outside'))).toBe(false)
    expect(drawn('leg-')).not.toContain('leg-4>external')
    expect(drawn('node-')).toContain('node-6')

    store.toggleBand('external')
    await frames()
    expect(group('outside').position()).toEqual({ x: store.outside!.x, y: store.outside!.y })
    expect(drawn('link-').filter((id) => id.endsWith('>outside')).length).toBe(3)
  })

  it('opens its panel on a click, and on a click on a line that of the line', async () => {
    const store = await showFolded()
    const ring = group('outside').findOne('.node-ring') as Konva.Circle
    click(group('outside'))
    await frames()
    expect(store.selectedOutside).toBe('all')
    expect(ring.visible()).toBe(true)
    expect(ring.stroke()).toBe(UI.selection)
    click(group('outside'))
    expect(store.selectedOutside).toBeNull()

    click(link(outsideKey(4)))
    await frames()
    expect(store.selectedOutside).toBe(4)
    expect(link(outsideKey(4)).stroke()).toBe(UI.selection)
    expect(ring.visible()).toBe(false)

    // An address opened from its list is somewhere in it.
    store.openOutsideAddress(7)
    await frames()
    expect(ring.visible()).toBe(true)

    // There is nothing of it to add to a highlight: while one is being
    // added to, a click on it still opens the panel.
    const highlights = useHighlightsStore()
    highlights.list = [{ id: 3, name: 'Path', note: '', host_ids: [], links: [] }]
    highlights.edit(3)
    store.clearSelection()
    click(group('outside'))
    expect(store.selectedOutside).toBe('all')
    expect(highlights.list[0]).toMatchObject({ host_ids: [], links: [] })
  })

  it('shows the way out of a selected device: the line that carries it, and its carrier', async () => {
    const store = await showFolded()
    const line = link(outsideKey(4))
    const other = link(pairKey(5, 2))
    const base = { width: line.strokeWidth(), opacity: line.opacity() }
    const routerRing = group('node-4').findOne('.node-ring') as Konva.Circle
    expect(base.opacity).toBeLessThan(1)

    // Device 6 talks to nothing but an outside address.
    click(group('node-6'))
    await frames()
    expect(line.strokeWidth()).toBeGreaterThan(base.width)
    expect(line.opacity()).toBe(1)
    expect(routerRing.visible()).toBe(true)
    expect(routerRing.stroke()).toBe(UI.accent)
    expect(other.opacity()).toBe(base.opacity)

    // Its own links stand out the same way.
    click(group('node-5'))
    await frames()
    expect(other.opacity()).toBe(1)
    expect(line.opacity()).toBe(1)

    // A device that says nothing to the outside leaves the line as it was.
    click(group('node-2'))
    await frames()
    expect(line.strokeWidth()).toBe(base.width)
    expect(line.opacity()).toBe(base.opacity)
    expect(routerRing.visible()).toBe(false)
    expect(other.opacity()).toBe(1)

    store.clearSelection()
    await frames()
    expect(other.opacity()).toBe(base.opacity)
  })

  it('says the other ranges of a network in its title where there is room', async () => {
    const session = site()
    for (let id = 30; id < 40; id++) session.hosts.push(host(id, `10.0.2.${id}`))
    const store = useTopologyStore()
    store.buildGraph(session.hosts, session.connections, [
      { ...NETWORKS[0], also: ['fd00:1::/64'] },
      { ...NETWORKS[1], also: ['fd00:2::/64'] },
    ])
    wrapper = mount(TopologyCanvas)
    await frames()
    const also = (key: string) => group(`bubble-${key}`).findOne('.bubble-also') as Konva.Text
    const wide = also('net:10.0.2.0/24')
    expect(wide.visible()).toBe(true)
    expect(wide.text()).toBe('fd00:2::/64')
    expect(wide.fill()).toBe(UI.textMuted)
    // A small bubble with a long name leaves them to the legend.
    expect(also('net:10.0.1.0/24').visible()).toBe(false)
  })
})

describe('selecting several', () => {
  it('adds and takes out with Shift, Ctrl, and on macOS Cmd; a plain click selects just one', async () => {
    const store = await show()
    const selected = () => [...store.selectedNodeIds]

    click(group('node-1'))
    expect(selected()).toEqual([1])
    click(group('node-2'), { shiftKey: true })
    expect(selected()).toEqual([1, 2])
    click(group('node-3'), { ctrlKey: true })
    expect(selected()).toEqual([1, 2, 3])
    // Off macOS the key Cmd sits on is not one that selects.
    click(group('node-5'), { metaKey: true })
    expect(selected()).toEqual([5])

    platform.mac = true
    click(group('node-1'), { metaKey: true })
    expect(selected()).toEqual([5, 1])
    click(link(pairKey(5, 1)), { metaKey: true })
    expect([...store.selectedLinkKeys]).toEqual([pairKey(5, 1)])
    expect(store.selectionCount).toBe(3)
    click(group('node-5'), { metaKey: true })
    expect(selected()).toEqual([1])
    // Ctrl still counts there: it is the name the gesture goes by.
    click(link(pairKey(5, 2)), { ctrlKey: true })
    expect(store.selectionCount).toBe(3)
    click(link(pairKey(5, 2)), { shiftKey: true })
    expect([...store.selectedLinkKeys]).toEqual([pairKey(5, 1)])

    // Everything selected shows it, and nothing has the panel to itself.
    await frames()
    const ring = group('node-1').findOne('.node-ring') as Konva.Circle
    expect(ring.visible()).toBe(true)
    expect(ring.stroke()).toBe(UI.selection)
    expect(link(pairKey(5, 1)).stroke()).toBe(UI.selection)
    expect(link(pairKey(5, 2)).stroke()).not.toBe(UI.selection)
    expect(store.selectedSeveral).toBe(true)
    expect(store.selectedNodeId).toBeNull()
    expect(store.selectedLinkKey).toBeNull()

    click(group('node-2'), { shiftKey: true })
    await frames()
    expect((group('node-2').findOne('.node-ring') as Konva.Circle).visible()).toBe(true)

    // A plain click on one of them selects it alone.
    click(group('node-2'))
    expect(selected()).toEqual([2])
    expect(store.selectedLinkKeys.size).toBe(0)
    expect(store.selectedNodeId).toBe(2)
  })

  it('clears on a plain click on empty canvas, and keeps the selection on one that missed', async () => {
    const store = await show()
    click(group('node-1'))
    click(group('node-2'), { shiftKey: true })

    click(stage(), { shiftKey: true })
    click(group('bubble-net:10.0.1.0/24'), { ctrlKey: true })
    expect(store.selectionCount).toBe(2)

    click(group('bubble-net:10.0.1.0/24'))
    expect(store.selectionCount).toBe(0)
    click(group('node-1'))
    click(group('node-2'), { shiftKey: true })
    click(stage())
    expect(store.selectionCount).toBe(0)
  })

  it('takes a Ctrl-click on macOS from the context menu it asks for, once', async () => {
    platform.mac = true
    const store = await show()
    const selected = () => [...store.selectedNodeIds]
    click(group('node-1'))

    const asked = contextMenu(group('node-2'))
    expect(asked.preventDefault).toHaveBeenCalled()
    expect(selected()).toEqual([1, 2])
    // An engine that sends the click as well means the same press by it.
    click(group('node-2'), { ctrlKey: true })
    expect(selected()).toEqual([1, 2])
    // One that never does loses nothing: the next press is a new one.
    contextMenu(group('node-3'))
    expect(selected()).toEqual([1, 2, 3])
    contextMenu(group('node-3'))
    expect(selected()).toEqual([1, 2])

    contextMenu(link(pairKey(5, 2)))
    expect([...store.selectedLinkKeys]).toEqual([pairKey(5, 2)])

    // On empty canvas and on a bubble the menu is held back all the same,
    // and what is selected stays.
    expect(contextMenu(stage()).preventDefault).toHaveBeenCalled()
    expect(contextMenu(group('bubble-external')).preventDefault).toHaveBeenCalled()
    expect(store.selectionCount).toBe(3)

    // While a highlight is being added to, it adds to that.
    const highlights = useHighlightsStore()
    highlights.list = [{ id: 3, name: 'Path', note: '', host_ids: [], links: [] }]
    highlights.edit(3)
    contextMenu(group('node-6'))
    await frames()
    expect(highlights.list[0].host_ids).toEqual([6])
    expect(store.selectionCount).toBe(3)
  })

  it('leaves the context menu to the system anywhere but macOS', async () => {
    const store = await show()
    click(group('node-1'))
    const asked = contextMenu(group('node-2'))
    expect(asked.preventDefault).not.toHaveBeenCalled()
    expect([...store.selectedNodeIds]).toEqual([1])
  })

  it('keeps the Outside node out of a selection of several', async () => {
    const store = await showFolded()
    click(group('node-1'))
    click(group('node-2'), { shiftKey: true })

    // It cannot be added to what is selected, and does not take its place.
    click(group('outside'), { shiftKey: true })
    click(link(outsideKey(4)), { shiftKey: true })
    expect(store.selectedOutside).toBeNull()
    expect([...store.selectedNodeIds]).toEqual([1, 2])

    // A plain click selects it alone.
    click(group('outside'))
    expect(store.selectedOutside).toBe('all')
    expect(store.selectionCount).toBe(0)
    // And adding a device from there starts over with the device.
    click(group('node-1'), { shiftKey: true })
    expect(store.selectedOutside).toBeNull()
    expect([...store.selectedNodeIds]).toEqual([1])

    // With nothing selected, a click with a key held is a click on it.
    store.clearSelection()
    click(group('outside'), { shiftKey: true })
    expect(store.selectedOutside).toBe('all')
  })
})
