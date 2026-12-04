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

import TopologyCanvas from './TopologyCanvas.vue'
import { useTopologyStore, pairKey } from '@/stores/topology'
import { useHighlightsStore } from '@/stores/highlights'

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
  { cidr: '10.0.1.0/24', name: 'Control', also: [], origin: 'declared', devices: 4 },
  { cidr: '10.0.2.0/24', name: null, also: [], origin: 'inferred', devices: 3 },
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

/** Let watchers run and the layout loop take its frames. */
async function frames(ms = 100) {
  await nextTick()
  await vi.advanceTimersByTimeAsync(ms)
  await nextTick()
}

async function show(view: 'network' | 'purdue' = 'network') {
  const store = useTopologyStore()
  store.viewMode = view
  const { hosts, connections } = site()
  store.buildGraph(hosts, connections, NETWORKS)
  wrapper = mount(TopologyCanvas)
  await frames()
  return store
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

    group('node-2').fire('click')
    expect(store.selectedNodeId).toBe(2)
    store.clearSelection()

    highlights.edit(3)
    await frames()
    group('node-2').fire('click')
    stage()
      .findOne(`#link-${pairKey(6, 7)}`)!
      .fire('click')
    await frames()
    expect(store.selectedNodeId).toBeNull()
    expect(store.selectedLinkKey).toBeNull()
    expect(highlights.list[0].host_ids).toEqual([2])
    expect(highlights.list[0].links).toEqual([[6, 7]])
    expect(group('node-2').findOne('.node-halo')?.visible()).toBe(true)

    // A click on a bubble's disc clears the selection, like empty canvas.
    highlights.edit(null)
    store.selectNode(1)
    group('bubble-external').fire('click')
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
