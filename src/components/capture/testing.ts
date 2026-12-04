/**
 * A stand-in for the capture backend, for the tests beside it: a ring of
 * packet rows that answers `get_packets` the way the core's ring does, a
 * status built from it, ticks delivered the way the shell emits them, and
 * just enough layout for a list that scrolls.
 */
import { nextTick } from 'vue'
import { flushPromises } from '@vue/test-utils'
import type {
  CaptureState,
  CaptureStatus,
  PacketDetail,
  PacketPage,
  PacketRow,
} from '@/types/capture'
import type { ImportResult } from '@/types/network'
import { emptyDecoded, emptySkipped } from '@/utils/skipped'

interface Call {
  command: string
  args: Record<string, unknown>
}

export const backend = {
  ring: [] as PacketRow[],
  capacity: 200_000,
  nextNo: 1,
  seq: 0,
  startedAt: 1_700_000_000,
  state: 'running' as CaptureState,
  calls: [] as Call[],
  /** Pages asked for and not yet answered, and the most there ever were. */
  pagesOut: 0,
  mostPagesOut: 0,
  /** While set, answers wait for it. */
  held: null as Promise<void> | null,
  listeners: new Map<string, (event: { payload: unknown }) => void>(),
}

export function resetBackend() {
  backend.ring = []
  backend.capacity = 200_000
  backend.nextNo = 1
  backend.seq = 0
  backend.startedAt = 1_700_000_000
  backend.state = 'running'
  backend.calls = []
  backend.pagesOut = 0
  backend.mostPagesOut = 0
  backend.held = null
  backend.listeners.clear()
}

// What crosses the IPC boundary is JSON: every answer is a fresh object.
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

/** Read `count` more frames off the wire into the ring, which drops its
 *  oldest rows once it is full. */
export function capture(count: number, protocol = 'TCP') {
  for (let i = 0; i < count; i++) {
    const no = backend.nextNo++
    backend.ring.push({
      no,
      timestamp: backend.startedAt + no / 100,
      src: `10.0.0.${no % 5}`,
      dst: '10.0.0.9',
      protocol,
      app_protocol: null,
      length: 60 + (no % 7),
      info: `frame ${no}`,
    })
  }
  backend.ring.splice(0, Math.max(0, backend.ring.length - backend.capacity))
}

const counts = (): ImportResult => ({
  frames_read: backend.nextNo - 1,
  packet_count: backend.nextNo - 1,
  decoded: { ...emptyDecoded(), ipv4: backend.nextNo - 1 },
  skipped: emptySkipped(),
  host_count: 6,
  connection_count: 5,
  time_range: [backend.startedAt, backend.startedAt + backend.nextNo / 100],
})

export function status(): CaptureStatus {
  return {
    seq: backend.seq,
    state: backend.state,
    interface: 'en0',
    linktype: 'EN10MB',
    promiscuous: true,
    started_at: backend.startedAt,
    stopped_at: backend.state === 'running' ? null : backend.startedAt + 60,
    counts: counts(),
    bytes: (backend.nextNo - 1) * 64,
    pps: 40,
    kernel_received: backend.nextNo - 1,
    kernel_dropped: 0,
    if_dropped: 0,
    app_dropped: 0,
    ring_total: backend.ring.length,
    ring_first_no: backend.ring[0]?.no ?? backend.nextNo,
    protocol_counts: [['TCP', backend.nextNo - 1]],
    last_analysis_ms: 1,
    error: null,
  }
}

/** A batch was committed: the status moves on and the window is told. */
export function tick(): CaptureStatus {
  backend.seq += 1
  const next = status()
  backend.listeners.get('capture-tick')?.({ payload: copy(next) })
  return next
}

/** The capture thread ends: one more status, no longer running. */
export function finish(state: CaptureState = 'stopped'): CaptureStatus {
  backend.state = state
  return tick()
}

/** Another capture starts: frame numbers begin at one again. */
export function restart(): CaptureStatus {
  backend.ring = []
  backend.nextNo = 1
  backend.seq = 0
  backend.startedAt += 600
  backend.state = 'running'
  return status()
}

function page(offset: number, limit: number, query: string | null): PacketPage {
  const needle = query?.trim().toLowerCase() ?? ''
  const matching =
    needle === ''
      ? backend.ring
      : backend.ring.filter((row) =>
          [row.src, row.dst, row.protocol, row.info].some((text) =>
            text.toLowerCase().includes(needle),
          ),
        )
  return {
    total: matching.length,
    first_no: backend.ring[0]?.no ?? backend.nextNo,
    offset,
    rows: matching.slice(offset, offset + limit),
  }
}

function detail(no: number): PacketDetail {
  const row = backend.ring.find((r) => r.no === no)
  if (!row) throw { code: 'pcap', message: `capture error: packet ${no} has left the buffer` }
  return {
    no,
    timestamp: row.timestamp,
    length: row.length,
    captured: row.length,
    protocol: row.protocol,
    info: row.info,
    sections: [{ title: 'Frame', rows: [['Number', String(no)]] }],
  }
}

function answer(command: string, args: Record<string, unknown>): unknown {
  switch (command) {
    case 'get_packets':
      return page(args.offset as number, args.limit as number, args.query as string | null)
    case 'get_packet_detail':
      return detail(args.no as number)
    case 'capture_status':
      return null
    case 'start_capture':
      return restart()
    case 'stop_capture':
      // The last batch's tick and the one that says it is over.
      backend.state = 'stopped'
      backend.seq += 2
      return status()
    case 'list_interfaces':
      return [{ name: 'en0', description: null, addresses: [], is_up: true, is_loopback: false }]
    case 'get_project':
      return null
    default:
      throw new Error(`unexpected command ${command}`)
  }
}

/** What the tests mock `invoke` with. The answer is worked out when the
 *  question arrives, as the backend would, and delivered when allowed. */
export async function invoke(
  command: string,
  args: Record<string, unknown> = {},
): Promise<unknown> {
  backend.calls.push({ command, args })
  const paging = command === 'get_packets'
  if (paging) backend.mostPagesOut = Math.max(backend.mostPagesOut, ++backend.pagesOut)
  try {
    const result = copy(answer(command, args))
    await (backend.held ?? Promise.resolve())
    return result
  } finally {
    if (paging) backend.pagesOut -= 1
  }
}

/** What the tests mock `listen` with. */
export async function listen(name: string, handler: (event: { payload: unknown }) => void) {
  backend.listeners.set(name, handler)
  return () => backend.listeners.delete(name)
}

/** Keep every answer back until the returned function is called. */
export function holdAnswers(): () => void {
  let release = () => {}
  backend.held = new Promise<void>((resolve) => {
    release = resolve
  })
  return () => {
    backend.held = null
    release()
  }
}

/** The pages asked for since `from` calls had been made. */
export function pagesSince(from: number): Record<string, unknown>[] {
  return backend.calls
    .slice(from)
    .filter((call) => call.command === 'get_packets')
    .map((call) => call.args)
}

/** Let answers arrive, frames run and the page redraw. */
export async function settle() {
  for (let i = 0; i < 4; i++) {
    await flushPromises()
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
  await nextTick()
}

// ── Layout ──────────────────────────────────────────────────────────────────

const resizeCallbacks = new Set<() => void>()

/** Stands in for `ResizeObserver`, which happy-dom never calls back. */
export class FakeResizeObserver {
  constructor(private readonly callback: () => void) {}
  observe() {
    resizeCallbacks.add(this.callback)
  }
  disconnect() {
    resizeCallbacks.delete(this.callback)
  }
}

/**
 * happy-dom lays nothing out. This gives a scroll box the three things the
 * packet list reads of it: a height, a scroll position kept within the
 * content as a browser keeps it, and a scroll event when that position
 * moves. The content's height is the inline height of the box's first child.
 */
export function giveLayout(viewport: HTMLElement, height: number) {
  let box = height
  let top = 0
  const limit = () => {
    const content = viewport.firstElementChild
    const tall = content instanceof HTMLElement ? parseFloat(content.style.height) || 0 : 0
    return Math.max(0, tall - box)
  }
  Object.defineProperty(viewport, 'clientHeight', { configurable: true, get: () => box })
  Object.defineProperty(viewport, 'scrollTop', {
    configurable: true,
    get: () => Math.min(top, limit()),
    set: (value: number) => {
      const next = Math.max(0, Math.min(value, limit()))
      if (next === top) return
      top = next
      viewport.dispatchEvent(new Event('scroll'))
    },
  })
  const resize = (next: number) => {
    box = next
    for (const callback of resizeCallbacks) callback()
  }
  resize(height)
  return { resize }
}
