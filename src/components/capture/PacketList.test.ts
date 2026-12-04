import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, type Component } from 'vue'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'

const spies = vi.hoisted(() => ({
  refreshLive: vi.fn<(withHistogram: boolean) => Promise<void>>(async () => {}),
  refreshProject: vi.fn<() => Promise<void>>(async () => {}),
}))

vi.mock('@tauri-apps/api/core', async () => ({ invoke: (await import('./testing')).invoke }))
vi.mock('@tauri-apps/api/event', async () => ({ listen: (await import('./testing')).listen }))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }))
// What the topology and the project fetch on a refresh is not this test's
// business; that they are asked to, and how often, is.
vi.mock('@/composables/useTauri', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/composables/useTauri')>()
  return { ...actual, useTauri: () => ({ ...actual.useTauri(), ...spies }) }
})

import PacketList from './PacketList.vue'
import CaptureView from './CaptureView.vue'
import { useLiveCapture } from '@/composables/useLiveCapture'
import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import {
  backend,
  capture,
  FakeResizeObserver,
  giveLayout,
  holdAnswers,
  pagesSince,
  resetBackend,
  settle,
  status,
  tick,
} from './testing'

const ROW = 22
/** Ten rows on screen, and twenty drawn beyond each edge. */
const HEIGHT = 10 * ROW

/** A component fed by the real tick listener, as the app's root feeds it. */
function withTicks(component: Component) {
  return defineComponent({
    setup() {
      useLiveCapture()
      return () => h(component)
    },
  })
}

/** The list alone, and the whole capture tab: toolbar, counters, filter
 *  field, list and detail. */
const ListHost = withTicks(PacketList)
const TabHost = withTicks(CaptureView)

const mounted: VueWrapper[] = []

/** A capture that has read `frames` frames, with the list on screen. */
async function open(options: { frames?: number; host?: Component } = {}) {
  const store = useCaptureStore()
  capture(options.frames ?? 500)
  store.applyStatus(status())
  const wrapper = mount(options.host ?? ListHost, { attachTo: document.body })
  mounted.push(wrapper)
  await settle()
  const viewport = wrapper.find<HTMLElement>('[tabindex="0"]').element
  const layout = giveLayout(viewport, HEIGHT)
  await settle()
  return { wrapper, viewport, layout, store }
}

/** The block the drawn rows sit in, when there are rows. */
function block(viewport: HTMLElement): HTMLElement | null {
  const el = viewport.firstElementChild?.firstElementChild
  return el instanceof HTMLElement ? el : null
}

/** The rows drawn with a packet in them, by frame number. */
function drawn(viewport: HTMLElement): Map<number, HTMLElement> {
  const rows = new Map<number, HTMLElement>()
  for (const el of viewport.querySelectorAll<HTMLElement>('[data-no]')) {
    rows.set(Number(el.dataset.no), el)
  }
  return rows
}

/** Places drawn with no packet in them. */
function blanks(viewport: HTMLElement): number {
  return [...(block(viewport)?.children ?? [])].filter((el) => !el.hasAttribute('data-no')).length
}

function numbers(viewport: HTMLElement): number[] {
  return [...drawn(viewport).keys()]
}

/** How far the list can scroll. */
function endTop(viewport: HTMLElement): number {
  const spacer = viewport.firstElementChild
  const tall = spacer instanceof HTMLElement ? parseFloat(spacer.style.height) || 0 : 0
  return Math.max(0, tall - HEIGHT)
}

/** Where a row is on screen, in pixels from the top of the list's box. */
function screenY(viewport: HTMLElement, row: HTMLElement): number {
  const rows = block(viewport)
  if (!rows) throw new Error('no rows are drawn')
  return parseFloat(rows.style.top) + [...rows.children].indexOf(row) * ROW - viewport.scrollTop
}

/**
 * Watch the list's page for the two things a flash is made of: a change to
 * a row that stays (its text, its classes, its children), and a place drawn
 * with nothing in it.
 */
function watchRows(viewport: HTMLElement) {
  const records: MutationRecord[] = []
  const observer = new MutationObserver((list) => records.push(...list))
  observer.observe(viewport, {
    subtree: true,
    childList: true,
    characterData: true,
    attributes: true,
  })
  const rowOf = (node: Node) =>
    (node instanceof Element ? node : node.parentElement)?.closest('[data-no]') ?? null
  return {
    stop() {
      records.push(...observer.takeRecords())
      observer.disconnect()
      const touched = records
        .filter((record) => rowOf(record.target)?.isConnected === true)
        .map((record) => {
          const what = record.attributeName ?? record.type
          return `${what} of frame ${rowOf(record.target)?.getAttribute('data-no')}`
        })
      const blank = records
        .flatMap((record) => [...record.addedNodes])
        .filter((node) => node instanceof HTMLElement && node.parentElement === block(viewport))
        .filter((node) => !(node as HTMLElement).hasAttribute('data-no'))
      return { touched, blank: blank.length, changes: records.length }
    },
  }
}

/** Every row drawn before is, if still drawn, the same node saying the same. */
function expectSameRows(
  before: Map<number, HTMLElement>,
  texts: Map<number, string>,
  now: Map<number, HTMLElement>,
) {
  let kept = 0
  for (const [no, el] of before) {
    const current = now.get(no)
    if (!current) continue
    kept += 1
    expect(current, `frame ${no} is the same node`).toBe(el)
    expect(current.textContent, `frame ${no} reads the same`).toBe(texts.get(no))
  }
  return kept
}

/** A button by the label it shows. Start and Stop also hold their widest
 *  label, unseen, to keep their size. */
function button(wrapper: VueWrapper, label: string) {
  return wrapper.findAll('button').find((b) => {
    const shown = b.find('span:not([aria-hidden])')
    return b.text() === label || (shown.exists() && shown.text() === label)
  })
}

function textsOf(rows: Map<number, HTMLElement>): Map<number, string> {
  return new Map([...rows].map(([no, el]) => [no, el.textContent ?? '']))
}

async function press(viewport: HTMLElement, key: string) {
  viewport.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }))
  await settle()
}

/** Read `count` more frames, every third of them Modbus and the rest TCP. */
function mixed(count: number) {
  for (let i = 0; i < count; i++) capture(1, backend.nextNo % 3 === 0 ? 'Modbus' : 'TCP')
}

beforeEach(() => {
  setActivePinia(createPinia())
  resetBackend()
  spies.refreshLive.mockClear()
  spies.refreshProject.mockClear()
  vi.stubGlobal('ResizeObserver', FakeResizeObserver)
  useAppStore().activeView = 'capture'
})

afterEach(() => {
  for (const wrapper of mounted.splice(0)) wrapper.unmount()
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
})

describe('the packet list while a capture runs', () => {
  it('opens on the newest frames', async () => {
    const { viewport, store } = await open()
    expect(store.total).toBe(500)
    expect(numbers(viewport)).toEqual(Array.from({ length: 30 }, (_, i) => 471 + i))
    expect(blanks(viewport)).toBe(0)
    expect(viewport.scrollTop).toBe(endTop(viewport))
  })

  it('adds the rows a tick brings and leaves every other row alone', async () => {
    const { viewport, store } = await open()
    const before = drawn(viewport)
    const texts = textsOf(before)
    const calls = backend.calls.length
    const watching = watchRows(viewport)

    // The tick has arrived and its rows are asked for, but not here yet.
    const release = holdAnswers()
    capture(20)
    tick()
    await settle()
    expect(drawn(viewport)).toEqual(before)
    expect(blanks(viewport)).toBe(0)
    expect(store.total).toBe(500)

    release()
    await settle()
    const now = drawn(viewport)
    expect(store.total).toBe(520)
    expect(numbers(viewport)).toEqual(Array.from({ length: 30 }, (_, i) => 491 + i))
    // Frames 491 to 500 were on screen before and are the same nodes now.
    expect(expectSameRows(before, texts, now)).toBe(10)
    expect(watching.stop()).toMatchObject({ touched: [], blank: 0 })
    // One question for the tick, and only for the rows that are new.
    expect(pagesSince(calls)).toEqual([{ offset: 500, limit: 84, query: null }])
  })

  it('stays on the newest frame while following', async () => {
    const { viewport, store } = await open()
    for (let i = 0; i < 5; i++) {
      capture(7 + i * 40)
      tick()
      await settle()
      expect(store.follow).toBe(true)
      expect(viewport.scrollTop).toBe(endTop(viewport))
      expect(Math.max(...numbers(viewport))).toBe(backend.nextNo - 1)
      expect(blanks(viewport)).toBe(0)
    }
  })

  it('stays exactly where the user scrolled to, and asks the backend nothing', async () => {
    const { wrapper, viewport, store } = await open()
    viewport.scrollTop = 100 * ROW
    await settle()
    expect(store.follow).toBe(false)
    expect(numbers(viewport)).toEqual(Array.from({ length: 50 }, (_, i) => 81 + i))

    const before = drawn(viewport)
    const texts = textsOf(before)
    const calls = backend.calls.length
    const watching = watchRows(viewport)
    for (let i = 0; i < 4; i++) {
      capture(150)
      tick()
      await settle()
    }
    expect(viewport.scrollTop).toBe(100 * ROW)
    expect(expectSameRows(before, texts, drawn(viewport))).toBe(50)
    expect(watching.stop()).toMatchObject({ touched: [], blank: 0 })
    expect(pagesSince(calls)).toEqual([])
    // The list did grow underneath: the way back to the newest is offered.
    expect(store.total).toBe(1100)
    const jump = button(wrapper, 'Jump to latest')
    expect(jump).toBeDefined()

    await jump?.trigger('click')
    await settle()
    expect(store.follow).toBe(true)
    expect(viewport.scrollTop).toBe(endTop(viewport))
    expect(Math.max(...numbers(viewport))).toBe(1100)
    expect(blanks(viewport)).toBe(0)
  })

  it('follows again once the user scrolls back down to the end', async () => {
    const { viewport, store } = await open()
    viewport.scrollTop = endTop(viewport) - 3 * ROW
    await settle()
    expect(store.follow).toBe(false)
    viewport.scrollTop = endTop(viewport)
    await settle()
    expect(store.follow).toBe(true)
  })

  it('draws nothing new for a tick on a quiet wire', async () => {
    const { viewport } = await open()
    const calls = backend.calls.length
    const watching = watchRows(viewport)
    tick()
    tick()
    await settle()
    expect(watching.stop().changes).toBe(0)
    expect(pagesSince(calls)).toEqual([])
  })

  it('asks one question at a time, however far the answers fall behind', async () => {
    const { viewport, store } = await open()
    const calls = backend.calls.length
    const release = holdAnswers()
    for (let i = 0; i < 6; i++) {
      capture(25)
      tick()
      await settle()
    }
    // Six ticks, one question out, the rest folded into the next.
    expect(pagesSince(calls)).toHaveLength(1)
    release()
    await settle()
    expect(pagesSince(calls)).toHaveLength(2)
    expect(backend.mostPagesOut).toBe(1)
    expect(store.total).toBe(650)
    expect(Math.max(...numbers(viewport))).toBe(650)
    expect(blanks(viewport)).toBe(0)
  })

  it('asks nothing while the tab is hidden, and catches up when it shows', async () => {
    const { viewport, layout, store } = await open()
    layout.resize(0)
    await settle()
    const calls = backend.calls.length
    for (let i = 0; i < 3; i++) {
      capture(100)
      tick()
      await settle()
    }
    expect(pagesSince(calls)).toEqual([])

    layout.resize(HEIGHT)
    await settle()
    expect(pagesSince(calls)).toHaveLength(1)
    expect(store.total).toBe(800)
    expect(viewport.scrollTop).toBe(endTop(viewport))
    expect(Math.max(...numbers(viewport))).toBe(800)
  })

  it('keeps the selected row selected', async () => {
    const { viewport, store } = await open()
    const row = drawn(viewport).get(495)
    row?.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await settle()
    expect(store.selectedNo).toBe(495)
    expect(row?.className).toContain('bg-accent/20')

    capture(4)
    tick()
    await settle()
    expect(store.selectedNo).toBe(495)
    expect(drawn(viewport).get(495)).toBe(row)
    expect(row?.className).toContain('bg-accent/20')
  })

  it('moves the selection with the arrow keys', async () => {
    const { viewport, store } = await open()
    drawn(viewport)
      .get(495)
      ?.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await settle()
    await press(viewport, 'ArrowUp')
    expect(store.selectedNo).toBe(494)
    expect(store.follow).toBe(false)
  })

  it('starts the arrow keys from the edge of the screen when nothing is selected', async () => {
    const { viewport, store } = await open()
    await press(viewport, 'ArrowUp')
    expect(store.selectedNo).toBe(500)
    store.selectedNo = null
    await press(viewport, 'ArrowDown')
    expect(store.selectedNo).toBe(491)
  })
})

describe('the packet list once the ring is full', () => {
  // The ring keeps the newest 400 frames here; the real one keeps 200,000.
  async function openFull() {
    backend.capacity = 400
    return open({ frames: 400 })
  }

  it('keeps the same rows under the eye while the ring drops its oldest', async () => {
    const { viewport, store } = await openFull()
    viewport.scrollTop = 200 * ROW
    await settle()
    const before = drawn(viewport)
    const texts = textsOf(before)
    const anchor = before.get(205)
    if (!anchor) throw new Error('frame 205 should be drawn')
    const y = screenY(viewport, anchor)
    const calls = backend.calls.length
    const watching = watchRows(viewport)

    capture(30)
    tick()
    await settle()
    // Thirty frames left the front. The list is as long as before, the rows
    // on screen are the same nodes, and they have not moved on the screen.
    expect(store.total).toBe(400)
    expect(viewport.scrollTop).toBe(170 * ROW)
    expect(expectSameRows(before, texts, drawn(viewport))).toBe(50)
    expect(screenY(viewport, anchor)).toBe(y)
    expect(watching.stop()).toMatchObject({ touched: [], blank: 0 })
    expect(pagesSince(calls)).toEqual([])
  })

  it('shows the oldest rows left when the ones on screen are dropped', async () => {
    const { viewport } = await openFull()
    viewport.scrollTop = 5 * ROW
    await settle()
    capture(100)
    tick()
    await settle()
    expect(viewport.scrollTop).toBe(0)
    expect(Math.min(...numbers(viewport))).toBe(101)
    expect(blanks(viewport)).toBe(0)
  })

  it('takes the newest rows whole when the ring moved on before the answer', async () => {
    const { viewport, store } = await openFull()
    const before = drawn(viewport)
    const texts = textsOf(before)
    const calls = backend.calls.length
    const watching = watchRows(viewport)

    capture(5)
    tick()
    // The next batch is committed before the question about this one is
    // answered, so the answer counts from a ring three frames further on.
    capture(3)
    await settle()
    expect(pagesSince(calls)).toHaveLength(2)
    expect(store.total).toBe(400)
    expect(numbers(viewport)).toEqual(Array.from({ length: 30 }, (_, i) => 379 + i))
    expect(viewport.scrollTop).toBe(endTop(viewport))
    expect(expectSameRows(before, texts, drawn(viewport))).toBe(22)
    expect(watching.stop()).toMatchObject({ touched: [], blank: 0 })
  })

  it('follows a long capture with one question a tick and a bounded page', async () => {
    const { viewport, store } = await openFull()
    const calls = backend.calls.length
    const ticks = 60
    for (let i = 0; i < ticks; i++) {
      capture(500)
      tick()
      await settle()
    }
    expect(pagesSince(calls)).toHaveLength(ticks)
    expect(store.total).toBe(400)
    expect(viewport.scrollTop).toBe(endTop(viewport))
    expect(Math.max(...numbers(viewport))).toBe(400 + ticks * 500)
    expect(drawn(viewport).size).toBe(30)
    expect(blanks(viewport)).toBe(0)
  })
})

describe('the quick filter', () => {
  async function openMixed(frames = 300) {
    mixed(frames)
    return open({ frames: 0 })
  }

  const protocols = (viewport: HTMLElement) =>
    new Set([...drawn(viewport).values()].map((el) => el.children[4].textContent))

  it('swaps the rows in one step, with nothing blank in between', async () => {
    const { viewport, store } = await openMixed()
    const before = drawn(viewport)
    const texts = textsOf(before)

    const release = holdAnswers()
    store.query = 'modbus'
    await settle()
    // The question is out: the rows on screen are still the old ones.
    expect(drawn(viewport)).toEqual(before)
    expect(viewport.textContent).not.toContain('No packets match')

    const watching = watchRows(viewport)
    release()
    await settle()
    expect(store.shownQuery).toBe('modbus')
    expect(store.total).toBe(100)
    expect(protocols(viewport)).toEqual(new Set(['Modbus']))
    expect(Math.max(...numbers(viewport))).toBe(300)
    expect(viewport.scrollTop).toBe(endTop(viewport))
    // The Modbus frames that were already on screen are the same nodes.
    expect(expectSameRows(before, texts, drawn(viewport))).toBe(10)
    expect(watching.stop()).toMatchObject({ touched: [], blank: 0 })
  })

  it('costs one question a tick, and none on a quiet wire', async () => {
    const { viewport, store } = await openMixed()
    store.query = 'modbus'
    await settle()
    const before = drawn(viewport)
    const texts = textsOf(before)
    const calls = backend.calls.length

    mixed(9)
    tick()
    await settle()
    expect(pagesSince(calls)).toEqual([{ offset: 100, limit: 1000, query: 'modbus' }])
    expect(store.total).toBe(103)
    expect(Math.max(...numbers(viewport))).toBe(309)
    expect(expectSameRows(before, texts, drawn(viewport))).toBe(before.size - 3)

    tick()
    await settle()
    expect(pagesSince(calls)).toHaveLength(1)
  })

  it('only counts while the user reads further up', async () => {
    const { viewport, store } = await openMixed()
    store.query = 'modbus'
    await settle()
    viewport.scrollTop = 20 * ROW
    await settle()
    expect(store.follow).toBe(false)
    const before = drawn(viewport)
    const calls = backend.calls.length
    const watching = watchRows(viewport)

    mixed(30)
    tick()
    await settle()
    expect(pagesSince(calls)).toEqual([{ offset: 100, limit: 0, query: 'modbus' }])
    expect(store.total).toBe(110)
    expect(viewport.scrollTop).toBe(20 * ROW)
    expect(drawn(viewport)).toEqual(before)
    expect(watching.stop()).toMatchObject({ touched: [], blank: 0 })

    // Scrolling within the rows in hand is no reason to count again.
    viewport.scrollTop = 22 * ROW
    await settle()
    expect(pagesSince(calls)).toHaveLength(1)
  })

  it('finds its rows again after the ring has dropped some that matched', async () => {
    backend.capacity = 600
    const { viewport, store } = await openMixed(600)
    store.query = 'modbus'
    await settle()
    expect(store.total).toBe(200)
    viewport.scrollTop = 100 * ROW
    await settle()
    const before = drawn(viewport)
    const texts = textsOf(before)
    const anchor = [...before.values()][25]
    const y = screenY(viewport, anchor)
    const calls = backend.calls.length

    // Sixty frames leave the front, twenty of them Modbus, and as many join.
    mixed(60)
    tick()
    await settle()
    expect(store.total).toBe(200)
    expect(viewport.scrollTop).toBe(80 * ROW)
    expect(expectSameRows(before, texts, drawn(viewport))).toBe(before.size)
    expect(screenY(viewport, anchor)).toBe(y)
    expect(pagesSince(calls)).toHaveLength(1)
  })

  it('goes back to every frame when cleared', async () => {
    const { viewport, store } = await openMixed()
    store.query = 'modbus'
    await settle()
    store.query = ''
    await settle()
    expect(store.shownQuery).toBe('')
    expect(store.total).toBe(300)
    expect(numbers(viewport)).toEqual(Array.from({ length: 30 }, (_, i) => 271 + i))
    expect(blanks(viewport)).toBe(0)
  })

  it('steps the selection through the frames that match', async () => {
    const { viewport, store } = await openMixed()
    store.query = 'modbus'
    await settle()
    drawn(viewport)
      .get(300)
      ?.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await settle()
    await press(viewport, 'ArrowUp')
    expect(store.selectedNo).toBe(297)
    await press(viewport, 'ArrowUp')
    expect(store.selectedNo).toBe(294)
    await press(viewport, 'ArrowDown')
    expect(store.selectedNo).toBe(297)
  })

  it('says so when nothing matches', async () => {
    const { viewport, store } = await openMixed()
    store.query = 'profinet'
    await settle()
    expect(store.total).toBe(0)
    expect(viewport.textContent).toContain('No packets match')
  })
})

describe('the capture tab around the list', () => {
  it('keeps a packet selected and its detail open across ticks', async () => {
    const { wrapper, viewport, store } = await open({ host: TabHost })
    drawn(viewport)
      .get(495)
      ?.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await settle()
    expect(wrapper.text()).toContain('Frame 495')
    const panel = wrapper.find('aside').element

    for (let i = 0; i < 3; i++) {
      capture(50)
      tick()
      await settle()
    }
    expect(store.selectedNo).toBe(495)
    expect(wrapper.find('aside').element).toBe(panel)
    expect(wrapper.text()).toContain('Frame 495')
    expect(backend.calls.filter((call) => call.command === 'get_packet_detail')).toHaveLength(1)
  })

  it('filters from the field above the list', async () => {
    mixed(300)
    const { wrapper, viewport, store } = await open({ frames: 0, host: TabHost })
    await wrapper.find('input[placeholder^="Filter the list"]').setValue('modbus')
    await settle()
    expect(store.shownQuery).toBe('modbus')
    expect(wrapper.text()).toContain('100 matching')
    expect(numbers(viewport).every((no) => no % 3 === 0)).toBe(true)
  })

  it('leaves the list as it was when the capture stops', async () => {
    const { wrapper, viewport, store } = await open({ host: TabHost })
    const before = drawn(viewport)
    const texts = textsOf(before)
    const watching = watchRows(viewport)
    const stale = { ...status(), seq: backend.seq + 1 }

    await button(wrapper, 'Stop')?.trigger('click')
    await settle()
    expect(store.running).toBe(false)
    // The capture's last ticks arrive after the answer to Stop: they are old news.
    backend.listeners.get('capture-tick')?.({ payload: stale })
    await settle()
    expect(store.running).toBe(false)
    expect(button(wrapper, 'Start')).toBeDefined()

    expect(expectSameRows(before, texts, drawn(viewport))).toBe(30)
    expect(watching.stop()).toMatchObject({ touched: [], blank: 0 })
    expect(viewport.scrollTop).toBe(endTop(viewport))
    // The run is a file of the project now, and the view is refreshed once more.
    expect(spies.refreshProject).toHaveBeenCalledTimes(1)
    expect(spies.refreshLive).toHaveBeenLastCalledWith(true)
  })

  it('starts the list afresh for another capture', async () => {
    const { wrapper, viewport, store } = await open({ host: TabHost })
    await button(wrapper, 'Stop')?.trigger('click')
    await settle()

    await button(wrapper, 'Start')?.trigger('click')
    await settle()
    expect(store.running).toBe(true)
    expect(store.total).toBe(0)
    expect(wrapper.text()).toContain('Waiting for packets…')

    capture(5)
    tick()
    await settle()
    const list = wrapper.find<HTMLElement>('[tabindex="0"]').element
    expect(list).toBe(viewport)
    expect(numbers(viewport)).toEqual([1, 2, 3, 4, 5])
  })
})
