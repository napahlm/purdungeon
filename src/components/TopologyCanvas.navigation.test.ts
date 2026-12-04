import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { mount, type VueWrapper } from '@vue/test-utils'
import { nextTick } from 'vue'
import type Konva from 'konva'
import type { Host } from '@/types/network'

// The canvas talks to the shell only to save positions, and the settings
// only to be kept.
vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string) => {
    if (command === 'get_preferences') return {}
    if (command === 'get_node_positions' || command === 'get_bubble_positions') return []
    return null
  },
}))

import TopologyCanvas from './TopologyCanvas.vue'
import { useAppStore } from '@/stores/app'
import { usePreferencesStore } from '@/stores/preferences'
import { useTopologyStore } from '@/stores/topology'
import { resetTuning } from '@/canvas/bubbles/tuning'
import { watchInput, type InputEntry } from '@/canvas/inputLog'
import { KEY_PAN_FAST, KEY_PAN_SPEED, KEY_TAP_MS } from '@/canvas/keys'
import { fakeCanvas, lastStage } from '@/canvas/testing'
import { host as device } from '@/components/sidebar/fixtures'
import { OWNS_ZOOM, guardPageZoom } from '@/ui/zoomGuard'

beforeAll(() => fakeCanvas(1200, 800))

/** A device at an address, in the /24 the address falls in. */
function host(id: number, ip: string): Host {
  const network = `${ip.split('.').slice(0, 3).join('.')}.0/24`
  return device(id, { ip_address: ip, network, networks: [network] })
}

let wrapper: VueWrapper | null = null
let stage: Konva.Stage
const made: HTMLElement[] = []

/** Let watchers run and the frames that are due be drawn. */
async function frames(ms = 100) {
  await nextTick()
  await vi.advanceTimersByTimeAsync(ms)
  await nextTick()
}

/** Mount the canvas on three small networks, fitted and at rest. */
async function show() {
  const topology = useTopologyStore()
  topology.buildGraph(
    [
      host(1, '10.0.1.10'),
      host(2, '10.0.1.11'),
      host(3, '10.0.1.12'),
      host(4, '10.0.2.20'),
      host(5, '10.0.2.21'),
      host(6, '10.0.3.30'),
    ],
    [],
    [],
  )
  wrapper = mount(TopologyCanvas, { attachTo: document.body })
  await frames(1000)
  stage = lastStage()
  return topology
}

function view() {
  return { x: stage.x(), y: stage.y(), scale: stage.scaleX() }
}

/** Move the pointer onto the canvas, or off it. */
function pointer(over: boolean) {
  stage.container().dispatchEvent(new Event(over ? 'pointerenter' : 'pointerleave'))
}

function key(
  type: 'keydown' | 'keyup',
  name: string,
  fields: KeyboardEventInit = {},
  on: EventTarget = document.body,
): KeyboardEvent {
  const event = new KeyboardEvent(type, { key: name, bubbles: true, cancelable: true, ...fields })
  on.dispatchEvent(event)
  return event
}

/** Hold a key down for a while, let it go, and let the view come to a stop. */
async function hold(
  name: string,
  ms: number,
  fields: KeyboardEventInit = {},
  on: EventTarget = document.body,
) {
  const down = key('keydown', name, fields, on)
  await vi.advanceTimersByTimeAsync(ms)
  key('keyup', name, fields, on)
  await vi.advanceTimersByTimeAsync(KEY_TAP_MS + 50)
  return down
}

/** Something else on the page that can take the keyboard. */
function beside(html: string): HTMLElement {
  const holder = document.createElement('div')
  holder.innerHTML = html
  document.body.appendChild(holder)
  made.push(holder)
  return holder.firstElementChild as HTMLElement
}

function wheel(fields: Record<string, unknown>) {
  stage.setPointersPositions({ clientX: 600, clientY: 400 })
  const evt = {
    deltaX: 0,
    deltaY: 0,
    deltaMode: 0,
    ctrlKey: false,
    metaKey: false,
    shiftKey: false,
    timeStamp: performance.now(),
    preventDefault: vi.fn(),
    ...fields,
  }
  stage.fire('wheel', { evt })
  return evt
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
})

afterEach(async () => {
  watchInput(null)
  wrapper?.unmount()
  wrapper = null
  for (const element of made.splice(0)) element.remove()
  // Let Konva's animation loop take the frame in which it finds nothing
  // left to animate and stops, before the clock it runs on goes away.
  await vi.advanceTimersByTimeAsync(1000)
  vi.useRealTimers()
  resetTuning()
  delete document.documentElement.dataset.motion
})

const perMs = KEY_PAN_SPEED / 1000

describe('moving the view from the keyboard', () => {
  it('pans with the arrow keys for as long as one is held, the pointer over the canvas', async () => {
    await show()
    pointer(true)
    const before = view()

    const down = await hold('ArrowRight', 400)
    // The key is the canvas's: nothing else gets to scroll by it.
    expect(down.defaultPrevented).toBe(true)
    // The view went right, so what is drawn went left, by the time held.
    expect(stage.x()).toBeCloseTo(before.x - 400 * perMs, 6)
    expect(stage.y()).toBe(before.y)
    expect(stage.scaleX()).toBe(before.scale)

    await hold('ArrowDown', 250)
    expect(stage.y()).toBeCloseTo(before.y - 250 * perMs, 6)
    await hold('ArrowLeft', 400)
    await hold('ArrowUp', 250)
    expect(stage.x()).toBeCloseTo(before.x, 6)
    expect(stage.y()).toBeCloseTo(before.y, 6)

    // It has stopped: nothing moves once the keys are up.
    const still = view()
    await frames(500)
    expect(view()).toEqual(still)
  })

  it('moves smoothly while held, not in the jumps of the keyboard repeating', async () => {
    await show()
    pointer(true)
    const before = stage.x()
    key('keydown', 'ArrowLeft')
    const seen: number[] = []
    for (let frame = 0; frame < 20; frame++) {
      // The keyboard's own repeat changes nothing.
      if (frame > 8) key('keydown', 'ArrowLeft', { repeat: true })
      await vi.advanceTimersByTimeAsync(16)
      seen.push(stage.x())
    }
    key('keyup', 'ArrowLeft')
    await frames(200)
    // Every frame moved it: the first by what was left of the frame the
    // key went down in, each one after by the same amount.
    const steps = seen.map((x, i) => x - (i === 0 ? before : seen[i - 1]))
    expect(steps[0]).toBeGreaterThan(0)
    expect(steps[0]).toBeLessThanOrEqual(16 * perMs + 1e-6)
    for (const step of steps.slice(1)) expect(step).toBeCloseTo(16 * perMs, 6)
  })

  it('steps by the same amount for every tap, and three times as far with Shift', async () => {
    await show()
    pointer(true)
    const before = stage.x()
    await hold('ArrowLeft', 12)
    expect(stage.x()).toBeCloseTo(before + KEY_TAP_MS * perMs, 6)
    await hold('ArrowLeft', 60)
    expect(stage.x()).toBeCloseTo(before + 2 * KEY_TAP_MS * perMs, 6)

    const from = stage.x()
    await hold('ArrowRight', 200, { shiftKey: true })
    expect(stage.x()).toBeCloseTo(from - 200 * perMs * KEY_PAN_FAST, 6)
  })

  it('goes by the pan speed of the settings', async () => {
    await show()
    usePreferencesStore().setPanSpeed(2.5)
    pointer(true)
    const before = stage.x()
    await hold('ArrowRight', 200)
    expect(stage.x()).toBeCloseTo(before - 200 * perMs * 2.5, 6)
  })

  it('zooms with plus and minus about the middle of the view, and fits with zero', async () => {
    await show()
    pointer(true)
    const fitted = view()
    const middle = { x: stage.width() / 2, y: stage.height() / 2 }
    const under = {
      x: (middle.x - fitted.x) / fitted.scale,
      y: (middle.y - fitted.y) / fitted.scale,
    }

    // A tap zooms as far as one notch of a wheel.
    await hold('+', 20, { shiftKey: true })
    expect(stage.scaleX()).toBeCloseTo(fitted.scale * 1.1, 9)
    // What was in the middle still is.
    expect(middle.x - under.x * stage.scaleX()).toBeCloseTo(stage.x(), 6)
    expect(middle.y - under.y * stage.scaleX()).toBeCloseTo(stage.y(), 6)
    await hold('=', 300)
    expect(stage.scaleX()).toBeCloseTo(fitted.scale * 1.1 ** 4, 9)
    await hold('-', 400)
    expect(stage.scaleX()).toBeCloseTo(fitted.scale, 9)
    expect(stage.x()).toBeCloseTo(fitted.x, 6)

    // Somewhere else entirely, then back with one key.
    await hold('ArrowRight', 700)
    await hold('-', 500)
    expect(stage.scaleX()).not.toBeCloseTo(fitted.scale, 3)
    const zero = key('keydown', '0')
    key('keyup', '0')
    expect(zero.defaultPrevented).toBe(true)
    await frames(1000)
    expect(stage.scaleX()).toBeCloseTo(fitted.scale, 9)
    expect(stage.x()).toBeCloseTo(fitted.x, 6)
    expect(stage.y()).toBeCloseTo(fitted.y, 6)
  })

  it('goes by the zoom speed of the settings, for keys and for the buttons', async () => {
    await show()
    usePreferencesStore().setZoomSpeed(2)
    pointer(true)
    const before = stage.scaleX()
    await hold('+', 20)
    expect(stage.scaleX()).toBeCloseTo(before * 1.1 ** 2, 9)

    const from = stage.scaleX()
    await wrapper!.get('button[title="Zoom out"]').trigger('click')
    await frames(1000)
    expect(stage.scaleX()).toBeCloseTo(from / 1.3 ** 2, 9)
  })

  it('needs the pointer on the canvas, or the canvas to have the keyboard', async () => {
    await show()
    const before = view()
    // The pointer is somewhere else and so is the focus: the keys are not
    // the canvas's, and are left for whatever they belong to.
    const stray = await hold('ArrowRight', 300)
    expect(stray.defaultPrevented).toBe(false)
    await hold('+', 300)
    key('keydown', '0')
    await frames(600)
    expect(view()).toEqual(before)

    // Reached with Tab: no pointer needed.
    const container = stage.container()
    expect(container.tabIndex).toBe(0)
    expect(container.getAttribute('aria-label')).toMatch(/Arrow keys pan/)
    container.focus()
    expect(document.activeElement).toBe(container)
    await hold('ArrowRight', 300, {}, container)
    expect(stage.x()).toBeCloseTo(before.x - 300 * perMs, 6)

    // Moved onto the canvas and off again.
    container.blur()
    pointer(true)
    await hold('ArrowLeft', 300)
    expect(stage.x()).toBeCloseTo(before.x, 6)
    pointer(false)
    await hold('ArrowLeft', 300)
    expect(stage.x()).toBeCloseTo(before.x, 6)
  })

  it('leaves the keys to a field being typed in, and to anything that steps by them', async () => {
    await show()
    pointer(true)
    const before = view()
    const fields = [
      beside('<input type="text" />'),
      beside('<textarea></textarea>'),
      beside('<input type="range" min="0" max="10" />'),
      beside('<select><option>one</option></select>'),
      beside('<div role="listbox" tabindex="0"></div>'),
    ]
    for (const field of fields) {
      field.focus()
      expect(document.activeElement).toBe(field)
      for (const name of ['ArrowLeft', 'ArrowUp', '+', '-', '0']) {
        const down = key('keydown', name, {}, field)
        await vi.advanceTimersByTimeAsync(200)
        key('keyup', name, {}, field)
        // Typing a zero types a zero; an arrow moves the caret or the thumb.
        expect(down.defaultPrevented, `${field.tagName} ${name}`).toBe(false)
      }
      await frames(600)
      expect(view(), field.tagName).toEqual(before)
    }
    // A button uses none of them: with the pointer over the canvas, they
    // move the view.
    const button = beside('<button>Add</button>')
    button.focus()
    await hold('ArrowRight', 200, {}, button)
    expect(stage.x()).toBeCloseTo(before.x - 200 * perMs, 6)
  })

  it('leaves a key that something nearer has taken, or that is held with Ctrl, Cmd or Alt', async () => {
    await show()
    pointer(true)
    const before = view()
    // A list that is open steps through its options by the arrows.
    const menu = beside('<div tabindex="0"></div>')
    menu.addEventListener('keydown', (event) => event.preventDefault())
    menu.focus()
    await hold('ArrowDown', 300, {}, menu)
    menu.blur()
    for (const held of [{ ctrlKey: true }, { metaKey: true }, { altKey: true }]) {
      const down = await hold('ArrowRight', 200, held)
      expect(down.defaultPrevented).toBe(false)
      await hold('=', 200, held)
      await hold('0', 50, held)
    }
    await frames(600)
    expect(view()).toEqual(before)
    // Escape is not the canvas's either: it backs out of things, elsewhere.
    expect(key('keydown', 'Escape').defaultPrevented).toBe(false)
  })

  it('stands still behind a dialog and behind the capture tab', async () => {
    await show()
    pointer(true)
    const before = view()
    const appStore = useAppStore()
    const preferences = usePreferencesStore()

    appStore.showSettings = true
    await hold('ArrowRight', 200)
    appStore.showSettings = false
    preferences.settingsOpen = true
    await hold('ArrowRight', 200)
    preferences.settingsOpen = false
    appStore.activeView = 'capture'
    await hold('ArrowRight', 200)
    expect(view()).toEqual(before)

    appStore.activeView = 'topology'
    await hold('ArrowRight', 200)
    expect(stage.x()).toBeCloseTo(before.x - 200 * perMs, 6)
  })

  it('lets go of a held key when the window loses the keyboard, or Cmd comes down', async () => {
    await show()
    pointer(true)
    const before = stage.x()
    key('keydown', 'ArrowRight')
    await vi.advanceTimersByTimeAsync(300)
    // The key coming up will never be heard.
    window.dispatchEvent(new Event('blur'))
    await frames(2000)
    expect(stage.x()).toBeCloseTo(before - 300 * perMs, 6)

    // On macOS no key says it came up while Cmd is down.
    key('keydown', 'ArrowLeft')
    await vi.advanceTimersByTimeAsync(300)
    key('keydown', 'Meta', { metaKey: true })
    await frames(2000)
    expect(stage.x()).toBeCloseTo(before, 6)
  })

  it('stops with the canvas', async () => {
    await show()
    pointer(true)
    key('keydown', 'ArrowRight')
    await vi.advanceTimersByTimeAsync(100)
    wrapper!.unmount()
    wrapper = null
    // Nothing is left running, and nothing listening.
    await vi.advanceTimersByTimeAsync(1000)
    expect(vi.getTimerCount()).toBe(0)
    expect(key('keydown', 'ArrowLeft').defaultPrevented).toBe(false)
  })
})

describe('how scrolling is read, by the settings', () => {
  it('reads by the numbers until told otherwise', async () => {
    await show()
    const before = view()
    wheel({ deltaX: 30, deltaY: -12, wheelDeltaY: 36 })
    expect(view()).toEqual({ ...before, x: before.x - 30, y: before.y + 12 })
    wheel({ deltaY: -100, wheelDeltaY: 120, timeStamp: performance.now() + 5000 })
    expect(stage.scaleX()).toBeCloseTo(before.scale * 1.1, 9)
  })

  it('pans with everything as a trackpad, a notch eased rather than jumped', async () => {
    await show()
    const preferences = usePreferencesStore()
    preferences.setScroll('trackpad')
    preferences.setPanSpeed(1.5)
    const before = view()

    // Two fingers: followed at once, at the pan speed.
    wheel({ deltaX: 30, deltaY: -12, wheelDeltaY: 36 })
    expect(view()).toEqual({ ...before, x: before.x - 45, y: before.y + 18 })

    // A while later, a notch of a wheel, which by its numbers would have
    // zoomed.
    await vi.advanceTimersByTimeAsync(1000)
    const from = view()
    const notch = wheel({ deltaY: 100, wheelDeltaY: -120 })
    expect(notch.preventDefault).toHaveBeenCalled()
    expect(view()).toEqual(from)
    await vi.advanceTimersByTimeAsync(32)
    // On its way, and not there yet.
    expect(stage.y()).toBeLessThan(from.y)
    expect(stage.y()).toBeGreaterThan(from.y - 150)
    // A second notch while the first is still on its way adds to it.
    wheel({ deltaY: 100, wheelDeltaY: -120 })
    await frames(1000)
    expect(stage.y()).toBeCloseTo(from.y - 300, 6)
    expect(stage.x()).toBe(from.x)
    expect(stage.scaleX()).toBe(before.scale)

    // With Ctrl held it zooms, as a pinch does.
    wheel({ deltaY: -8, wheelDeltaY: 120, ctrlKey: true })
    expect(stage.scaleX()).toBeCloseTo(before.scale * Math.exp(0.08), 9)
  })

  it('zooms with everything as a mouse, and pans sideways with Shift', async () => {
    await show()
    const preferences = usePreferencesStore()
    preferences.setScroll('mouse')
    const before = view()
    // What two fingers send: by the numbers, a pan.
    wheel({ deltaY: -50.5, wheelDeltaY: 60 })
    expect(stage.scaleX()).toBeCloseTo(before.scale * 1.1 ** 0.505, 9)

    const from = view()
    wheel({ deltaY: 100, wheelDeltaY: -120, shiftKey: true })
    await frames(1000)
    expect(stage.x()).toBeCloseTo(from.x - 100, 6)
    expect(stage.y()).toBeCloseTo(from.y, 6)
    expect(stage.scaleX()).toBe(from.scale)
  })

  it('makes a coarse step at once when nothing is to animate', async () => {
    await show()
    const preferences = usePreferencesStore()
    preferences.setScroll('trackpad')
    preferences.setMotion('calm')
    const before = view()
    wheel({ deltaY: 100, wheelDeltaY: -120 })
    expect(view()).toEqual({ ...before, y: before.y - 100 })
  })

  it('drops what a coarse step still had to go when the view is sent somewhere', async () => {
    await show()
    usePreferencesStore().setScroll('trackpad')
    const fitted = view()
    wheel({ deltaY: 400, wheelDeltaY: -480 })
    await vi.advanceTimersByTimeAsync(16)
    await wrapper!.get('button[title="Fit the network in view"]').trigger('click')
    await frames(1500)
    expect(stage.x()).toBeCloseTo(fitted.x, 6)
    expect(stage.y()).toBeCloseTo(fitted.y, 6)
  })

  it('zooms a pinch of WebKit by the zoom speed', async () => {
    await show()
    usePreferencesStore().setZoomSpeed(0.5)
    const container = stage.container()
    const gesture = (type: string, scale: number) => {
      const event = new Event(type, { cancelable: true })
      Object.assign(event, { scale, clientX: 500, clientY: 300 })
      container.dispatchEvent(event)
    }
    const from = stage.scaleX()
    gesture('gesturestart', 1)
    gesture('gesturechange', 1.44)
    expect(stage.scaleX()).toBeCloseTo(from * 1.2, 9)
    gesture('gestureend', 1.44)
  })
})

describe('the canvas and the page', () => {
  it('reads its own Ctrl+wheel, which whatever guards the page leaves to it', async () => {
    await show()
    const container = stage.container()
    expect(container.hasAttribute(OWNS_ZOOM)).toBe(true)
    const stop = guardPageZoom()
    const send = (on: Element) => {
      const event = new WheelEvent('wheel', { bubbles: true, cancelable: true, deltaY: -4 })
      Object.assign(event, { ctrlKey: true, metaKey: false, shiftKey: false })
      on.dispatchEvent(event)
      return event
    }
    // On the canvas the guard does nothing; beside it, it cancels.
    const outside = beside('<p>Legend</p>')
    expect(send(outside).defaultPrevented).toBe(true)
    const before = stage.scaleX()
    stage.setPointersPositions({ clientX: 600, clientY: 400 })
    send(container.querySelector('canvas')!)
    // And the canvas itself took it for the pinch it is.
    expect(stage.scaleX()).toBeGreaterThan(before)
    stop()
  })

  it('says what arrives to whoever watches, and nothing to nobody', async () => {
    await show()
    const seen: InputEntry[] = []
    wheel({ deltaX: 3, deltaY: -7, wheelDeltaY: 21 })
    expect(seen).toEqual([])

    watchInput((entry) => seen.push(entry))
    const at = performance.now()
    wheel({ deltaX: 3, deltaY: -7, wheelDeltaY: 21, timeStamp: at })
    wheel({ deltaY: -2.5, wheelDeltaY: 120, ctrlKey: true, timeStamp: at + 8 })
    wheel({ deltaY: 100, wheelDeltaY: -120, timeStamp: at + 5000 })
    const container = stage.container()
    const pinch = new Event('gesturechange', { cancelable: true })
    Object.assign(pinch, { scale: 1.25, clientX: 500, clientY: 300 })
    container.dispatchEvent(pinch)

    expect(seen.map((entry) => [entry.type, entry.read, entry.rule])).toEqual([
      ['wheel', 'pan', 'two-axis'],
      ['wheel', 'zoom', 'pinch'],
      ['wheel', 'zoom', 'notches'],
      ['gesturechange', 'zoom', 'gesture'],
    ])
    expect(seen[0]).toMatchObject({
      deltaX: 3,
      deltaY: -7,
      deltaMode: 0,
      ctrlKey: false,
      wheelDeltaY: 21,
      gap: null,
      source: 'trackpad',
    })
    expect(seen[1]).toMatchObject({ ctrlKey: true, gap: 8, source: 'trackpad' })
    expect(seen[2]).toMatchObject({ gap: 4992, source: 'likely-wheel' })
    expect(seen[3]).toMatchObject({ scale: 1.25, source: null })

    watchInput(null)
    wheel({ deltaX: 3, deltaY: -7, wheelDeltaY: 21 })
    expect(seen).toHaveLength(4)
  })
})

describe('the physics of the layout, on the canvas', () => {
  function bubbleAt(key: string) {
    const group = stage.findOne(`#bubble-${key}`) as Konva.Group
    const disc = group.findOne('.bubble-disc') as Konva.Circle
    return { ...group.position(), r: disc.radius() }
  }

  it('moves to a changed number as it is changed, and comes to rest', async () => {
    const topology = await show()
    const preferences = usePreferencesStore()
    const before = bubbleAt('net:10.0.1.0/24')
    expect(vi.getTimerCount()).toBe(0)

    preferences.tune('rimPad', 96)
    await frames(32)
    // Under way: the bubble is growing, and has not got there.
    const growing = bubbleAt('net:10.0.1.0/24')
    expect(growing.r).toBeGreaterThan(before.r)
    expect(growing.r).toBeLessThan(before.r + 40)
    await frames(3000)
    expect(bubbleAt('net:10.0.1.0/24').r).toBeCloseTo(before.r + 40, 6)
    // Drawn where the store says, and the loop has stopped.
    const control = topology.bubbles.find((b) => b.key === 'net:10.0.1.0/24')!
    expect(bubbleAt('net:10.0.1.0/24')).toEqual({ x: control.x, y: control.y, r: control.r })
    expect(topology.advanceLayout().moving).toBe(false)
  })

  it('shakes, runs while things are warm, and stops', async () => {
    const topology = await show()
    const preferences = usePreferencesStore()
    preferences.shake()
    await frames(500)
    expect(topology.advanceLayout().moving).toBe(true)
    await frames(5000)
    expect(topology.advanceLayout().moving).toBe(false)
  })

  it('goes straight to the end when nothing is to animate', async () => {
    const topology = await show()
    const preferences = usePreferencesStore()
    preferences.setMotion('calm')
    const before = bubbleAt('net:10.0.1.0/24')
    preferences.tune('rimPad', 96)
    await nextTick()
    expect(bubbleAt('net:10.0.1.0/24').r).toBeCloseTo(before.r + 40, 6)
    expect(topology.advanceLayout().moving).toBe(false)
  })
})
