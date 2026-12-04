import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'
import type { Host } from '@/types/network'

// The panel reaches the shell only through the preferences it changes.
const backend = vi.hoisted(() => ({ file: null as Record<string, unknown> | null }))
vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    if (command === 'set_preferences') {
      backend.file = JSON.parse(JSON.stringify(args.preferences)) as Record<string, unknown>
      return null
    }
    if (command === 'get_preferences') return backend.file ?? {}
    if (command === 'get_node_positions' || command === 'get_bubble_positions') return []
    return null
  },
}))

import PhysicsPanel from './PhysicsPanel.vue'
import { PHYSICS_GROUPS } from './physics'
import { usePreferencesStore } from '@/stores/preferences'
import { useTopologyStore } from '@/stores/topology'
import {
  TUNING,
  TUNING_DEFAULTS,
  TUNING_RANGES,
  resetTuning,
  type TunableKey,
} from '@/canvas/bubbles/tuning'
import { inputWatched, noteGesture, noteWheel } from '@/canvas/inputLog'
import { readWheel, type WheelSample } from '@/canvas/wheel'
import { host as device } from '@/components/sidebar/fixtures'

/** A device at an address, in the /24 the address falls in. */
function host(id: number, ip: string): Host {
  const network = `${ip.split('.').slice(0, 3).join('.')}.0/24`
  return device(id, { ip_address: ip, network, networks: [network] })
}

describe('the physics panel', () => {
  let wrapper: VueWrapper
  let copied: string[]
  let clipboardFails: boolean

  /** A project in the network view, laid out and at rest. */
  function withLayout() {
    const topology = useTopologyStore()
    topology.buildGraph(
      [host(1, '10.0.1.10'), host(2, '10.0.1.11'), host(3, '10.0.2.20'), host(4, '10.0.2.21')],
      [],
      [],
    )
    topology.settleLayout()
    return topology
  }

  const slider = (label: string) =>
    wrapper.get<HTMLInputElement>(`input[type="range"][aria-label="${label}"]`)
  const button = (label: string) =>
    wrapper.findAll('button').find((b) => b.text() === label) ?? fail(`no button ${label}`)
  const fail = (message: string): never => {
    throw new Error(message)
  }
  /** The row a slider sits in: its name, its value, its way back. */
  const rowOf = (label: string) => slider(label).element.parentElement!.parentElement!

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.useFakeTimers()
    backend.file = null
    copied = []
    clipboardFails = false
    vi.stubGlobal('navigator', {
      userAgent: 'test webview',
      clipboard: {
        writeText: async (text: string) => {
          if (clipboardFails) throw new Error('not allowed')
          copied.push(text)
        },
      },
    })
    wrapper = mount(PhysicsPanel, { attachTo: document.body })
  })

  afterEach(() => {
    wrapper.unmount()
    vi.useRealTimers()
    vi.unstubAllGlobals()
    resetTuning()
  })

  it('has a slider for every number that can be felt, at its value, within its range', () => {
    // The solver's numbers start folded away.
    expect(wrapper.findAll('input[type="range"]')).toHaveLength(19)
    const listed = PHYSICS_GROUPS.flatMap((g) => g.parts.flatMap((p) => p.controls))
    // Each changeable number is there once, and none that only says when
    // the simulation may stop.
    expect(listed.map((c) => c.key).sort()).toEqual(Object.keys(TUNING_RANGES).sort())
    expect(new Set(listed.map((c) => c.label)).size).toBe(listed.length)
    for (const control of listed.filter((c) => c.key !== 'passes' && c.key !== 'restSpeed')) {
      const input = slider(control.label).element
      const range = TUNING_RANGES[control.key]
      expect(Number(input.value), control.key).toBe(TUNING_DEFAULTS[control.key])
      expect([input.min, input.max, input.step].map(Number)).toEqual([
        range.min,
        range.max,
        range.step,
      ])
      // Said in plain words, under the slider.
      expect(wrapper.text()).toContain(control.hint)
    }
    expect(rowOf('Damping').textContent).toContain('0.62')
    expect(rowOf('Slot spacing').textContent).toContain('104')
    // How long that is, where the number alone does not say.
    expect(rowOf('Cooling').textContent).toContain('about 1.8 s')
  })

  it('changes a number as its slider moves, and sets the layout going for it', async () => {
    const topology = withLayout()
    const wake = topology.layoutWake
    const radius = topology.bubbles[0].r

    await slider('Rim padding').setValue('84')
    expect(TUNING.rimPad).toBe(84)
    expect(rowOf('Rim padding').textContent).toContain('84')
    expect(topology.layoutWake).toBe(wake + 1)
    // The layout is on its way to the new number, and gets there.
    expect(topology.advanceLayout().moving).toBe(true)
    topology.settleLayout()
    expect(topology.bubbles[0].r).toBeCloseTo(radius + 28, 6)

    await slider('Damping').setValue('0.74')
    expect(TUNING.damping).toBe(0.74)
    expect(rowOf('Damping').textContent).toContain('0.74')
    expect(wrapper.text()).toContain('1 changed')
    await slider('Cooling').setValue('0.985')
    expect(rowOf('Cooling').textContent).toContain('about 4.3 s')

    // Kept with the app's settings, a moment later.
    await vi.advanceTimersByTimeAsync(400)
    expect(backend.file).toMatchObject({
      physics: { rimPad: 84, damping: 0.74, heatDecay: 0.985 },
    })
  })

  it('puts one number back with the reset in its row, which is out of the way until then', async () => {
    const reset = () =>
      wrapper.findAll('button').find((b) => b.attributes('aria-label') === 'Reset Gap to 40')!
    expect(reset().classes()).toContain('invisible')
    await slider('Gap').setValue('120')
    expect(TUNING.bubbleGap).toBe(120)
    expect(reset().classes()).not.toContain('invisible')
    await reset().trigger('click')
    expect(TUNING.bubbleGap).toBe(40)
    expect(slider('Gap').element.value).toBe('40')
    expect(reset().classes()).toContain('invisible')
  })

  it('keeps a slider where its number is when the number does not go where it was dragged', async () => {
    // Devices cannot be held further apart than their slots seat them.
    await slider('Device spacing').setValue('160')
    await nextTick()
    expect(TUNING.deviceSpacing).toBe(104)
    expect(slider('Device spacing').element.value).toBe('104')
    // And closer slots take the spacing down with them.
    await slider('Slot spacing').setValue('80')
    expect(slider('Device spacing').element.value).toBe('80')
    expect(rowOf('Device spacing').textContent).toContain('80')
  })

  it('resets everything, and takes the reset back', async () => {
    const topology = withLayout()
    expect(button('Reset all').attributes('disabled')).toBeDefined()
    await slider('Gap').setValue('120')
    await slider('Pull home').setValue('0.2')
    const wake = topology.layoutWake

    await button('Reset all').trigger('click')
    expect(TUNING).toEqual(TUNING_DEFAULTS)
    expect(slider('Gap').element.value).toBe('40')
    expect(topology.layoutWake).toBe(wake + 1)
    expect(wrapper.text()).not.toContain('changed')

    await button('Undo reset').trigger('click')
    expect(TUNING.bubbleGap).toBe(120)
    expect(TUNING.anchorPull).toBe(0.2)
    expect(slider('Pull home').element.value).toBe('0.2')
    expect(button('Reset all').attributes('disabled')).toBeUndefined()
  })

  it('copies the numbers that were changed, as JSON to pass on', async () => {
    expect(button('Copy values').attributes('disabled')).toBeDefined()
    await slider('Damping').setValue('0.7')
    await slider('Gap').setValue('64')
    await button('Copy values').trigger('click')
    await nextTick()
    expect(copied).toHaveLength(1)
    expect(JSON.parse(copied[0])).toEqual({ bubbleGap: 64, damping: 0.7 })
    expect(wrapper.get('[role="status"]').text()).toBe('Copied')
    // It says so for a moment only.
    await vi.advanceTimersByTimeAsync(2500)
    expect(wrapper.get('[role="status"]').text()).toBe('')
  })

  it('says when the clipboard would not take it', async () => {
    clipboardFails = true
    document.execCommand = () => false
    await slider('Damping').setValue('0.7')
    await button('Copy values').trigger('click')
    await nextTick()
    await nextTick()
    expect(wrapper.get('[role="status"]').text()).toBe('Could not copy')
  })

  it('shakes the layout, in the view that has bubbles', async () => {
    const topology = withLayout()
    await nextTick()
    const wake = topology.layoutWake
    expect(topology.advanceLayout().moving).toBe(false)
    await button('Shake').trigger('click')
    expect(topology.layoutWake).toBe(wake + 1)
    expect(topology.advanceLayout().moving).toBe(true)
    topology.settleLayout()
    expect(topology.advanceLayout().moving).toBe(false)

    // The Purdue view has no bubbles to shake: the panel says where they are.
    topology.viewMode = 'purdue'
    await nextTick()
    expect(button('Shake').attributes('disabled')).toBeDefined()
    expect(wrapper.text()).toContain('These numbers shape the bubbles of the Network view.')
    topology.viewMode = 'network'
    await nextTick()
    expect(wrapper.text()).not.toContain('These numbers shape')
  })

  it('folds its groups away and remembers nothing of that, and closes for good until asked', async () => {
    const preferences = usePreferencesStore()
    preferences.setPhysicsPanel(true)
    const heading = (title: string) =>
      wrapper.findAll('button[aria-expanded]').find((b) => b.text().startsWith(title))!
    expect(heading('Solver').attributes('aria-expanded')).toBe('false')
    expect(wrapper.find('input[aria-label="Passes"]').exists()).toBe(false)
    await heading('Solver').trigger('click')
    expect(heading('Solver').attributes('aria-expanded')).toBe('true')
    await slider('Passes').setValue('7')
    expect(TUNING.passes).toBe(7)
    await heading('Room').trigger('click')
    expect(wrapper.find('input[aria-label="Slot spacing"]').exists()).toBe(false)

    await wrapper.get('button[aria-label^="Close the physics panel"]').trigger('click')
    expect(preferences.physicsPanel).toBe(false)
    await vi.advanceTimersByTimeAsync(400)
    expect(backend.file).toMatchObject({ physics_panel: false, physics: { passes: 7 } })
  })
})

describe('the input readout', () => {
  let wrapper: VueWrapper
  let copied: string[]

  function sample(fields: Partial<WheelSample>): WheelSample {
    return {
      deltaX: 0,
      deltaY: 0,
      deltaMode: 0,
      ctrlKey: false,
      metaKey: false,
      shiftKey: false,
      timeStamp: 0,
      ...fields,
    }
  }

  /** What the canvas does for each wheel event while somebody watches. */
  const memory = { trackpadUntil: 0 }
  function arrives(fields: Partial<WheelSample>) {
    const event = sample(fields)
    noteWheel(event, readWheel(event, memory, usePreferencesStore().wheel))
  }

  const heading = () =>
    wrapper.findAll('button[aria-expanded]').find((b) => b.text() === 'Input readout')!
  const rows = () => wrapper.findAll('[role="table"] [role="row"]').slice(1)
  const cells = (row: number) =>
    rows()
      [row].findAll('[role="cell"]')
      .map((cell) => cell.text().replace(/\s+/g, ' '))

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.useFakeTimers()
    copied = []
    memory.trackpadUntil = 0
    vi.stubGlobal('navigator', {
      userAgent: 'test webview',
      clipboard: { writeText: async (text: string) => void copied.push(text) },
    })
    wrapper = mount(PhysicsPanel, { attachTo: document.body })
  })

  afterEach(() => {
    wrapper.unmount()
    vi.useRealTimers()
    vi.unstubAllGlobals()
    resetTuning()
  })

  it('is closed until asked for, and watches nothing while it is', async () => {
    expect(heading().attributes('aria-expanded')).toBe('false')
    expect(inputWatched()).toBe(false)
    expect(wrapper.find('[role="table"]').exists()).toBe(false)
    // Whatever arrives meanwhile is nobody's business.
    arrives({ deltaX: 3, deltaY: -7 })
    await vi.advanceTimersByTimeAsync(50)
    expect(vi.getTimerCount()).toBe(0)

    await heading().trigger('click')
    expect(inputWatched()).toBe(true)
    expect(wrapper.text()).toContain('Scroll with two fingers, pinch, or turn the wheel')
    await heading().trigger('click')
    expect(inputWatched()).toBe(false)

    await heading().trigger('click')
    wrapper.unmount()
    expect(inputWatched()).toBe(false)
    wrapper = mount(PhysicsPanel, { attachTo: document.body })
  })

  it('lists what arrives, newest first, each with what it was read as', async () => {
    await heading().trigger('click')
    arrives({ deltaX: 2.5, deltaY: -11.25, wheelDeltaY: 13, timeStamp: 1000 })
    arrives({ deltaY: -2.5, wheelDeltaY: 120, ctrlKey: true, timeStamp: 1016.4 })
    arrives({ deltaY: 100, wheelDeltaY: -120, timeStamp: 6000 })
    arrives({ deltaY: 3, deltaMode: 1, shiftKey: true, timeStamp: 6100 })
    noteGesture('gesturechange', 1.0345, 6200)
    // Shown with the next frame, all at once.
    expect(rows()).toHaveLength(0)
    await vi.advanceTimersByTimeAsync(20)
    expect(rows()).toHaveLength(5)

    // ΔX and ΔY side by side, the unit, the keys, the older reading, the
    // gap, and the reading.
    expect(cells(4)).toEqual(['2.50', '-11.25', 'px', '', '13', '', 'pan · two-axis'])
    expect(cells(3)).toEqual(['0', '-2.50', 'px', 'ctrl', '120', '16', 'zoom · pinch'])
    expect(cells(2)).toEqual(['0', '100', 'px', '', '-120', '4984', 'zoom · notches'])
    expect(cells(1)).toEqual(['0', '3', 'ln', 'shft', '', '100', 'zoom · lines'])
    expect(cells(0)).toEqual(['×1.034', '', '', '', '100', 'zoom · gesture change'])
    // In words, for whoever hovers.
    expect(rows()[2].attributes('title')).toContain('A wheel: whole notches.')
    expect(rows()[4].attributes('title')).toContain('it looks like a trackpad')
  })

  it('makes a stream locked to one axis plain to see', async () => {
    await heading().trigger('click')
    // Two fingers moving diagonally, as they arrive when the system has
    // locked the scroll to the vertical: the sideways part is always zero.
    for (let i = 0; i < 6; i++) arrives({ deltaY: -8 - i, wheelDeltaY: 10, timeStamp: i * 16 })
    await vi.advanceTimersByTimeAsync(20)
    expect(wrapper.text()).toContain('Sideways only 0 · up or down only 6 · both 0')
    // A zero stands back, a number stands out: the empty column shows.
    const first = rows()[0].findAll('[role="cell"]')
    expect(first[0].text()).toBe('0')
    expect(first[0].classes()).toContain('text-text-muted')
    expect(first[1].classes()).toContain('text-text-primary')

    // The same fingers unlocked.
    for (let i = 0; i < 4; i++) {
      arrives({ deltaX: 5, deltaY: -8, wheelDeltaY: 10, timeStamp: 200 + i * 16 })
    }
    arrives({ deltaX: 5, timeStamp: 300 })
    await vi.advanceTimersByTimeAsync(20)
    expect(wrapper.text()).toContain('Sideways only 1 · up or down only 6 · both 4')
  })

  it('keeps the last thirty, and says how each was read under the setting in force', async () => {
    usePreferencesStore().setScroll('trackpad')
    await heading().trigger('click')
    for (let i = 0; i < 45; i++) arrives({ deltaY: 100, wheelDeltaY: -120, timeStamp: i * 400 })
    await vi.advanceTimersByTimeAsync(20)
    expect(rows()).toHaveLength(30)
    expect(cells(0).slice(-2)).toEqual(['400', 'pan · setting'])
    // What the numbers alone would have said is still told.
    expect(rows()[0].attributes('title')).toContain('The Trackpad setting: everything pans.')
    expect(rows()[0].attributes('title')).toContain('it looks like a wheel')
  })

  it('copies the events as they arrived, with the webview and the settings, and clears', async () => {
    const preferences = usePreferencesStore()
    preferences.setPanSpeed(1.5)
    await heading().trigger('click')
    const copy = () => wrapper.findAll('button').find((b) => b.text() === 'Copy')!
    const clear = () => wrapper.findAll('button').find((b) => b.text() === 'Clear')!
    expect(copy().attributes('disabled')).toBeDefined()

    arrives({ deltaX: 1.25, deltaY: -8.333333, wheelDeltaY: 10, timeStamp: 10 })
    arrives({ deltaY: -2.5, wheelDeltaY: 120, ctrlKey: true, timeStamp: 26.25 })
    await vi.advanceTimersByTimeAsync(20)
    await copy().trigger('click')
    await nextTick()
    const report = JSON.parse(copied[0]) as {
      webview: string
      scrolling: string
      panSpeed: number
      columns: string[]
      events: unknown[][]
    }
    expect(report.webview).toBe('test webview')
    expect(report.scrolling).toBe('auto')
    expect(report.panSpeed).toBe(1.5)
    expect(report.columns.slice(0, 5)).toEqual(['type', 'deltaX', 'deltaY', 'deltaMode', 'ctrlKey'])
    // Oldest first, and to the last digit.
    expect(report.events).toEqual([
      [
        'wheel',
        1.25,
        -8.333333,
        0,
        false,
        false,
        false,
        10,
        null,
        null,
        'trackpad',
        'pan',
        'two-axis',
      ],
      ['wheel', 0, -2.5, 0, true, false, false, 120, null, 16.3, 'trackpad', 'zoom', 'pinch'],
    ])
    for (const event of report.events) expect(event).toHaveLength(report.columns.length)

    await clear().trigger('click')
    expect(rows()).toHaveLength(0)
    expect(copy().attributes('disabled')).toBeDefined()
  })
})

// The names the panel gives the numbers must stay the names of numbers.
describe('what the panel lists', () => {
  it('names only numbers the layout has', () => {
    const keys = new Set(Object.keys(TUNING_DEFAULTS))
    for (const group of PHYSICS_GROUPS) {
      for (const part of group.parts) {
        for (const control of part.controls) {
          expect(keys.has(control.key satisfies TunableKey)).toBe(true)
          expect(control.hint.length).toBeGreaterThan(20)
        }
      }
    }
    expect(PHYSICS_GROUPS.map((g) => g.title)).toEqual(['Room', 'Motion', 'Solver'])
  })
})
