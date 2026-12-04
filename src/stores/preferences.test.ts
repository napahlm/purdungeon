import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'
import type { Host } from '@/types/network'
import { TUNING, TUNING_DEFAULTS, TUNING_RANGES, resetTuning } from '@/canvas/bubbles/tuning'

// The store keeps the preferences through `invoke`; a small stand-in for
// the shell's file answers here, and can be told to fail or to take its time.
const backend = vi.hoisted(() => ({
  file: null as Record<string, unknown> | null,
  failReads: false,
  failWrites: false,
  calls: [] as string[],
  writes: [] as Record<string, unknown>[],
  // While set, a write waits for it before it lands.
  gate: null as Promise<void> | null,
}))

const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    backend.calls.push(command)
    switch (command) {
      case 'get_preferences':
        if (backend.failReads) throw new Error('io error: permission denied')
        return copy(backend.file ?? {})
      case 'set_preferences': {
        const preferences = copy(args.preferences as Record<string, unknown>)
        if (backend.gate) await backend.gate
        if (backend.failWrites) throw new Error('io error: disk full')
        backend.file = preferences
        backend.writes.push(preferences)
        return null
      }
      case 'get_node_positions':
      case 'get_bubble_positions':
        return []
      default:
        return null
    }
  },
}))

import { SPEED_RANGE, usePreferencesStore } from './preferences'
import { useTopologyStore } from './topology'
import { host as device } from '@/components/sidebar/fixtures'

/** A device at an address, in the /24 the address falls in. */
function host(id: number, ip: string): Host {
  const network = `${ip.split('.').slice(0, 3).join('.')}.0/24`
  return device(id, { ip_address: ip, network, networks: [network] })
}

/** Two networks of a few devices each, laid out in the network view. */
function withLayout() {
  const topology = useTopologyStore()
  topology.buildGraph(
    [
      host(1, '10.0.1.10'),
      host(2, '10.0.1.11'),
      host(3, '10.0.1.12'),
      host(4, '10.0.2.20'),
      host(5, '10.0.2.21'),
    ],
    [],
    [],
  )
  return topology
}

beforeEach(() => {
  setActivePinia(createPinia())
  vi.useFakeTimers()
  backend.file = null
  backend.failReads = false
  backend.failWrites = false
  backend.calls = []
  backend.writes = []
  backend.gate = null
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  resetTuning()
  delete document.documentElement.dataset.motion
})

describe('preferences', () => {
  it('start out as the defaults, before the shell has said anything', () => {
    const preferences = usePreferencesStore()
    expect(preferences.scroll).toBe('auto')
    expect(preferences.panSpeed).toBe(1)
    expect(preferences.zoomSpeed).toBe(1)
    expect(preferences.motion).toBe('system')
    expect(preferences.physicsPanel).toBe(false)
    expect(preferences.physics).toEqual({})
    expect(preferences.wheel).toEqual({ mode: 'auto', panSpeed: 1, zoomSpeed: 1 })
    expect(preferences.loaded).toBe(false)
    expect(preferences.problem).toBeNull()
    expect(backend.calls).toEqual([])
  })

  it('load what was kept, the feel of the layout included', async () => {
    backend.file = {
      scroll: 'trackpad',
      pan_speed: 1.6,
      zoom_speed: 0.5,
      motion: 'calm',
      physics_panel: true,
      physics: { damping: 0.7, bubbleGap: 64 },
    }
    const preferences = usePreferencesStore()
    await preferences.load()
    expect(preferences.loaded).toBe(true)
    expect(preferences.problem).toBeNull()
    expect(preferences.wheel).toEqual({ mode: 'trackpad', panSpeed: 1.6, zoomSpeed: 0.5 })
    expect(preferences.motion).toBe('calm')
    expect(preferences.calm).toBe(true)
    expect(preferences.physicsPanel).toBe(true)
    expect(preferences.physics).toEqual({ bubbleGap: 64, damping: 0.7 })
    // The layout reads its numbers from where it always did.
    expect(TUNING.damping).toBe(0.7)
    expect(TUNING.bubbleGap).toBe(64)
    expect(TUNING.slotSpacing).toBe(TUNING_DEFAULTS.slotSpacing)
    // Loading is not a change: nothing is written back.
    await vi.advanceTimersByTimeAsync(5000)
    expect(backend.calls).toEqual(['get_preferences'])
  })

  it('bring whatever the file says into what a setting may be', async () => {
    backend.file = {
      scroll: 'sideways',
      pan_speed: 40,
      zoom_speed: -3,
      motion: 'frantic',
      physics_panel: 'yes',
      physics: {
        damping: 4,
        gravity: 9.81,
        bubbleGap: 'wide',
        slotSpacing: 80,
        deviceSpacing: 120,
      },
      theme: 'light',
    }
    const preferences = usePreferencesStore()
    await preferences.load()
    expect(preferences.scroll).toBe('auto')
    expect(preferences.panSpeed).toBe(SPEED_RANGE.max)
    expect(preferences.zoomSpeed).toBe(SPEED_RANGE.min)
    expect(preferences.motion).toBe('system')
    expect(preferences.physicsPanel).toBe(false)
    // In range, and never spaced wider than the slots.
    expect(preferences.physics).toEqual({
      slotSpacing: 80,
      deviceSpacing: 80,
      damping: TUNING_RANGES.damping.max,
    })

    // A file from before any of this existed.
    backend.file = {}
    await preferences.load()
    expect(preferences.wheel).toEqual({ mode: 'auto', panSpeed: 1, zoomSpeed: 1 })
    expect(preferences.physics).toEqual({})
    expect(TUNING).toEqual(TUNING_DEFAULTS)
  })

  it('write a change a moment after it was made, and many changes as one', async () => {
    const preferences = usePreferencesStore()
    await preferences.load()
    preferences.setScroll('mouse')
    // A slider on its way.
    for (const value of [1.1, 1.2, 1.3, 1.4, 1.5]) {
      preferences.setPanSpeed(value)
      await vi.advanceTimersByTimeAsync(40)
    }
    expect(backend.writes).toEqual([])
    await vi.advanceTimersByTimeAsync(300)
    expect(backend.writes).toEqual([
      {
        scroll: 'mouse',
        pan_speed: 1.5,
        zoom_speed: 1,
        motion: 'system',
        physics_panel: false,
        physics: {},
      },
    ])
    // Nothing more until something changes again, and not for a setting
    // set to what it already is.
    preferences.setScroll('mouse')
    preferences.setPanSpeed(1.5)
    preferences.setMotion('system')
    preferences.setPhysicsPanel(false)
    await vi.advanceTimersByTimeAsync(5000)
    expect(backend.writes).toHaveLength(1)
  })

  it('keep speeds on the steps of their slider', () => {
    const preferences = usePreferencesStore()
    preferences.setPanSpeed(1.6000000000000001)
    expect(preferences.panSpeed).toBe(1.6)
    preferences.setZoomSpeed(0.05)
    expect(preferences.zoomSpeed).toBe(SPEED_RANGE.min)
    preferences.setZoomSpeed(Number.NaN)
    expect(preferences.zoomSpeed).toBe(1)
  })

  it('write a pending change at once when asked to', async () => {
    const preferences = usePreferencesStore()
    preferences.setMotion('calm')
    await preferences.flush()
    expect(backend.writes).toHaveLength(1)
    expect(backend.file).toMatchObject({ motion: 'calm' })
    // And then there is nothing pending.
    await preferences.flush()
    await vi.advanceTimersByTimeAsync(5000)
    expect(backend.writes).toHaveLength(1)
  })

  it('never have two writes on their way: the latest follows the one in flight', async () => {
    const preferences = usePreferencesStore()
    let open: () => void = () => {}
    backend.gate = new Promise<void>((resolve) => (open = resolve))
    preferences.setPanSpeed(2)
    await vi.advanceTimersByTimeAsync(300)
    // The first write is held up; more changes come in meanwhile.
    preferences.setPanSpeed(2.5)
    await vi.advanceTimersByTimeAsync(300)
    preferences.setPanSpeed(3)
    await vi.advanceTimersByTimeAsync(300)
    expect(backend.calls.filter((c) => c === 'set_preferences')).toHaveLength(1)
    backend.gate = null
    open()
    await vi.advanceTimersByTimeAsync(10)
    expect(backend.writes.map((w) => w.pan_speed)).toEqual([2, 3])
    expect(backend.file).toMatchObject({ pan_speed: 3 })
  })

  it('go on with the defaults when they cannot be read, and say so', async () => {
    backend.failReads = true
    const preferences = usePreferencesStore()
    await expect(preferences.load()).resolves.toBeUndefined()
    expect(preferences.loaded).toBe(true)
    expect(preferences.wheel).toEqual({ mode: 'auto', panSpeed: 1, zoomSpeed: 1 })
    expect(preferences.problem).toMatch(/could not be read/)
    // The settings still work, and a write that goes through clears it.
    backend.failReads = false
    preferences.setScroll('trackpad')
    expect(preferences.wheel.mode).toBe('trackpad')
    await vi.advanceTimersByTimeAsync(300)
    expect(preferences.problem).toBeNull()
  })

  it('keep a change that cannot be written, say so, and try again with the next', async () => {
    const preferences = usePreferencesStore()
    await preferences.load()
    backend.failWrites = true
    preferences.setZoomSpeed(2)
    preferences.tune('damping', 0.75)
    await vi.advanceTimersByTimeAsync(300)
    // It applies all the same.
    expect(preferences.zoomSpeed).toBe(2)
    expect(TUNING.damping).toBe(0.75)
    expect(preferences.problem).toMatch(/could not be saved/)
    expect(backend.file).toBeNull()

    backend.failWrites = false
    preferences.setZoomSpeed(2.1)
    await vi.advanceTimersByTimeAsync(300)
    expect(preferences.problem).toBeNull()
    expect(backend.file).toMatchObject({ zoom_speed: 2.1, physics: { damping: 0.75 } })
  })

  it('mark the page as calm for the stylesheet, and unmark it', async () => {
    const preferences = usePreferencesStore()
    expect(document.documentElement.dataset.motion).toBeUndefined()
    expect(preferences.calm).toBe(false)
    preferences.setMotion('calm')
    expect(preferences.calm).toBe(true)
    await nextTick()
    expect(document.documentElement.dataset.motion).toBe('calm')
    preferences.setMotion('system')
    await nextTick()
    expect(document.documentElement.dataset.motion).toBeUndefined()
  })

  it('follow the system when it asks for less motion', () => {
    const listeners: ((event: { matches: boolean }) => void)[] = []
    const query = {
      matches: true,
      addEventListener: (_: string, listener: (event: { matches: boolean }) => void) =>
        listeners.push(listener),
    }
    vi.stubGlobal('matchMedia', () => query)
    window.matchMedia = (() => query) as unknown as typeof window.matchMedia
    const preferences = usePreferencesStore()
    expect(preferences.motion).toBe('system')
    expect(preferences.calm).toBe(true)
    // Changed in the system's settings while the app runs.
    listeners.forEach((listener) => listener({ matches: false }))
    expect(preferences.calm).toBe(false)
    vi.unstubAllGlobals()
  })
})

describe('the feel of the layout', () => {
  it('changes as a number does, wakes the layout on the canvas, and is kept', async () => {
    const topology = withLayout()
    const preferences = usePreferencesStore()
    await preferences.load()
    topology.settleLayout()
    const wake = topology.layoutWake
    const control = topology.bubbles.find((b) => b.key === 'net:10.0.1.0/24')!
    const radius = control.r

    preferences.tune('rimPad', 90)
    expect(TUNING.rimPad).toBe(90)
    expect(preferences.physics).toEqual({ rimPad: 90 })
    expect(preferences.physicsChanges).toBe(1)
    // The canvas is told there is something to run.
    expect(topology.layoutWake).toBe(wake + 1)
    expect(topology.advanceLayout().moving).toBe(true)
    topology.settleLayout()
    expect(control.r).toBeCloseTo(radius + 34, 6)

    await vi.advanceTimersByTimeAsync(300)
    expect(backend.file).toMatchObject({ physics: { rimPad: 90 } })
  })

  it('leaves a number alone that is set to what it is, in range or by its limits', async () => {
    const topology = withLayout()
    const preferences = usePreferencesStore()
    const wake = topology.layoutWake
    preferences.tune('rimPad', TUNING_DEFAULTS.rimPad)
    // Devices can be held no further apart than their slots seat them.
    preferences.tune('deviceSpacing', 104)
    preferences.tune('deviceSpacing', 170)
    expect(preferences.physics).toEqual({ deviceSpacing: 104 })
    expect(topology.layoutWake).toBe(wake + 1)
    await vi.advanceTimersByTimeAsync(300)
    expect(backend.writes).toHaveLength(1)
  })

  it('goes back to the built-in numbers, and the reset can be taken back', async () => {
    const topology = withLayout()
    const preferences = usePreferencesStore()
    preferences.tune('damping', 0.75)
    preferences.tune('bubbleGap', 90)
    expect(preferences.physicsBeforeReset).toBeNull()
    const wake = topology.layoutWake

    preferences.resetPhysics()
    expect(TUNING).toEqual(TUNING_DEFAULTS)
    expect(preferences.physics).toEqual({})
    expect(topology.layoutWake).toBe(wake + 1)
    expect(preferences.physicsBeforeReset).toEqual({ bubbleGap: 90, damping: 0.75 })
    await vi.advanceTimersByTimeAsync(300)
    expect(backend.file).toMatchObject({ physics: {} })

    preferences.undoResetPhysics()
    expect(TUNING.damping).toBe(0.75)
    expect(TUNING.bubbleGap).toBe(90)
    expect(preferences.physics).toEqual({ bubbleGap: 90, damping: 0.75 })
    expect(preferences.physicsBeforeReset).toBeNull()
    await vi.advanceTimersByTimeAsync(300)
    expect(backend.file).toMatchObject({ physics: { bubbleGap: 90, damping: 0.75 } })

    // The way back closes with the next change after a reset.
    preferences.resetPhysics()
    preferences.tune('passes', 6)
    expect(preferences.physicsBeforeReset).toBeNull()
    preferences.undoResetPhysics()
    expect(preferences.physics).toEqual({ passes: 6 })
    // And a reset of nothing is nothing.
    preferences.tune('passes', TUNING_DEFAULTS.passes)
    const writes = backend.writes.length
    await vi.advanceTimersByTimeAsync(300)
    preferences.resetPhysics()
    await vi.advanceTimersByTimeAsync(300)
    expect(backend.writes.length).toBe(writes + 1)
  })

  it('shakes the layout on the canvas, and does nothing where there is none', () => {
    const preferences = usePreferencesStore()
    // No project, no layout: nothing to shake, nothing thrown.
    const empty = useTopologyStore()
    preferences.shake()
    preferences.tune('damping', 0.7)
    expect(empty.layoutWake).toBe(0)

    const topology = withLayout()
    topology.settleLayout()
    const wake = topology.layoutWake
    expect(topology.advanceLayout().moving).toBe(false)
    preferences.shake()
    expect(topology.layoutWake).toBe(wake + 1)
    expect(topology.advanceLayout().moving).toBe(true)
    // Shaking changes no number: there is nothing to write.
    expect(preferences.physics).toEqual({ damping: 0.7 })
  })

  it('opens a project by the numbers that were loaded before it', async () => {
    backend.file = { physics: { minRadius: 130, emptyRadius: 100 } }
    const preferences = usePreferencesStore()
    await preferences.load()
    const topology = withLayout()
    for (const bubble of topology.bubbles) expect(bubble.r).toBeGreaterThanOrEqual(130)
  })
})
