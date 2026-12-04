import { describe, expect, it } from 'vitest'
import {
  readWheel,
  wheelSource,
  WHEEL_DEFAULTS,
  type ScrollMode,
  type WheelIntent,
  type WheelMemory,
  type WheelSample,
  type WheelSettings,
} from './wheel'

/** A wheel event with only what differs from a plain vertical pixel scroll. */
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

function fresh(): WheelMemory {
  return { trackpadUntil: 0 }
}

function reading(mode: ScrollMode, speeds: Partial<WheelSettings> = {}): WheelSettings {
  return { ...WHEEL_DEFAULTS, mode, ...speeds }
}

/** Read a run of events as they would arrive, a frame apart. */
function stream(events: Partial<WheelSample>[], settings?: WheelSettings): WheelIntent[] {
  const memory = fresh()
  return events.map((fields, index) =>
    readWheel(sample({ timeStamp: 1000 + index * 16, ...fields }), memory, settings),
  )
}

/** How far a run of events moved the view, and how far it zoomed. */
function total(intents: WheelIntent[]): { dx: number; dy: number; factor: number } {
  const sum = { dx: 0, dy: 0, factor: 1 }
  for (const intent of intents) {
    if (intent.kind === 'pan') {
      sum.dx += intent.dx
      sum.dy += intent.dy
    } else {
      sum.factor *= intent.factor
    }
  }
  return sum
}

describe('telling a mouse wheel from a trackpad', () => {
  it('takes line and page deltas for a mouse wheel', () => {
    expect(wheelSource(sample({ deltaY: 3, deltaMode: 1 }))).toBe('wheel')
    expect(wheelSource(sample({ deltaY: -1, deltaMode: 2 }))).toBe('wheel')
  })

  it('takes the tenths of a line WebKit reports on macOS for a mouse wheel', () => {
    // One slow notch, and a faster turn of the same wheel.
    expect(wheelSource(sample({ deltaY: 4.000244140625, wheelDeltaY: -12 }))).toBe('wheel')
    expect(wheelSource(sample({ deltaY: -28.001708984375, wheelDeltaY: 84 }))).toBe('wheel')
  })

  it('takes whole notches of 120 for a mouse wheel, unless a trackpad was just in use', () => {
    // Chromium on Windows: a hundred pixels and one notch.
    expect(wheelSource(sample({ deltaY: 100, wheelDeltaY: -120 }))).toBe('likely-wheel')
    // WebKitGTK: one line of forty pixels and one notch.
    expect(wheelSource(sample({ deltaY: -40, wheelDeltaY: 120 }))).toBe('likely-wheel')
    // No older reading at all: whole hundreds.
    expect(wheelSource(sample({ deltaY: 200 }))).toBe('likely-wheel')
  })

  it('takes small, two-axis or uneven pixel deltas for a trackpad', () => {
    expect(wheelSource(sample({ deltaY: 3, wheelDeltaY: -9 }))).toBe('trackpad')
    expect(wheelSource(sample({ deltaY: 7.5, wheelDeltaY: -22 }))).toBe('trackpad')
    expect(wheelSource(sample({ deltaX: 12, deltaY: 40, wheelDeltaY: -120 }))).toBe('trackpad')
    expect(wheelSource(sample({ deltaX: -30 }))).toBe('trackpad')
    expect(wheelSource(sample({ deltaY: 37 }))).toBe('trackpad')
  })

  it('takes a pinch for a trackpad, though Chromium reports it in notches', () => {
    expect(wheelSource(sample({ deltaY: -2.4, wheelDeltaY: 120, ctrlKey: true }))).toBe('trackpad')
    expect(wheelSource(sample({ deltaY: 11, wheelDeltaY: -120, ctrlKey: true }))).toBe('trackpad')
  })
})

describe('reading a wheel event', () => {
  it('pans with two fingers, in both axes, the way the content follows the fingers', () => {
    const intent = readWheel(sample({ deltaX: 6, deltaY: -14, wheelDeltaY: 42 }), fresh())
    expect(intent).toEqual({ kind: 'pan', dx: -6, dy: 14, coarse: false, rule: 'two-axis' })
  })

  it('zooms with a pinch, in proportion and reversibly', () => {
    const memory = fresh()
    const open = readWheel(sample({ deltaY: -8, wheelDeltaY: 120, ctrlKey: true }), memory)
    const close = readWheel(
      sample({ deltaY: 8, wheelDeltaY: -120, ctrlKey: true, timeStamp: 16 }),
      memory,
    )
    expect(open.kind).toBe('zoom')
    expect(close.kind).toBe('zoom')
    if (open.kind !== 'zoom' || close.kind !== 'zoom') return
    expect(open.rule).toBe('pinch')
    expect(open.factor).toBeGreaterThan(1)
    expect(open.factor * close.factor).toBeCloseTo(1, 10)
    // A wider pinch zooms further.
    const wider = readWheel(
      sample({ deltaY: -16, wheelDeltaY: 120, ctrlKey: true, timeStamp: 32 }),
      memory,
    )
    expect(wider.kind === 'zoom' && wider.factor).toBeGreaterThan(open.factor)
  })

  it('zooms a notch at a time with a mouse wheel, in on the way up', () => {
    const up = readWheel(sample({ deltaY: -100, wheelDeltaY: 120 }), fresh())
    const down = readWheel(sample({ deltaY: 100, wheelDeltaY: -120 }), fresh())
    expect(up).toEqual({ kind: 'zoom', factor: 1.1, rule: 'notches' })
    expect(down).toEqual({ kind: 'zoom', factor: 1 / 1.1, rule: 'notches' })
    // However far one event says the wheel turned, it is one step.
    const fast = readWheel(sample({ deltaY: -400, wheelDeltaY: 480 }), fresh())
    expect(fast).toEqual({ kind: 'zoom', factor: 1.1, rule: 'notches' })
  })

  it('always zooms with Ctrl or Cmd held', () => {
    // A mouse wheel with Ctrl: still a notch.
    expect(readWheel(sample({ deltaY: -100, wheelDeltaY: 120, ctrlKey: true }), fresh())).toEqual({
      kind: 'zoom',
      factor: 1.1,
      rule: 'notches',
    })
    // Two fingers with Cmd: zoom instead of pan.
    const cmd = readWheel(sample({ deltaY: 5, wheelDeltaY: -15, metaKey: true }), fresh())
    expect(cmd.kind).toBe('zoom')
    expect(cmd.rule).toBe('modifier')
    expect(cmd.kind === 'zoom' && cmd.factor).toBeLessThan(1)
    // A mouse wheel on macOS with Cmd.
    expect(
      readWheel(sample({ deltaY: 4.000244140625, wheelDeltaY: -12, metaKey: true }), fresh()),
    ).toEqual({ kind: 'zoom', factor: 1 / 1.1, rule: 'line-tenths' })
  })

  it('keeps reading a slide as a trackpad when one event looks like a notch', () => {
    const memory = fresh()
    expect(readWheel(sample({ deltaY: 9, wheelDeltaY: -27, timeStamp: 1000 }), memory).kind).toBe(
      'pan',
    )
    // Mid-slide, exactly forty pixels: a notch by the numbers.
    const middle = readWheel(sample({ deltaY: 40, wheelDeltaY: -120, timeStamp: 1016 }), memory)
    expect(middle).toEqual({ kind: 'pan', dx: 0, dy: -40, coarse: false, rule: 'mid-slide' })
    // Long after the slide has ended, the same numbers are a wheel again.
    const later = readWheel(sample({ deltaY: 40, wheelDeltaY: -120, timeStamp: 3000 }), memory)
    expect(later.kind).toBe('zoom')
  })

  it('takes a wheel that reports lines for a wheel even right after a slide', () => {
    const memory = fresh()
    readWheel(sample({ deltaY: 9, wheelDeltaY: -27, timeStamp: 1000 }), memory)
    const notch = readWheel(sample({ deltaY: 3, deltaMode: 1, timeStamp: 1010 }), memory)
    expect(notch).toEqual({ kind: 'zoom', factor: 1 / 1.1, rule: 'lines' })
  })

  it('pans sideways with a wheel that turns that way, which only lines can say', () => {
    const tilt = readWheel(sample({ deltaX: 3, deltaMode: 1 }), fresh())
    expect(tilt).toEqual({ kind: 'pan', dx: -120, dy: 0, coarse: true, rule: 'lines' })
  })

  it('never lets one pinch event fling the view', () => {
    const burst = readWheel(sample({ deltaY: -49, wheelDeltaY: 120, ctrlKey: true }), fresh())
    const worse = readWheel(sample({ deltaY: -3000, metaKey: true, deltaX: 1 }), fresh())
    expect(burst.kind === 'zoom' && burst.factor).toBeLessThan(2)
    expect(worse.kind === 'zoom' && worse.factor).toBeLessThan(2)
  })
})

describe('reading everything as a trackpad', () => {
  const trackpad = reading('trackpad')

  it('pans with whatever arrives, a mouse wheel too', () => {
    // What Automatic would have zoomed by.
    const notch = sample({ deltaY: 100, wheelDeltaY: -120 })
    expect(readWheel(notch, fresh()).kind).toBe('zoom')
    expect(readWheel(notch, fresh(), trackpad)).toEqual({
      kind: 'pan',
      dx: 0,
      dy: -100,
      coarse: true,
      rule: 'trackpad-setting',
    })
    // Two fingers are followed exactly, and are no coarse step.
    expect(
      readWheel(sample({ deltaX: 6, deltaY: -14, wheelDeltaY: 42 }), fresh(), trackpad),
    ).toEqual({ kind: 'pan', dx: -6, dy: 14, coarse: false, rule: 'trackpad-setting' })
    // A wheel that counts in lines pans by lines.
    const lines = readWheel(sample({ deltaY: 3, deltaMode: 1 }), fresh(), trackpad)
    expect(lines).toMatchObject({ kind: 'pan', dx: 0, dy: -120, coarse: true })
  })

  it('zooms with Ctrl or Cmd held: a pinch in proportion, a wheel by the notch', () => {
    const pinch = readWheel(
      sample({ deltaY: -8, wheelDeltaY: 120, ctrlKey: true }),
      fresh(),
      trackpad,
    )
    expect(pinch).toEqual({ kind: 'zoom', factor: Math.exp(0.08), rule: 'pinch' })
    const wheel = readWheel(
      sample({ deltaY: -100, wheelDeltaY: 120, ctrlKey: true }),
      fresh(),
      trackpad,
    )
    expect(wheel).toEqual({ kind: 'zoom', factor: 1.1, rule: 'modifier' })
    const cmd = readWheel(
      sample({ deltaY: 30, wheelDeltaY: -90, metaKey: true }),
      fresh(),
      trackpad,
    )
    expect(cmd).toEqual({ kind: 'zoom', factor: Math.exp(-0.3), rule: 'modifier' })
  })
})

describe('reading everything as a mouse', () => {
  const mouse = reading('mouse')

  it('zooms by the notch with the wheel', () => {
    expect(readWheel(sample({ deltaY: -100, wheelDeltaY: 120 }), fresh(), mouse)).toEqual({
      kind: 'zoom',
      factor: 1.1,
      rule: 'mouse-setting',
    })
    expect(readWheel(sample({ deltaY: 300, wheelDeltaY: -360 }), fresh(), mouse)).toEqual({
      kind: 'zoom',
      factor: 1 / 1.1,
      rule: 'mouse-setting',
    })
    expect(readWheel(sample({ deltaY: -3, deltaMode: 1 }), fresh(), mouse)).toEqual({
      kind: 'zoom',
      factor: 1.1,
      rule: 'mouse-setting',
    })
  })

  it('zooms in proportion with a wheel that scrolls smoothly: a hundred pixels to the notch', () => {
    // What Automatic would have panned by.
    const smooth = [{ deltaY: 12.5 }, { deltaY: 37.5 }, { deltaY: 31.25 }, { deltaY: 18.75 }]
    expect(stream(smooth).every((intent) => intent.kind === 'pan')).toBe(true)
    const read = stream(smooth, mouse)
    expect(read.every((intent) => intent.kind === 'zoom')).toBe(true)
    expect(total(read).factor).toBeCloseTo(1 / 1.1, 10)
    // One event cannot fling the view.
    const lurch = readWheel(sample({ deltaY: -5000.5 }), fresh(), mouse)
    expect(lurch.kind === 'zoom' && lurch.factor).toBeCloseTo(1.1 ** 3, 10)
  })

  it('pans sideways with Shift held, whichever axis the system reports it on', () => {
    // Windows and Linux leave the turning to the page.
    expect(
      readWheel(sample({ deltaY: 100, wheelDeltaY: -120, shiftKey: true }), fresh(), mouse),
    ).toEqual({ kind: 'pan', dx: -100, dy: 0, coarse: true, rule: 'sideways' })
    // Chromium and macOS have turned it already.
    expect(readWheel(sample({ deltaX: -100, shiftKey: true }), fresh(), mouse)).toEqual({
      kind: 'pan',
      dx: 100,
      dy: 0,
      coarse: false,
      rule: 'sideways',
    })
    // A wheel that tilts needs no Shift.
    expect(readWheel(sample({ deltaX: 40 }), fresh(), mouse)).toMatchObject({
      kind: 'pan',
      dx: -40,
      dy: 0,
    })
  })

  it('still zooms with Ctrl or Cmd held, and a pinch stays a pinch', () => {
    expect(
      readWheel(sample({ deltaY: -100, wheelDeltaY: 120, ctrlKey: true }), fresh(), mouse),
    ).toEqual({ kind: 'zoom', factor: 1.1, rule: 'modifier' })
    // Shift does not turn a zoom with Ctrl into a pan.
    expect(
      readWheel(
        sample({ deltaY: -100, wheelDeltaY: 120, ctrlKey: true, shiftKey: true }),
        fresh(),
        mouse,
      ).kind,
    ).toBe('zoom')
    const pinch = readWheel(sample({ deltaY: -8, wheelDeltaY: 120, ctrlKey: true }), fresh(), mouse)
    expect(pinch).toEqual({ kind: 'zoom', factor: Math.exp(0.08), rule: 'pinch' })
  })
})

describe('pan and zoom speed', () => {
  it('multiplies how far a pan goes, in every way of reading', () => {
    const slide = sample({ deltaX: 6, deltaY: -14, wheelDeltaY: 42 })
    expect(readWheel(slide, fresh(), reading('auto', { panSpeed: 2.5 }))).toMatchObject({
      dx: -15,
      dy: 35,
    })
    expect(readWheel(slide, fresh(), reading('trackpad', { panSpeed: 0.5 }))).toMatchObject({
      dx: -3,
      dy: 7,
    })
    expect(
      readWheel(
        sample({ deltaY: 100, wheelDeltaY: -120, shiftKey: true }),
        fresh(),
        reading('mouse', { panSpeed: 1.5 }),
      ),
    ).toMatchObject({ dx: -150, dy: 0 })
    // The zoom is not touched by it.
    expect(
      readWheel(
        sample({ deltaY: -100, wheelDeltaY: 120 }),
        fresh(),
        reading('auto', { panSpeed: 3 }),
      ),
    ).toMatchObject({ factor: 1.1 })
  })

  it('raises the zoom to the speed, so in and out still cancel', () => {
    const fast = reading('auto', { zoomSpeed: 2 })
    const up = readWheel(sample({ deltaY: -100, wheelDeltaY: 120 }), fresh(), fast)
    const down = readWheel(sample({ deltaY: 100, wheelDeltaY: -120 }), fresh(), fast)
    expect(up.kind === 'zoom' && up.factor).toBeCloseTo(1.21, 12)
    expect(up.kind === 'zoom' && down.kind === 'zoom' && up.factor * down.factor).toBeCloseTo(1, 12)

    const slow = reading('auto', { zoomSpeed: 0.5 })
    const pinch = readWheel(sample({ deltaY: -8, wheelDeltaY: 120, ctrlKey: true }), fresh(), slow)
    expect(pinch.kind === 'zoom' && pinch.factor).toBeCloseTo(Math.exp(0.04), 12)
    const smooth = readWheel(sample({ deltaY: -50.5 }), fresh(), reading('mouse', { zoomSpeed: 2 }))
    expect(smooth.kind === 'zoom' && smooth.factor).toBeCloseTo(1.1 ** 1.01, 12)
    // The pan is not touched by it.
    expect(readWheel(sample({ deltaX: 6, deltaY: -14 }), fresh(), fast)).toMatchObject({
      dx: -6,
      dy: 14,
    })
  })
})

// What Chromium in WebView2 hands the page on Windows, as far as it is
// known without the hardware: these are the shapes the three ways of
// reading have to make sense of there.
describe('what a Windows touchpad and mouse send', () => {
  // A precision touchpad pinching: Ctrl set by the browser, small deltas
  // with fractions, and a whole notch in the older reading.
  const pinch = [-1.25, -3.75, -6.5, -8.25, -5, -2.5].map((deltaY) => ({
    deltaY,
    wheelDeltaY: 120,
    ctrlKey: true,
  }))
  // A precision touchpad, two fingers moving diagonally: both axes at once,
  // in pixels with fractions.
  const precise = [
    { deltaX: 1.25, deltaY: -2.5, wheelDeltaY: 3 },
    { deltaX: 6.25, deltaY: -11.25, wheelDeltaY: 13 },
    { deltaX: 12.5, deltaY: -22.5, wheelDeltaY: 27 },
    { deltaX: 8.75, deltaY: -17.5, wheelDeltaY: 21 },
    { deltaX: 2.5, deltaY: -5, wheelDeltaY: 6 },
  ]
  // A touchpad whose driver speaks in mouse-wheel messages: whole notches,
  // one axis at a time. Vertical first, then the same gesture sideways.
  const coarse = [
    { deltaY: 100, wheelDeltaY: -120 },
    { deltaY: 100, wheelDeltaY: -120 },
    { deltaY: 200, wheelDeltaY: -240 },
    { deltaX: 100, wheelDeltaY: 0 },
    { deltaX: 100, wheelDeltaY: 0 },
  ]

  it('zooms with the pinch in every way of reading, by the same amount', () => {
    const expected = Math.exp(27.25 * 0.01)
    for (const mode of ['auto', 'trackpad', 'mouse'] as const) {
      const read = stream(pinch, reading(mode))
      expect(read.every((intent) => intent.kind === 'zoom' && intent.rule === 'pinch')).toBe(true)
      expect(total(read).factor, mode).toBeCloseTo(expected, 10)
    }
  })

  it('pans with the precise two-axis stream, adding nothing and losing nothing', () => {
    for (const mode of ['auto', 'trackpad'] as const) {
      const read = stream(precise, reading(mode))
      expect(read.every((intent) => intent.kind === 'pan' && !intent.coarse)).toBe(true)
      expect(total(read)).toMatchObject({ dx: -31.25, dy: 58.75 })
    }
    // Each event moves on both axes at once: the reading never picks one.
    for (const intent of stream(precise)) {
      expect(intent.kind === 'pan' && intent.dx !== 0 && intent.dy !== 0).toBe(true)
    }
  })

  it('keeps an axis that goes quiet for an event or two out of the wheel reading', () => {
    // Locked to the vertical by the system: no sideways part, whole pixels,
    // and now and then exactly a hundred of them.
    const locked = [
      { deltaY: -12, wheelDeltaY: 14 },
      { deltaY: -100, wheelDeltaY: 120 },
      { deltaY: -41, wheelDeltaY: 49 },
    ]
    const read = stream(locked)
    expect(read.map((intent) => intent.kind)).toEqual(['pan', 'pan', 'pan'])
    expect(read[1].rule).toBe('mid-slide')
    expect(total(read)).toMatchObject({ dx: 0, dy: 153 })
  })

  it('reads the coarse one-axis stream as a wheel unless told it is a trackpad', () => {
    // By its numbers it is a mouse wheel: the vertical notches zoom, and
    // the sideways ones, which no wheel zoom has, pan.
    const auto = stream(coarse)
    expect(auto.map((intent) => intent.kind)).toEqual(['zoom', 'zoom', 'zoom', 'pan', 'pan'])

    // Told that it is a trackpad, all of it pans, in the steps it came in,
    // marked as coarse so the canvas can ease them.
    const read = stream(coarse, reading('trackpad', { panSpeed: 0.5 }))
    expect(read.every((intent) => intent.kind === 'pan')).toBe(true)
    expect(total(read)).toMatchObject({ dx: -100, dy: -200 })
    expect(read.slice(0, 3).every((intent) => intent.kind === 'pan' && intent.coarse)).toBe(true)
  })

  it('zooms by the notch with a mouse wheel, and by the notch again with Ctrl', () => {
    const notches = [
      { deltaY: -100, wheelDeltaY: 120 },
      { deltaY: -100, wheelDeltaY: 120 },
    ]
    for (const mode of ['auto', 'mouse'] as const) {
      expect(total(stream(notches, reading(mode))).factor).toBeCloseTo(1.21, 12)
    }
    const held = notches.map((event) => ({ ...event, ctrlKey: true }))
    for (const mode of ['auto', 'trackpad', 'mouse'] as const) {
      expect(total(stream(held, reading(mode))).factor, mode).toBeCloseTo(1.21, 12)
    }
  })
})
