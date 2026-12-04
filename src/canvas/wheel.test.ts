import { describe, expect, it } from 'vitest'
import { readWheel, wheelSource, type WheelMemory, type WheelSample } from './wheel'

/** A wheel event with only what differs from a plain vertical pixel scroll. */
function sample(fields: Partial<WheelSample>): WheelSample {
  return {
    deltaX: 0,
    deltaY: 0,
    deltaMode: 0,
    ctrlKey: false,
    metaKey: false,
    timeStamp: 0,
    ...fields,
  }
}

function fresh(): WheelMemory {
  return { trackpadUntil: 0 }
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
    expect(intent).toEqual({ kind: 'pan', dx: -6, dy: 14 })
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
    expect(up).toEqual({ kind: 'zoom', factor: 1.1 })
    expect(down).toEqual({ kind: 'zoom', factor: 1 / 1.1 })
    // However far one event says the wheel turned, it is one step.
    const fast = readWheel(sample({ deltaY: -400, wheelDeltaY: 480 }), fresh())
    expect(fast).toEqual({ kind: 'zoom', factor: 1.1 })
  })

  it('always zooms with Ctrl or Cmd held', () => {
    // A mouse wheel with Ctrl: still a notch.
    expect(readWheel(sample({ deltaY: -100, wheelDeltaY: 120, ctrlKey: true }), fresh())).toEqual({
      kind: 'zoom',
      factor: 1.1,
    })
    // Two fingers with Cmd: zoom instead of pan.
    const cmd = readWheel(sample({ deltaY: 5, wheelDeltaY: -15, metaKey: true }), fresh())
    expect(cmd.kind).toBe('zoom')
    expect(cmd.kind === 'zoom' && cmd.factor).toBeLessThan(1)
    // A mouse wheel on macOS with Cmd.
    expect(
      readWheel(sample({ deltaY: 4.000244140625, wheelDeltaY: -12, metaKey: true }), fresh()),
    ).toEqual({ kind: 'zoom', factor: 1 / 1.1 })
  })

  it('keeps reading a slide as a trackpad when one event looks like a notch', () => {
    const memory = fresh()
    expect(readWheel(sample({ deltaY: 9, wheelDeltaY: -27, timeStamp: 1000 }), memory).kind).toBe(
      'pan',
    )
    // Mid-slide, exactly forty pixels: a notch by the numbers.
    const middle = readWheel(sample({ deltaY: 40, wheelDeltaY: -120, timeStamp: 1016 }), memory)
    expect(middle).toEqual({ kind: 'pan', dx: 0, dy: -40 })
    // Long after the slide has ended, the same numbers are a wheel again.
    const later = readWheel(sample({ deltaY: 40, wheelDeltaY: -120, timeStamp: 3000 }), memory)
    expect(later.kind).toBe('zoom')
  })

  it('takes a wheel that reports lines for a wheel even right after a slide', () => {
    const memory = fresh()
    readWheel(sample({ deltaY: 9, wheelDeltaY: -27, timeStamp: 1000 }), memory)
    const notch = readWheel(sample({ deltaY: 3, deltaMode: 1, timeStamp: 1010 }), memory)
    expect(notch.kind).toBe('zoom')
  })

  it('never lets one pinch event fling the view', () => {
    const burst = readWheel(sample({ deltaY: -49, wheelDeltaY: 120, ctrlKey: true }), fresh())
    const worse = readWheel(sample({ deltaY: -3000, metaKey: true, deltaX: 1 }), fresh())
    expect(burst.kind === 'zoom' && burst.factor).toBeLessThan(2)
    expect(worse.kind === 'zoom' && worse.factor).toBeLessThan(2)
  })
})
