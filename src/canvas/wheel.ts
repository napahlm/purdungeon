/**
 * What a wheel event means on the canvas. The browser sends the same event
 * for three different things: two fingers sliding on a trackpad (pan), a
 * pinch on a trackpad (zoom, sent with `ctrlKey` set where the webview does
 * not send gesture events), and a mouse wheel turning (zoom, since a wheel
 * has one axis and cannot pan). Nothing in the event says which it is, so
 * it is read from the numbers.
 */

/** The fields of a `WheelEvent` the reading needs. */
export interface WheelSample {
  deltaX: number
  deltaY: number
  /** 0 pixels, 1 lines, 2 pages. */
  deltaMode: number
  ctrlKey: boolean
  metaKey: boolean
  /** The older wheel reading, in 120ths of a notch; absent in some engines. */
  wheelDeltaY?: number
  /** Milliseconds, as `event.timeStamp`. */
  timeStamp: number
}

/** What is remembered between events: until when the stream of them is
 *  taken to come from a trackpad. */
export interface WheelMemory {
  trackpadUntil: number
}

export type WheelIntent =
  | { kind: 'pan'; dx: number; dy: number }
  /** Multiply the scale by `factor`, about the pointer. */
  | { kind: 'zoom'; factor: number }

/** How long after a trackpad event the ones that follow are taken for
 *  trackpad events too. A slide and its momentum send hundreds of events,
 *  and now and then one of them looks exactly like a wheel notch. */
const TRACKPAD_HOLD_MS = 300
/** Zoom per notch of a mouse wheel. */
const NOTCH_ZOOM = 1.1
/** Zoom per pixel of a pinch: `exp(-delta * rate)`, so opening and closing
 *  the fingers by the same amount cancel exactly. This is the rate at which
 *  Chromium turns a pinch into wheel deltas, so the view follows the fingers. */
const PINCH_RATE = 0.01
/** The most one pinch event may count for, so a burst cannot fling the view. */
const PINCH_MAX_DELTA = 60
/** A pinch arrives as small deltas with `ctrlKey` set. Below this, an event
 *  with Ctrl is one, whatever else it looks like. */
const PINCH_BELOW = 50
/** The smallest step WebKit reports for a mouse wheel on macOS: a tenth of
 *  a line at forty pixels a line, as it comes out of single precision. */
const WEBKIT_WHEEL_STEP = 4.000244140625

function nearWhole(value: number): boolean {
  return Math.abs(value - Math.round(value)) < 1e-3
}

/** What an event's numbers say about where it came from. `likely` is a
 *  wheel unless a trackpad was just in use. */
export type WheelSource = 'wheel' | 'likely-wheel' | 'trackpad'

/**
 * Tell a mouse wheel from a trackpad by the numbers. A wheel has one axis
 * and turns in notches:
 *  - Firefox reports it in lines or pages, never in pixels. Certain.
 *  - WebKit on macOS reports pixels in whole tenths of a line, which are not
 *    whole pixels; a trackpad there reports whole pixels. Certain enough.
 *  - Chromium and WebKitGTK report whole notches of 120 in `wheelDeltaY`.
 *    So does a trackpad now and then in the middle of a slide, and so does
 *    Chromium for a pinch, but that with small deltas and Ctrl set.
 *  - Failing those, a whole number of hundreds on the vertical axis alone.
 * A wheel that the system or its driver smooths into pixel deltas cannot be
 * told from a trackpad; it pans, and zooms with Ctrl or Cmd held.
 */
export function wheelSource(sample: WheelSample): WheelSource {
  if (sample.deltaMode !== 0) return 'wheel'
  if (sample.deltaX !== 0 || sample.deltaY === 0) return 'trackpad'
  const size = Math.abs(sample.deltaY)
  if (!Number.isInteger(sample.deltaY) && nearWhole(size / WEBKIT_WHEEL_STEP)) return 'wheel'
  if (sample.ctrlKey && size < PINCH_BELOW) return 'trackpad'
  const notches =
    sample.wheelDeltaY !== undefined && sample.wheelDeltaY !== 0
      ? Math.abs(sample.wheelDeltaY) % 120 === 0
      : Number.isInteger(sample.deltaY) && size % 100 === 0
  return notches ? 'likely-wheel' : 'trackpad'
}

/**
 * Read one wheel event: what the canvas should do, given what came before.
 * Ctrl or Cmd held always zooms: that is a pinch on most trackpads, and the
 * way to zoom with anything that otherwise pans.
 */
export function readWheel(sample: WheelSample, memory: WheelMemory): WheelIntent {
  const source = wheelSource(sample)
  const held = sample.timeStamp < memory.trackpadUntil
  if (source === 'wheel' || (source === 'likely-wheel' && !held)) {
    return { kind: 'zoom', factor: sample.deltaY > 0 ? 1 / NOTCH_ZOOM : NOTCH_ZOOM }
  }
  memory.trackpadUntil = sample.timeStamp + TRACKPAD_HOLD_MS
  if (sample.ctrlKey || sample.metaKey) {
    const delta = Math.max(-PINCH_MAX_DELTA, Math.min(PINCH_MAX_DELTA, sample.deltaY))
    return { kind: 'zoom', factor: Math.exp(-delta * PINCH_RATE) }
  }
  return { kind: 'pan', dx: 0 - sample.deltaX, dy: 0 - sample.deltaY }
}
