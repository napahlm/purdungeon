/**
 * What a wheel event means on the canvas. The browser sends the same event
 * for three different things: two fingers sliding on a trackpad (pan), a
 * pinch on a trackpad (zoom, sent with `ctrlKey` set where the webview does
 * not send gesture events), and a mouse wheel turning (zoom, since a wheel
 * has one axis and cannot pan). Nothing in the event says which it is, so
 * it is read from the numbers.
 *
 * That reading can be wrong for hardware nobody here has had in their
 * hands, so it can be overruled. Told that everything is a trackpad, or
 * that everything is a mouse, the setting says whether an event pans or
 * zooms, and the numbers only say how large a step it is.
 */

/** The fields of a `WheelEvent` the reading needs. */
export interface WheelSample {
  deltaX: number
  deltaY: number
  /** 0 pixels, 1 lines, 2 pages. */
  deltaMode: number
  ctrlKey: boolean
  metaKey: boolean
  shiftKey: boolean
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

/** How scrolling is read: from the numbers, or as the one device the user
 *  says they have. */
export type ScrollMode = 'auto' | 'trackpad' | 'mouse'

export interface WheelSettings {
  mode: ScrollMode
  /** How far a pan goes, as a multiple of what the event says. */
  panSpeed: number
  /** How far a zoom goes: the factor is raised to this, so zooming in and
   *  out by the same input still cancel. */
  zoomSpeed: number
}

export const WHEEL_DEFAULTS: Readonly<WheelSettings> = Object.freeze({
  mode: 'auto',
  panSpeed: 1,
  zoomSpeed: 1,
})

/**
 * Why an event was read the way it was.
 *  - `lines`: a wheel, which alone reports in lines or pages
 *  - `line-tenths`: a wheel, by the tenths of a line WebKit reports on macOS
 *  - `notches`: a wheel, by whole notches
 *  - `pinch`: a pinch, by small deltas with Ctrl set
 *  - `modifier`: Ctrl or Cmd is held, which always zooms
 *  - `two-axis`: a trackpad, by a sideways part or none at all
 *  - `pixels`: a trackpad, by pixel deltas that are no whole notch
 *  - `mid-slide`: a notch by its numbers, but a trackpad was just in use
 *  - `trackpad-setting`, `mouse-setting`: the setting says what it is
 *  - `sideways`: the mouse setting, with Shift held or the wheel tilted
 */
export type WheelRule =
  | 'lines'
  | 'line-tenths'
  | 'notches'
  | 'pinch'
  | 'modifier'
  | 'two-axis'
  | 'pixels'
  | 'mid-slide'
  | 'trackpad-setting'
  | 'mouse-setting'
  | 'sideways'

export type WheelIntent =
  | {
      kind: 'pan'
      dx: number
      dy: number
      /** The step came in a wheel's notches, not in a finger's pixels: a
       *  jump of that size is better eased into than made at once. */
      coarse: boolean
      rule: WheelRule
    }
  /** Multiply the scale by `factor`, about the pointer. */
  | { kind: 'zoom'; factor: number; rule: WheelRule }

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
/** Zoom per pixel of a wheel that scrolls smoothly, where the setting says
 *  the wheel zooms: a hundred pixels, which is what Chromium reports for a
 *  notch, zoom as far as a notch does. */
const SMOOTH_WHEEL_RATE = Math.log(NOTCH_ZOOM) / 100
/** The most one such event may count for: three notches' worth. */
const SMOOTH_WHEEL_MAX_DELTA = 300
/** The smallest step WebKit reports for a mouse wheel on macOS: a tenth of
 *  a line at forty pixels a line, as it comes out of single precision. */
const WEBKIT_WHEEL_STEP = 4.000244140625
/** A line and a page in pixels, for panning by an event that counts in them. */
const LINE_PX = 40
const PAGE_PX = 800

function nearWhole(value: number): boolean {
  return Math.abs(value - Math.round(value)) < 1e-3
}

/** What an event's numbers say about where it came from. `likely` is a
 *  wheel unless a trackpad was just in use. */
export type WheelSource = 'wheel' | 'likely-wheel' | 'trackpad'

/** What the numbers say, and which of them said it. */
function classify(sample: WheelSample): { source: WheelSource; rule: WheelRule } {
  if (sample.deltaMode !== 0) return { source: 'wheel', rule: 'lines' }
  if (sample.deltaX !== 0 || sample.deltaY === 0) return { source: 'trackpad', rule: 'two-axis' }
  const size = Math.abs(sample.deltaY)
  if (!Number.isInteger(sample.deltaY) && nearWhole(size / WEBKIT_WHEEL_STEP)) {
    return { source: 'wheel', rule: 'line-tenths' }
  }
  if (sample.ctrlKey && size < PINCH_BELOW) return { source: 'trackpad', rule: 'pinch' }
  const notches =
    sample.wheelDeltaY !== undefined && sample.wheelDeltaY !== 0
      ? Math.abs(sample.wheelDeltaY) % 120 === 0
      : Number.isInteger(sample.deltaY) && size % 100 === 0
  return notches
    ? { source: 'likely-wheel', rule: 'notches' }
    : { source: 'trackpad', rule: 'pixels' }
}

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
  return classify(sample).source
}

function clamp(value: number, most: number): number {
  return Math.max(-most, Math.min(most, value))
}

/** A delta in pixels, whatever the event counts in. */
function pixels(delta: number, deltaMode: number): number {
  return delta * (deltaMode === 1 ? LINE_PX : deltaMode === 2 ? PAGE_PX : 1)
}

/**
 * Read one wheel event: what the canvas should do, given what came before
 * and how the user wants scrolling read.
 *
 * Left to the numbers (`auto`), a wheel zooms and a trackpad pans. As a
 * trackpad, everything pans; as a mouse, everything zooms, and pans sideways
 * with Shift held. In every case Ctrl or Cmd held zooms: that is a pinch on
 * most trackpads, and the way to zoom with anything that otherwise pans.
 */
export function readWheel(
  sample: WheelSample,
  memory: WheelMemory,
  settings: Readonly<WheelSettings> = WHEEL_DEFAULTS,
): WheelIntent {
  const evidence = classify(sample)
  const held = sample.timeStamp < memory.trackpadUntil
  // One step of a wheel, as far as the numbers can say.
  const notch = evidence.source === 'wheel' || (evidence.source === 'likely-wheel' && !held)
  if (!notch) memory.trackpadUntil = sample.timeStamp + TRACKPAD_HOLD_MS
  const modifier = sample.ctrlKey || sample.metaKey
  const { mode, panSpeed, zoomSpeed } = settings

  const pan = (rule: WheelRule): WheelIntent => ({
    kind: 'pan',
    dx: 0 - pixels(sample.deltaX, sample.deltaMode) * panSpeed,
    dy: 0 - pixels(sample.deltaY, sample.deltaMode) * panSpeed,
    coarse: notch,
    rule,
  })
  // A wheel has one axis: with Shift held, most systems already report it
  // as the sideways one, and where they do not it is turned here.
  const sideways = (rule: WheelRule): WheelIntent => ({
    kind: 'pan',
    dx:
      0 - pixels(sample.deltaX !== 0 ? sample.deltaX : sample.deltaY, sample.deltaMode) * panSpeed,
    dy: 0,
    coarse: notch,
    rule,
  })
  // A notch is one step however far the event says the wheel turned;
  // anything finer zooms in proportion, at the rate of a pinch or, for a
  // wheel that scrolls smoothly, at a notch per hundred pixels.
  const zoom = (rule: WheelRule, rate = PINCH_RATE, most = PINCH_MAX_DELTA): WheelIntent => {
    if (notch) {
      const step = NOTCH_ZOOM ** zoomSpeed
      return { kind: 'zoom', factor: sample.deltaY > 0 ? 1 / step : step, rule }
    }
    return { kind: 'zoom', factor: Math.exp(-clamp(sample.deltaY, most) * rate * zoomSpeed), rule }
  }
  const pinched: WheelRule = evidence.rule === 'pinch' ? 'pinch' : 'modifier'

  if (mode === 'trackpad') return modifier ? zoom(pinched) : pan('trackpad-setting')
  if (mode === 'mouse') {
    if (modifier) return zoom(pinched)
    if (sample.shiftKey || sample.deltaY === 0) return sideways('sideways')
    return zoom('mouse-setting', SMOOTH_WHEEL_RATE, SMOOTH_WHEEL_MAX_DELTA)
  }
  if (notch) {
    // Only an event in lines can be a notch with no vertical part: a wheel
    // tilted or turned sideways.
    return sample.deltaY === 0 ? sideways(evidence.rule) : zoom(evidence.rule)
  }
  if (modifier) return zoom(pinched)
  return pan(evidence.source === 'likely-wheel' ? 'mid-slide' : evidence.rule)
}
