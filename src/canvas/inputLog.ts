import {
  wheelSource,
  type WheelIntent,
  type WheelRule,
  type WheelSample,
  type WheelSource,
} from './wheel'

/**
 * What the pointing device really sends. Every trackpad, mouse and driver
 * reports scrolling a little differently, and the only way to know what one
 * of them does is to look: this hands each wheel and pinch event on the
 * canvas, with what it was read as, to whoever asked to watch.
 *
 * Nobody watches unless the readout in the physics panel is open; until
 * then the canvas pays one comparison per event for it.
 */

/** A wheel event, or one of the pinch events WebKit sends instead. */
export type InputType = 'wheel' | 'gesturestart' | 'gesturechange' | 'gestureend'

export interface InputEntry {
  id: number
  type: InputType
  deltaX: number
  deltaY: number
  /** 0 pixels, 1 lines, 2 pages. */
  deltaMode: number
  ctrlKey: boolean
  metaKey: boolean
  shiftKey: boolean
  /** The older wheel reading; null where the engine has none. */
  wheelDeltaY: number | null
  /** A pinch's scale, relative to where it started; null for a wheel event. */
  scale: number | null
  /** Milliseconds since the event before it; null for the first one seen. */
  gap: number | null
  /** What the numbers alone say it came from, whatever the setting. */
  source: WheelSource | null
  /** What the canvas did with it, and by which rule. */
  read: 'pan' | 'zoom'
  rule: WheelRule | 'gesture'
}

type Watcher = (entry: InputEntry) => void

let watcher: Watcher | null = null
let lastAt: number | null = null
let nextId = 1

/** Hand every event to `to` from now on, or to nobody. */
export function watchInput(to: Watcher | null): void {
  watcher = to
  lastAt = null
}

export function inputWatched(): boolean {
  return watcher !== null
}

function gapTo(timeStamp: number): number | null {
  const gap = lastAt === null ? null : timeStamp - lastAt
  lastAt = timeStamp
  return gap
}

/** A wheel event and what `readWheel` made of it. */
export function noteWheel(sample: WheelSample, intent: WheelIntent): void {
  watcher?.({
    id: nextId++,
    type: 'wheel',
    deltaX: sample.deltaX,
    deltaY: sample.deltaY,
    deltaMode: sample.deltaMode,
    ctrlKey: sample.ctrlKey,
    metaKey: sample.metaKey,
    shiftKey: sample.shiftKey,
    wheelDeltaY: sample.wheelDeltaY ?? null,
    scale: null,
    gap: gapTo(sample.timeStamp),
    source: wheelSource(sample),
    read: intent.kind,
    rule: intent.rule,
  })
}

/** One of WebKit's pinch events, which are a zoom by what they are. */
export function noteGesture(
  type: Exclude<InputType, 'wheel'>,
  scale: number,
  timeStamp: number,
): void {
  watcher?.({
    id: nextId++,
    type,
    deltaX: 0,
    deltaY: 0,
    deltaMode: 0,
    ctrlKey: false,
    metaKey: false,
    shiftKey: false,
    wheelDeltaY: null,
    scale,
    gap: gapTo(timeStamp),
    source: null,
    read: 'zoom',
    rule: 'gesture',
  })
}
