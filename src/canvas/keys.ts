/**
 * Moving the view from the keyboard: the arrow keys pan, plus and minus
 * zoom, zero fits. It is the one way to move that does not depend on what a
 * trackpad or a mouse sends, and on how the system and the webview pass
 * that on.
 *
 * A key moves the view for as long as it is held, at a steady speed, so
 * that holding one is a glide and not the stutter of the keyboard's own
 * repeat. A tap is shorter than anyone can time, so every press counts for
 * at least a tap's length: tapping steps by the same amount each time.
 */

/** What a key does to the view. */
export type KeyAction = 'left' | 'right' | 'up' | 'down' | 'in' | 'out' | 'fit'

/** The actions that last for as long as their key is held. */
export type HeldAction = Exclude<KeyAction, 'fit'>

const ACTIONS: Record<string, KeyAction> = {
  ArrowLeft: 'left',
  ArrowRight: 'right',
  ArrowUp: 'up',
  ArrowDown: 'down',
  '+': 'in',
  '=': 'in',
  '-': 'out',
  _: 'out',
  '0': 'fit',
}

type Keys = Pick<KeyboardEvent, 'key' | 'ctrlKey' | 'metaKey' | 'altKey'>

/**
 * What a key press asks of the view, or null when it asks nothing of it.
 * Shift is free to be held (it is how a plus is typed, and makes the arrows
 * go faster); with Ctrl, Cmd or Alt the keys mean something else to the
 * system or to the app.
 */
export function keyAction(event: Keys): KeyAction | null {
  if (event.ctrlKey || event.metaKey || event.altKey) return null
  return ACTIONS[event.key] ?? null
}

/**
 * Whether what has the keyboard uses these keys itself: a field being typed
 * in, a slider or a set of options the arrows step through, an open list.
 * While one of them has the focus the keys are its own, wherever the
 * pointer happens to rest.
 */
export function takesKeys(element: Element | null): boolean {
  if (!element) return false
  const tag = element.tagName
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true
  return (
    element.closest(
      '[contenteditable]:not([contenteditable="false"]), [role="listbox"], [role="menu"], [role="slider"], [role="radiogroup"], [role="tablist"]',
    ) !== null
  )
}

/** Pixels a second the view pans while an arrow key is held. */
export const KEY_PAN_SPEED = 800
/** How much faster with Shift. */
export const KEY_PAN_FAST = 3
/** The shortest a press counts for, in milliseconds. */
export const KEY_TAP_MS = 100
/** Zoom while a key is held, as the natural logarithm of the factor per
 *  second: a tap zooms as far as one notch of a mouse wheel. */
export const KEY_ZOOM_RATE = Math.log(1.1) / (KEY_TAP_MS / 1000)

interface Press {
  from: number
  /** When it ends; null while the key is down. */
  until: number | null
}

/** How far the view goes in one stretch of time: the pan in pixels of the
 *  view's own position, the zoom as the logarithm of its factor. */
export interface KeyStep {
  dx: number
  dy: number
  zoom: number
}

/**
 * The keys held, and how far they carry the view. Times are milliseconds on
 * one clock, the caller's. Nothing here draws or waits: `advance` is asked,
 * once a frame, how far the view has come since it was last asked.
 */
export class KeyMotion {
  private presses = new Map<HeldAction, Press>()
  /** Up to when the view has been moved. */
  private at = 0

  /** Whether any key is still carrying the view. */
  get active(): boolean {
    return this.presses.size > 0
  }

  /** A key went down. One that is already down stays as it is. */
  press(action: HeldAction, now: number): void {
    if (!this.active) this.at = now
    const press = this.presses.get(action)
    if (press) press.until = null
    else this.presses.set(action, { from: now, until: null })
  }

  /** A key came up: it carries on to the end of a tap if it was let go
   *  sooner than that. */
  release(action: HeldAction, now: number): void {
    const press = this.presses.get(action)
    if (press) press.until = Math.max(now, press.from + KEY_TAP_MS)
  }

  /** Every key held is let go, as if it had come up: the window lost the
   *  keyboard, and the keys coming up will not be heard. */
  releaseAll(now: number): void {
    for (const press of this.presses.values()) {
      if (press.until === null) press.until = Math.max(now, press.from + KEY_TAP_MS)
    }
  }

  /** Forget every key at once, with whatever it still had to go. */
  clear(): void {
    this.presses.clear()
  }

  /** How far the view moves between the last call and `now`. `fast` is
   *  whether Shift is held, which the arrows go faster for. */
  advance(now: number, fast: boolean): KeyStep {
    const step: KeyStep = { dx: 0, dy: 0, zoom: 0 }
    const pan = (KEY_PAN_SPEED * (fast ? KEY_PAN_FAST : 1)) / 1000
    for (const [action, press] of this.presses) {
      const end = press.until === null ? now : Math.min(now, press.until)
      const held = Math.max(0, end - Math.max(this.at, press.from))
      // An arrow moves the view that way, so what is drawn goes the other.
      if (action === 'left') step.dx += held * pan
      else if (action === 'right') step.dx -= held * pan
      else if (action === 'up') step.dy += held * pan
      else if (action === 'down') step.dy -= held * pan
      else if (action === 'in') step.zoom += (held * KEY_ZOOM_RATE) / 1000
      else step.zoom -= (held * KEY_ZOOM_RATE) / 1000
      if (press.until !== null && press.until <= now) this.presses.delete(action)
    }
    this.at = now
    return step
  }
}
