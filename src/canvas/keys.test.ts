import { afterEach, describe, expect, it } from 'vitest'
import { KEY_PAN_FAST, KEY_PAN_SPEED, KEY_TAP_MS, KeyMotion, keyAction, takesKeys } from './keys'

const PLAIN = { ctrlKey: false, metaKey: false, altKey: false }

describe('the keys that move the view', () => {
  it('are the arrows, plus and minus, and zero', () => {
    expect(keyAction({ ...PLAIN, key: 'ArrowLeft' })).toBe('left')
    expect(keyAction({ ...PLAIN, key: 'ArrowRight' })).toBe('right')
    expect(keyAction({ ...PLAIN, key: 'ArrowUp' })).toBe('up')
    expect(keyAction({ ...PLAIN, key: 'ArrowDown' })).toBe('down')
    // A plus is typed with Shift on most keyboards, and on its own beside
    // the digits; either way it is the key with the plus on it.
    expect(keyAction({ ...PLAIN, key: '+' })).toBe('in')
    expect(keyAction({ ...PLAIN, key: '=' })).toBe('in')
    expect(keyAction({ ...PLAIN, key: '-' })).toBe('out')
    expect(keyAction({ ...PLAIN, key: '_' })).toBe('out')
    expect(keyAction({ ...PLAIN, key: '0' })).toBe('fit')
    expect(keyAction({ ...PLAIN, key: 'a' })).toBeNull()
    expect(keyAction({ ...PLAIN, key: 'Escape' })).toBeNull()
  })

  it('mean something else with Ctrl, Cmd or Alt held', () => {
    for (const held of ['ctrlKey', 'metaKey', 'altKey'] as const) {
      expect(keyAction({ ...PLAIN, key: 'ArrowLeft', [held]: true })).toBeNull()
      expect(keyAction({ ...PLAIN, key: '=', [held]: true })).toBeNull()
      expect(keyAction({ ...PLAIN, key: '0', [held]: true })).toBeNull()
    }
  })
})

describe('what uses the keys itself', () => {
  const made: Element[] = []

  function make(html: string): Element {
    const holder = document.createElement('div')
    holder.innerHTML = html
    document.body.appendChild(holder)
    made.push(holder)
    return holder.querySelector('[data-here]') ?? holder.firstElementChild!
  }

  afterEach(() => {
    for (const element of made.splice(0)) element.remove()
  })

  it('is anything typed in, stepped through or chosen from', () => {
    expect(takesKeys(make('<input />'))).toBe(true)
    expect(takesKeys(make('<input type="range" />'))).toBe(true)
    expect(takesKeys(make('<input type="radio" />'))).toBe(true)
    expect(takesKeys(make('<textarea></textarea>'))).toBe(true)
    expect(takesKeys(make('<select></select>'))).toBe(true)
    expect(takesKeys(make('<div contenteditable="true"><b data-here>x</b></div>'))).toBe(true)
    expect(takesKeys(make('<div role="listbox"><button data-here>x</button></div>'))).toBe(true)
    expect(takesKeys(make('<div role="tablist"><button data-here>x</button></div>'))).toBe(true)
  })

  it('is not a button, the page, or nothing at all', () => {
    expect(takesKeys(make('<button>x</button>'))).toBe(false)
    expect(takesKeys(make('<div contenteditable="false"><b data-here>x</b></div>'))).toBe(false)
    expect(takesKeys(document.body)).toBe(false)
    expect(takesKeys(null)).toBe(false)
  })
})

describe('keys held', () => {
  const perMs = KEY_PAN_SPEED / 1000

  it('carry the view for as long as they are down, the content going the other way', () => {
    const keys = new KeyMotion()
    expect(keys.active).toBe(false)
    keys.press('right', 1000)
    expect(keys.active).toBe(true)
    // Half a second, in frames of uneven length: the distance is the time.
    let dx = 0
    for (const now of [1016, 1033, 1100, 1250, 1500]) dx += keys.advance(now, false).dx
    expect(dx).toBeCloseTo(-500 * perMs, 9)
    keys.release('right', 1500)
    expect(keys.advance(1600, false)).toEqual({ dx: 0, dy: 0, zoom: 0 })
    expect(keys.active).toBe(false)
  })

  it('count a tap for a tap, however briefly the key was down', () => {
    for (const downFor of [5, 40, KEY_TAP_MS]) {
      const keys = new KeyMotion()
      keys.press('down', 1000)
      keys.release('down', 1000 + downFor)
      // The frames go on until the tap is through.
      let dy = 0
      let now = 1000
      while (keys.active) dy += keys.advance((now += 16), false).dy
      expect(dy, `${downFor} ms`).toBeCloseTo(-KEY_TAP_MS * perMs, 9)
    }
  })

  it('go faster with Shift, and diagonally with two arrows', () => {
    const keys = new KeyMotion()
    keys.press('left', 0)
    keys.press('up', 0)
    const slow = keys.advance(100, false)
    expect(slow.dx).toBeCloseTo(100 * perMs, 9)
    expect(slow.dy).toBeCloseTo(100 * perMs, 9)
    const fast = keys.advance(200, true)
    expect(fast.dx).toBeCloseTo(100 * perMs * KEY_PAN_FAST, 9)
    // Opposite arrows hold the view still.
    keys.press('right', 200)
    expect(keys.advance(300, false).dx).toBeCloseTo(0, 9)
  })

  it('zoom steadily, a tap as far as one notch of a wheel', () => {
    const keys = new KeyMotion()
    keys.press('in', 0)
    keys.release('in', 10)
    let zoom = 0
    let now = 0
    while (keys.active) zoom += keys.advance((now += 16), false).zoom
    expect(Math.exp(zoom)).toBeCloseTo(1.1, 9)

    // In and out for the same time cancel.
    keys.press('in', 1000)
    keys.press('out', 1000)
    expect(keys.advance(1500, false).zoom).toBeCloseTo(0, 9)
  })

  it('are not counted twice when the keyboard repeats, nor for the time before they went down', () => {
    const keys = new KeyMotion()
    keys.press('right', 1000)
    keys.advance(1100, false)
    keys.press('right', 1100)
    keys.press('left', 1150)
    const step = keys.advance(1200, false)
    // A hundred milliseconds of right, fifty of left.
    expect(step.dx).toBeCloseTo(-50 * perMs, 9)
  })

  it('are all let go when the window loses the keyboard', () => {
    const keys = new KeyMotion()
    keys.press('right', 1000)
    keys.press('in', 1000)
    keys.advance(1500, false)
    keys.releaseAll(1500)
    keys.advance(1516, false)
    expect(keys.active).toBe(false)
    expect(keys.advance(2000, false)).toEqual({ dx: 0, dy: 0, zoom: 0 })
  })
})
