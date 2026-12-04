import { describe, expect, it } from 'vitest'
import { addsToSelection } from './press'

const NONE = { metaKey: false, ctrlKey: false, shiftKey: false }

describe('the keys that add to a selection', () => {
  it('are none on a plain click', () => {
    expect(addsToSelection(NONE, true)).toBe(false)
    expect(addsToSelection(NONE, false)).toBe(false)
  })

  it('are Shift and Ctrl on every platform', () => {
    for (const mac of [true, false]) {
      expect(addsToSelection({ ...NONE, shiftKey: true }, mac)).toBe(true)
      expect(addsToSelection({ ...NONE, ctrlKey: true }, mac)).toBe(true)
    }
  })

  it('include Cmd on macOS only: elsewhere that key is the system’s', () => {
    expect(addsToSelection({ ...NONE, metaKey: true }, true)).toBe(true)
    expect(addsToSelection({ ...NONE, metaKey: true }, false)).toBe(false)
  })
})
