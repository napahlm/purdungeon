import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  RIM_ALPHA,
  SWATCH_CHOICES,
  SWATCH_NAMES,
  SWATCH_PAINT,
  TINT_ALPHA,
  swatchCss,
  swatchLabel,
  swatchOf,
} from './swatches'
import { UI, initTokens, withAlpha } from './tokens'

// The stylesheet as it is written. Vitest hands a CSS import back empty, so
// it is read from disk; the project has no typings for Node, hence the
// shapes given here and the modules named in a way the compiler lets be.
interface Disk {
  readFileSync(path: string, encoding: 'utf8'): string
}
interface Paths {
  fileURLToPath(url: string): string
}
const builtin = (name: string) => import(/* @vite-ignore */ `node:${name}`)
const { readFileSync } = (await builtin('fs')) as Disk
const { fileURLToPath } = (await builtin('url')) as Paths
// It lies one folder up from this file.
const stylesheet = readFileSync(
  fileURLToPath(import.meta.url).replace(/ui[\\/][^\\/]+$/, 'style.css'),
  'utf8',
)

/** The colour tokens style.css defines, by name. */
function tokens(): Map<string, string> {
  const found = new Map<string, string>()
  for (const [, name, value] of stylesheet.matchAll(/(--color-[a-z0-9-]+):\s*([^;]+);/g)) {
    found.set(name, value.trim())
  }
  return found
}

/** Put the stylesheet's tokens where `initTokens` reads them from. */
function loadTokens(change: (all: Map<string, string>) => void = () => {}) {
  const all = tokens()
  change(all)
  const root = document.documentElement
  root.removeAttribute('style')
  for (const [name, value] of all) root.style.setProperty(name, value)
}

afterEach(() => {
  document.documentElement.removeAttribute('style')
  vi.restoreAllMocks()
})

describe('the swatches a bubble can be given', () => {
  it('knows a colour by its name, and draws anything else as the neutral', () => {
    for (const name of SWATCH_NAMES) expect(swatchOf(name)).toBe(name)
    // None.
    expect(swatchOf(null)).toBeNull()
    expect(swatchOf(undefined)).toBeNull()
    expect(swatchOf('')).toBeNull()
    // A name this build does not have: a project coloured by a newer one.
    expect(swatchOf('deep-blue')).toBeNull()
    // A name is not a value, and not a name written any other way.
    expect(swatchOf('#77c566')).toBeNull()
    expect(swatchOf('Green')).toBeNull()
  })

  it('offers no colour first, then each swatch once, by a name a project can store', () => {
    expect(SWATCH_CHOICES).toEqual([null, ...SWATCH_NAMES])
    expect(new Set(SWATCH_NAMES).size).toBe(SWATCH_NAMES.length)
    // What the core keeps: up to 24 lower-case letters and dashes.
    for (const name of SWATCH_NAMES) expect(name).toMatch(/^[a-z-]{1,24}$/)
    expect(swatchLabel('green')).toBe('Green')
    expect(swatchLabel(null)).toBe('No colour')
    expect(swatchCss('green')).toBe('var(--color-swatch-green)')
  })

  it('has a token in the stylesheet for each, written so that a rim and a tint come of it', () => {
    const defined = tokens()
    for (const name of SWATCH_NAMES) {
      expect(defined.get(`--color-swatch-${name}`), name).toMatch(/^#[0-9a-f]{6}$/)
    }
    // And no token for a swatch nothing offers.
    const swatches = [...defined.keys()].filter((token) => token.startsWith('--color-swatch-'))
    expect(swatches.sort()).toEqual(SWATCH_NAMES.map((name) => `--color-swatch-${name}`).sort())
    // None of them is a colour that already means something.
    const meaning = [...defined].filter(([token]) => !token.startsWith('--color-swatch-'))
    for (const name of SWATCH_NAMES) {
      const value = defined.get(`--color-swatch-${name}`)
      expect(meaning.filter(([, other]) => other === value)).toEqual([])
    }
  })

  it('reads what the canvas paints a coloured bubble with from the tokens', () => {
    loadTokens()
    initTokens()
    const green = tokens().get('--color-swatch-green')!
    expect(SWATCH_PAINT.green).toEqual({
      color: green,
      rim: withAlpha(green, RIM_ALPHA),
      tint: withAlpha(green, TINT_ALPHA),
    })
    for (const name of SWATCH_NAMES) {
      const paint = SWATCH_PAINT[name]
      expect(paint.color).toMatch(/^#[0-9a-f]{6}$/)
      expect(paint.rim).toMatch(new RegExp(`^rgba\\(\\d+, \\d+, \\d+, ${RIM_ALPHA}\\)$`))
      expect(paint.tint).toMatch(new RegExp(`^rgba\\(\\d+, \\d+, \\d+, ${TINT_ALPHA}\\)$`))
    }
    // What a title lights up in under the pointer is read with them.
    expect(UI.bgElevated).toBe(tokens().get('--color-bg-elevated'))
    expect(UI.borderStrong).toBe(tokens().get('--color-border-strong'))
  })

  it('holds a colour back by its alpha, and only one written as hex', () => {
    expect(withAlpha('#77c566', 0.5)).toBe('rgba(119, 197, 102, 0.5)')
    expect(withAlpha('#FFFFFF', 0.06)).toBe('rgba(255, 255, 255, 0.06)')
    // The short form a build may write a token in.
    expect(withAlpha('#7c6', 0.5)).toBe('rgba(119, 204, 102, 0.5)')
    expect(withAlpha('rgb(1, 2, 3)', 0.5)).toBeNull()
    expect(withAlpha('gray', 0.5)).toBeNull()
    expect(withAlpha('#77c56680', 0.5)).toBeNull()
  })

  it('never floods a bubble with a token it cannot work a tint out of', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    loadTokens((all) => {
      all.set('--color-swatch-green', 'rgb(119, 197, 102)')
      all.delete('--color-swatch-pink')
    })
    initTokens()
    // The colour as it is on the rim and the title, the usual inside.
    expect(SWATCH_PAINT.green).toEqual({
      color: 'rgb(119, 197, 102)',
      rim: 'rgb(119, 197, 102)',
      tint: UI.bandFill,
    })
    // A swatch with no token at all is drawn in the fallback grey, and said so.
    expect(SWATCH_PAINT.pink.color).toBe(UI.textMuted)
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('--color-swatch-pink'))
  })
})
