/**
 * Runtime bridge to the design tokens in style.css - the single source of
 * truth for color, type, and motion. Konva draws to a canvas and can't read
 * CSS variables, so `initTokens()` (called once in main.ts, before mount)
 * copies them into these objects. Nothing outside style.css defines a color.
 */
import { LEVEL_COLORS, PROTO_COLORS } from '@/canvas/palette'
import { RIM_ALPHA, SWATCH_NAMES, SWATCH_PAINT, TINT_ALPHA } from './swatches'

/** UI colors used by canvas drawing code. Populated from CSS variables. */
export const UI = {
  accent: '',
  alert: '',
  warn: '',
  textPrimary: '',
  textSecondary: '',
  textMuted: '',
  /** Selection outline - the brightest neutral, so it reads on any node color. */
  selection: '',
  bgPrimary: '',
  bgSecondary: '',
  bgElevated: '',
  border: '',
  borderStrong: '',
  bandFill: '',
  bandLine: '',
  badgeBg: '',
}

/** Font stacks, mirrored from the CSS `--font-*` variables. */
export const FONTS = {
  sans: 'system-ui, sans-serif',
  mono: 'ui-monospace, monospace',
}

/** Motion scale in milliseconds (+ easing), mirrored from `--duration-*`. */
export const MOTION = {
  fast: 140,
  base: 220,
  slow: 360,
  /** CSS easing string; Konva has its own easings, use Konva.Easings there. */
  easeOut: 'cubic-bezier(0.22, 1, 0.36, 1)',
}

/**
 * A colour token at part strength. A shape on the canvas has one opacity
 * for its fill and its stroke together, so a rim held back from the fill
 * inside it has to be a colour of its own. Tokens are written as #rrggbb,
 * which a build may shorten to #rgb; anything else has no part strength
 * here, and null says so.
 */
export function withAlpha(color: string, alpha: number): string | null {
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(color)
  if (!hex) return null
  const digits = hex[1].length === 3 ? hex[1].replace(/./g, '$&$&') : hex[1]
  const value = parseInt(digits, 16)
  return `rgba(${value >> 16}, ${(value >> 8) & 255}, ${value & 255}, ${alpha})`
}

function parseMs(value: string, fallback: number): number {
  const n = parseFloat(value)
  return Number.isFinite(n) && n > 0 ? n : fallback
}

export function initTokens() {
  const styles = getComputedStyle(document.documentElement)
  const read = (name: string) => styles.getPropertyValue(name).trim()

  // A colour token that is missing must still draw something: Konva paints
  // an empty string as fully transparent, and an invisible node is worse
  // than a grey one. Fall back to the muted text colour and say so.
  const missing: string[] = []
  const fallback = read('--color-text-muted') || 'gray' // only if style.css never loaded
  const readColor = (name: string) => {
    const value = read(name)
    if (value) return value
    missing.push(name)
    return fallback
  }

  for (const key of Object.keys(LEVEL_COLORS) as (keyof typeof LEVEL_COLORS)[]) {
    LEVEL_COLORS[key] = readColor(`--color-level-${key}`)
  }
  for (const key of Object.keys(PROTO_COLORS) as (keyof typeof PROTO_COLORS)[]) {
    PROTO_COLORS[key] = readColor(`--color-proto-${key}`)
  }

  UI.accent = readColor('--color-accent')
  UI.alert = readColor('--color-alert')
  UI.warn = readColor('--color-warn')
  UI.textPrimary = readColor('--color-text-primary')
  UI.textSecondary = readColor('--color-text-secondary')
  UI.textMuted = readColor('--color-text-muted')
  UI.selection = readColor('--color-text-primary')
  UI.bgPrimary = readColor('--color-bg-primary')
  UI.bgSecondary = readColor('--color-bg-secondary')
  UI.bgElevated = readColor('--color-bg-elevated')
  UI.border = readColor('--color-border')
  UI.borderStrong = readColor('--color-border-strong')
  UI.bandFill = readColor('--color-band-fill')
  UI.bandLine = readColor('--color-band-line')
  UI.badgeBg = readColor('--color-badge-bg')

  for (const name of SWATCH_NAMES) {
    const color = readColor(`--color-swatch-${name}`)
    // A token the rim and the tint cannot be worked out from still colours
    // the bubble's title and rim; its inside stays as on any other bubble,
    // never a disc of solid colour.
    SWATCH_PAINT[name] = {
      color,
      rim: withAlpha(color, RIM_ALPHA) ?? color,
      tint: withAlpha(color, TINT_ALPHA) ?? UI.bandFill,
    }
  }

  if (missing.length > 0) {
    console.warn(
      `design tokens missing from style.css, drawn in the fallback grey: ${missing.join(', ')}`,
    )
  }

  FONTS.sans = read('--font-sans') || FONTS.sans
  FONTS.mono = read('--font-mono') || FONTS.mono

  MOTION.fast = parseMs(read('--duration-fast'), MOTION.fast)
  MOTION.base = parseMs(read('--duration-base'), MOTION.base)
  MOTION.slow = parseMs(read('--duration-slow'), MOTION.slow)
  MOTION.easeOut = read('--ease-out') || MOTION.easeOut

  return { UI, FONTS, MOTION }
}
