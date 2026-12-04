/**
 * The colours a network's bubble can be given. A project stores a colour by
 * its name, never by its value: the file says `green`, and what green looks
 * like is style.css's business (`--color-swatch-green`). This is the one
 * place that knows which names there are; the canvas, the legend and the
 * forms all ask here.
 */

/** The swatches, in the order they are offered: around the colour wheel.
 *  Each has a `--color-swatch-<name>` token in style.css. */
export const SWATCH_NAMES = ['olive', 'lime', 'green', 'cyan', 'violet', 'purple', 'pink'] as const

export type SwatchName = (typeof SWATCH_NAMES)[number]

/** A bubble's colour: one of the swatches, or null for the usual neutral. */
export type Swatch = SwatchName | null

/** Everything that can be picked, the neutral first. */
export const SWATCH_CHOICES: readonly Swatch[] = [null, ...SWATCH_NAMES]

const KNOWN: ReadonlySet<string> = new Set(SWATCH_NAMES)

/**
 * The swatch a stored colour names. Nothing stored is the neutral, and so is
 * a name this build does not know: a project coloured by a newer build
 * still opens, and draws that bubble as any other.
 */
export function swatchOf(color: string | null | undefined): Swatch {
  return color != null && KNOWN.has(color) ? (color as SwatchName) : null
}

/** What a swatch is called where it is offered. */
export function swatchLabel(swatch: Swatch): string {
  return swatch === null ? 'No colour' : swatch[0].toUpperCase() + swatch.slice(1)
}

/** A swatch's colour for HTML, straight from its token. */
export function swatchCss(swatch: SwatchName): string {
  return `var(--color-swatch-${swatch})`
}

/** What the canvas paints a coloured bubble with. */
export interface SwatchPaint {
  /** The swatch itself: the bubble's title, and its rim under the pointer. */
  color: string
  /** The rim at rest: the colour, held back. */
  rim: string
  /** The faint wash of it inside the bubble. */
  tint: string
}

/** How much of the colour a bubble's rim and its inside take. The rim is a
 *  hairline, which needs most of the colour for two swatches to be told
 *  apart by it. The inside stays dark enough that devices, links and labels
 *  read on it as they do on a bubble with no colour. */
export const RIM_ALPHA = 0.6
export const TINT_ALPHA = 0.06

/**
 * Populated from the CSS design tokens by `initTokens()` before the app
 * mounts: Konva draws to a canvas and cannot read CSS variables.
 */
export const SWATCH_PAINT = Object.fromEntries(
  SWATCH_NAMES.map((name) => [name, { color: '', rim: '', tint: '' }]),
) as Record<SwatchName, SwatchPaint>
