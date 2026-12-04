/**
 * Every number the bubble layout can be tuned by. Lengths are canvas pixels;
 * the motion numbers are per simulation step, and a step is a sixtieth of a
 * second.
 *
 * These are the numbers built in. The layout reads the ones in force from
 * `TUNING` below, which starts as a copy of them and can be changed while
 * the app runs, to find out what feels best.
 */
export const TUNING_DEFAULTS = Object.freeze({
  // ── Room ────────────────────────────────────────────────────────────────

  /** Centre to centre, how far apart a fresh layout seats two devices: the
   *  room a device and its two label lines need. */
  slotSpacing: 104,
  /** The closest two devices in a bubble may be pushed together. Less than
   *  a slot, so a device dropped between others finds room. */
  deviceSpacing: 90,
  /** From the outermost device's centre to the rim. */
  rimPad: 56,
  /** Devices sit this much above the bubble's centre: their labels hang
   *  below them, and the bubble's own label sits on the rim above. */
  labelShift: 12,
  /** The smallest bubble that holds a device. */
  minRadius: 70,
  /** A bubble with nothing inside: a network known only through the
   *  devices that sit between it and another. */
  emptyRadius: 56,
  /** A bubble folded into one node: the room its glyph and the label under
   *  it take, for everything else to keep clear of. */
  foldedRadius: 50,
  /** The clear space kept between two bubbles. */
  bubbleGap: 40,
  /** The closest a device between bubbles comes to any rim. */
  jointClearance: 60,
  /** How far from each rim such a device rests when nothing is in the way. */
  legRest: 70,
  /** The closest two devices between bubbles come to each other. */
  jointSpacing: 96,
  /** A bubble's label sits on top of its rim. A device between bubbles is
   *  kept out of the space above the top where its own label, hanging
   *  below it, would run into that one: this far to either side of the
   *  bubble's middle, and this far up from the rim. */
  labelReach: 110,
  labelRise: 66,

  // ── Motion ──────────────────────────────────────────────────────────────

  /** The share of its speed a body keeps each step. Lower is calmer. */
  damping: 0.62,
  /** How hard a body is drawn back to its anchor, per pixel away. With the
   *  damping above this returns without overshooting. */
  anchorPull: 0.1,
  /** The share of the way to its new size a bubble grows or shrinks per step. */
  radiusEase: 0.16,
  /** A new bubble, or a new device between bubbles, is arranged by the
   *  forces below while it is warm, and cools by this factor each step:
   *  about two seconds until it is cold and anchored where it came to sit. */
  heatDecay: 0.965,
  heatMin: 0.02,
  /** Pull of a new bubble toward the bubbles it relates to, per pixel
   *  further apart than they need to be. */
  relationPull: 0.03,
  /** Pull of a new device between bubbles toward its resting distance from
   *  each rim. */
  legPull: 0.08,

  // ── Solver ──────────────────────────────────────────────────────────────

  /** Times per step that overlapping bodies are pushed apart. */
  passes: 4,
  /** Below this many pixels per step, for this many steps in a row, the
   *  layout is at rest and the loop stops. */
  restSpeed: 0.02,
  restSteps: 3,
  /** The most steps a layout is run for when it is settled out of sight. */
  maxSettleSteps: 1500,
})

export type TuningKey = keyof typeof TUNING_DEFAULTS
export type Tuning = Record<TuningKey, number>

/** The numbers in force. A plain object, read at each use, so the layout
 *  owes nothing to whatever it is that changes them. */
export const TUNING: Tuning = { ...TUNING_DEFAULTS }

export interface TuningRange {
  min: number
  max: number
  step: number
}

/**
 * The numbers that can be changed while the app runs, and what each may be
 * set to: wide enough to find a feel in, never so far that the layout stops
 * working. No spacing reaches zero, a body always loses speed, and what is
 * new always cools.
 *
 * Damping and the pull home end where the spring in them gets out of hand:
 * past these, bodies pressed against each other keep one another swinging
 * more often than not. Inside them a layout comes to rest by itself in all
 * but some tight corners (the least room with the most spring), and those
 * the layout calms itself: see `BubbleLayout.step`.
 *
 * The numbers that are not here say when the simulation may stop, which
 * nobody can feel.
 */
export const TUNING_RANGES = {
  slotSpacing: { min: 72, max: 180, step: 1 },
  deviceSpacing: { min: 48, max: 180, step: 1 },
  rimPad: { min: 30, max: 120, step: 1 },
  labelShift: { min: 0, max: 30, step: 1 },
  minRadius: { min: 50, max: 140, step: 1 },
  emptyRadius: { min: 30, max: 120, step: 1 },
  foldedRadius: { min: 30, max: 120, step: 1 },
  bubbleGap: { min: 8, max: 200, step: 1 },
  jointClearance: { min: 30, max: 140, step: 1 },
  legRest: { min: 40, max: 200, step: 1 },
  jointSpacing: { min: 60, max: 200, step: 1 },
  labelReach: { min: 40, max: 220, step: 1 },
  labelRise: { min: 20, max: 140, step: 1 },
  damping: { min: 0.35, max: 0.8, step: 0.01 },
  anchorPull: { min: 0.03, max: 0.4, step: 0.01 },
  radiusEase: { min: 0.04, max: 0.6, step: 0.01 },
  heatDecay: { min: 0.9, max: 0.995, step: 0.005 },
  relationPull: { min: 0.005, max: 0.15, step: 0.005 },
  legPull: { min: 0.01, max: 0.4, step: 0.01 },
  passes: { min: 1, max: 12, step: 1 },
  restSpeed: { min: 0.005, max: 0.2, step: 0.005 },
} satisfies Partial<Record<TuningKey, TuningRange>>

export type TunableKey = keyof typeof TUNING_RANGES

const TUNABLE = Object.keys(TUNING_RANGES) as TunableKey[]

/** How many decimals a step is given in. */
function decimalsOf(step: number): number {
  const text = String(step)
  const point = text.indexOf('.')
  return point < 0 ? 0 : text.length - point - 1
}

/** A value brought into the range of its number and onto its steps. */
function fitted(key: TunableKey, value: number): number {
  const { min, max, step } = TUNING_RANGES[key]
  const clamped = Math.max(min, Math.min(max, value))
  const stepped = min + Math.round((clamped - min) / step) * step
  // Counting in steps of a hundredth leaves a tail of binary digits behind.
  return Number(Math.min(max, stepped).toFixed(decimalsOf(step)))
}

// Counts the changes, so that whatever was worked out from the numbers
// (where the slots of a bubble lie, how large it is) knows to do so again.
let revision = 0

export function tuningRevision(): number {
  return revision
}

/**
 * Change some of the numbers in force, by name. Each is brought into its
 * range; a name that is not one of the changeable numbers, or a value that
 * is no number, is passed over. Two pairs are kept in order, the second of
 * each giving way: devices are never held further apart than their slots
 * seat them, and a device between bubbles never rests closer to a rim than
 * it may come.
 *
 * Returns the numbers as they were. A layout holds places and sizes worked
 * out from them, which `BubbleLayout.retune` brings in line.
 */
export function setTuning(changes: Readonly<Record<string, unknown>>): Tuning {
  const before = { ...TUNING }
  for (const key of TUNABLE) {
    const value = changes[key]
    if (typeof value === 'number' && Number.isFinite(value)) TUNING[key] = fitted(key, value)
  }
  TUNING.deviceSpacing = Math.min(TUNING.deviceSpacing, TUNING.slotSpacing)
  TUNING.jointClearance = Math.min(TUNING.jointClearance, TUNING.legRest)
  if (TUNABLE.some((key) => TUNING[key] !== before[key])) revision++
  return before
}

/** Put every number back to the one built in. Returns them as they were. */
export function resetTuning(): Tuning {
  const before = { ...TUNING }
  Object.assign(TUNING, TUNING_DEFAULTS)
  if (TUNABLE.some((key) => TUNING[key] !== before[key])) revision++
  return before
}

/** The numbers in force that differ from the ones built in. */
export function changedTuning(): Partial<Record<TunableKey, number>> {
  const changed: Partial<Record<TunableKey, number>> = {}
  for (const key of TUNABLE) {
    if (TUNING[key] !== TUNING_DEFAULTS[key]) changed[key] = TUNING[key]
  }
  return changed
}
