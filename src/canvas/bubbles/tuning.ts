/**
 * Every number the bubble layout can be tuned by. Lengths are canvas pixels;
 * the motion numbers are per simulation step, and a step is a sixtieth of a
 * second.
 */
export const TUNING = {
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
}
