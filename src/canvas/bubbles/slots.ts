import { TUNING, tuningRevision } from './tuning'

export interface Point {
  x: number
  y: number
}

/** A point of the hexagonal lattice, in units of one slot. `row` and `d2`
 *  are whole numbers, so ordering by them is exact. */
interface LatticePoint {
  x: number
  y: number
  row: number
  d2: number
  angle: number
}

const ROW_HEIGHT = Math.sqrt(3) / 2

/** Lattice points by distance from the origin, nearest first; of those at
 *  the same distance, clockwise from three o'clock. Grown as needed. */
let lattice: LatticePoint[] = []
let latticeRings = 0

function growLattice(count: number): void {
  while (lattice.length < count) {
    latticeRings = latticeRings === 0 ? 6 : latticeRings * 2
    const rings = latticeRings
    // A hexagon of `rings` rings holds every point within this distance, so
    // cutting there keeps the nearest-first order complete.
    const reach2 = rings * rings * 0.75
    const points: LatticePoint[] = []
    for (let row = -rings; row <= rings; row++) {
      for (let column = -rings; column <= rings; column++) {
        const d2 = column * column + column * row + row * row
        if (d2 > reach2) continue
        const x = column + row / 2
        const y = row * ROW_HEIGHT
        const angle = Math.atan2(y, x)
        points.push({ x, y, row, d2, angle: angle < 0 ? angle + Math.PI * 2 : angle })
      }
    }
    points.sort((a, b) => a.d2 - b.d2 || a.angle - b.angle)
    lattice = points
  }
}

/**
 * The devices of a bubble sit on the `count` lattice points nearest the
 * lattice's origin, which pack as a disc. This is where that origin lies in
 * the bubble, as an offset from its centre: placed so the middle of those
 * points is the middle of the bubble (two devices sit side by side, not one
 * in the centre and one off to the right), a little above it to leave room
 * for the labels that hang below the devices.
 *
 * It moves by a few pixels each time the count changes. A bubble's devices
 * all move with it, so its rows stay rows as it fills up.
 */
export function originFor(count: number): Point {
  current()
  if (count <= 0) return origins[0]
  growLattice(count)
  for (let n = origins.length; n <= count; n++) {
    // Each count's middle is the one before with one more point in it.
    sumX += lattice[n - 1].x
    sumY += lattice[n - 1].y
    origins.push({
      x: (-sumX / n) * TUNING.slotSpacing,
      y: (-sumY / n) * TUNING.slotSpacing - TUNING.labelShift,
    })
  }
  return origins[count]
}

const origins: Point[] = [{ x: 0, y: -TUNING.labelShift }]
let sumX = 0
let sumY = 0

// Origins, slots and radii are worked out once per count and kept. They are
// lengths in pixels, so they hold for the tuning they were worked out with:
// when that has changed, they are let go and worked out again as asked for.
// (The lattice itself is in units of a slot, and holds for any.)
let workedOutFor = tuningRevision()

function current(): void {
  if (workedOutFor === tuningRevision()) return
  workedOutFor = tuningRevision()
  origins.length = 1
  origins[0] = { x: 0, y: -TUNING.labelShift }
  sumX = 0
  sumY = 0
  slotCache.clear()
  widest.length = 1
}

/** How far the outermost of the `count` nearest lattice points is from the
 *  middle of them, in pixels. */
function reachOf(count: number): number {
  const origin = originFor(count)
  let reach2 = 0
  for (let i = 0; i < count; i++) {
    const x = lattice[i].x * TUNING.slotSpacing + origin.x
    const y = lattice[i].y * TUNING.slotSpacing + origin.y + TUNING.labelShift
    const d2 = x * x + y * y
    if (d2 > reach2) reach2 = d2
  }
  return Math.sqrt(reach2)
}

/** Where `count` devices sit in a bubble. */
export interface Slots {
  /** Offsets from the bubble's centre, row by row, left to right: devices
   *  seated in address order read like lines of text. */
  points: readonly Point[]
}

/** The slot sets asked for lately. A bubble growing through a capture asks
 *  for one per size, so only the newest are kept. */
const slotCache = new Map<number, Slots>()
const SLOT_CACHE_SIZE = 48

export function slotsFor(count: number): Slots {
  if (count <= 0) return { points: [] }
  current()
  const known = slotCache.get(count)
  if (known) return known

  const origin = originFor(count)
  const chosen = lattice.slice(0, count)
  chosen.sort((a, b) => a.row - b.row || a.x - b.x)
  const slots: Slots = {
    points: chosen.map((p) => ({
      x: p.x * TUNING.slotSpacing + origin.x,
      y: p.y * TUNING.slotSpacing + origin.y,
    })),
  }
  slotCache.set(count, slots)
  if (slotCache.size > SLOT_CACHE_SIZE) {
    for (const oldest of slotCache.keys()) {
      slotCache.delete(oldest)
      break
    }
  }
  return slots
}

/** The widest reach of any count up to the index: a bubble never shrinks
 *  because a device was added. */
const widest: number[] = [0]

/** The radius a bubble needs to hold `count` devices with their labels. */
export function radiusFor(count: number): number {
  if (count <= 0) return TUNING.emptyRadius
  current()
  for (let n = widest.length; n <= count; n++) {
    widest.push(Math.max(widest[n - 1], reachOf(n)))
  }
  return Math.max(TUNING.minRadius, widest[count] + TUNING.rimPad)
}
