/**
 * How far each link bows off the straight line between its two devices.
 *
 * A link is straight unless something gives it a reason not to be, and there
 * are two reasons. A device that is not one of its own sits in its way: then
 * it bows just far enough to pass that device, on the side that takes less.
 * Or other links leave one of its devices in nearly the same direction: then
 * each is pushed a little aside from the others, the more the closer they
 * run, so a bundle fans out instead of lying on top of itself. Two devices
 * with one line between them and nothing near it get a straight line.
 *
 * Pure geometry: it knows nothing of Konva or of the store, and is tested on
 * its own. The numbers are canvas pixels.
 */

export interface BowEnd {
  /** The device's id, or any number of its own for an end that is no device
   *  (the Outside node). */
  id: number
  x: number
  y: number
}

/** A line to work out the bow of, from `a` to `b`. The bow is measured to
 *  the left of that direction, so give a pair its ends in the same order
 *  every time (lower id first) and its line bows the same way every time. */
export interface BowLink {
  key: string
  a: BowEnd
  b: BowEnd
}

/** Something a line must not run through. */
export interface BowObstacle {
  id: number
  x: number
  y: number
  /** How far a line keeps from its centre; the usual clearance when absent. */
  r?: number
}

export const BOWS = {
  /** How far a line stays from the centre of a device it passes: the device
   *  itself and a margin. */
  clearance: 32,
  /** A device's label hangs below it, so what is in the way sits this much
   *  lower than the device's centre: passing above costs less than below. */
  labelDrop: 10,
  /** The share of a line at either end where nothing counts as in the way:
   *  its own devices are there, and so is whatever crowds around them. */
  ends: 0.08,
  /** Two links leaving a device closer together than this (radians, about
   *  eight degrees) run on top of each other for a long way. */
  fanAngle: 0.14,
  /** How far one such neighbour pushes a link aside when they lie right on
   *  top of each other; less the further apart they point. */
  fanStep: 14,
  /** A bow is never more than this share of the line's length, nor more
   *  than this. */
  maxShare: 0.45,
  max: 110,
  /** A bow already drawn stays on its side of a device unless the other
   *  side is better by more than this share: lines do not flicker from side
   *  to side while devices drift. */
  stay: 0.25,
  /** Changes smaller than this are not worth redrawing a line for. */
  settle: 0.25,
}

/** The cell size of the grid devices are looked up in. */
const CELL = 128

function cellOf(value: number): number {
  return Math.floor(value / CELL)
}

/** Devices by the grid cell they are in, so a line only looks at those near
 *  it. */
function gridOf(obstacles: readonly BowObstacle[]): Map<string, BowObstacle[]> {
  const grid = new Map<string, BowObstacle[]>()
  for (const obstacle of obstacles) {
    const key = `${cellOf(obstacle.x)}:${cellOf(obstacle.y)}`
    const cell = grid.get(key)
    if (cell) cell.push(obstacle)
    else grid.set(key, [obstacle])
  }
  return grid
}

/** A stretch of bows that would run a line through a device. */
type Span = [from: number, to: number]

/** A device near a line: how far along the line it is, as the share of the
 *  bow the curve is off the straight line there, how far off the line it
 *  sits, and how far the line keeps from it. */
interface Near {
  shape: number
  distance: number
  clear: number
}

/** How many bows are tried when none clears every device. */
const TRIES = 32

/**
 * The bow for a line: the one nearest to `wanted`, within `limit` either
 * way, that runs through none of the devices near it. `previous`, when there
 * is one, is the bow the line has now: of the ways around a device the one it
 * already takes is kept unless another is clearly shorter. Where no bow
 * within the limit clears everything (a long line across a crowded bubble),
 * the one that keeps furthest from what it passes.
 */
function bowFor(near: Near[], wanted: number, limit: number, previous: number | undefined): number {
  if (near.length === 0) return wanted
  const spans: Span[] = near
    .map((n): Span => [(n.distance - n.clear) / n.shape, (n.distance + n.clear) / n.shape])
    .sort((p, q) => p[0] - q[0])
  // Spans that touch are one stretch to get around. What is left between
  // them, within the limit, is where the line may run.
  const free: Span[] = []
  let from = -limit
  for (const [low, high] of spans) {
    if (low > from) free.push([from, Math.min(low, limit)])
    from = Math.max(from, high)
    if (from >= limit) break
  }
  if (from < limit) free.push([from, limit])
  const open = free.filter(([low, high]) => low <= high)

  if (open.length > 0) {
    const reach = ([low, high]: Span) => Math.max(low, Math.min(high, wanted))
    const cost = (bow: number) => Math.abs(bow - wanted)
    let best = reach(open[0])
    for (const gap of open) if (cost(reach(gap)) < cost(best)) best = reach(gap)
    if (previous === undefined) return best
    // The way it goes now, if that is not clearly the longer one.
    let kept = reach(open[0])
    for (const gap of open) {
      if (Math.abs(reach(gap) - previous) < Math.abs(kept - previous)) kept = reach(gap)
    }
    return cost(kept) <= cost(best) * (1 + BOWS.stay) + 1e-9 ? kept : best
  }

  // Nothing clears them all: keep as far from the nearest as can be.
  const room = (bow: number) => {
    let least = Infinity
    for (const n of near) {
      least = Math.min(least, Math.abs(n.shape * bow - n.distance) - n.clear)
    }
    return least
  }
  let best = Math.max(-limit, Math.min(limit, wanted))
  let bestRoom = room(best)
  for (let i = 0; i <= TRIES; i++) {
    const bow = -limit + (2 * limit * i) / TRIES
    const has = room(bow)
    if (has > bestRoom + 1e-9) {
      best = bow
      bestRoom = has
    }
  }
  // As long as the one it has is about as good, it stays.
  if (previous !== undefined && Math.abs(previous) <= limit && room(previous) >= bestRoom - 2) {
    return previous
  }
  return best
}

/**
 * The bow of every link, by its key. `previous` is what the same call gave
 * last time, for lines to keep their side by.
 */
export function computeBows(
  links: readonly BowLink[],
  obstacles: readonly BowObstacle[],
  previous?: ReadonlyMap<string, number>,
): Map<string, number> {
  const bows = new Map<string, number>()
  if (links.length === 0) return bows
  const grid = gridOf(obstacles)

  // Every line by the devices at its ends, to find its neighbours there.
  const at = new Map<number, BowLink[]>()
  for (const link of links) {
    for (const end of [link.a, link.b]) {
      const list = at.get(end.id)
      if (list) list.push(link)
      else at.set(end.id, [link])
    }
  }

  for (const link of links) {
    const { a, b } = link
    const dx = b.x - a.x
    const dy = b.y - a.y
    const length = Math.hypot(dx, dy)
    if (length < 1) {
      bows.set(link.key, 0)
      continue
    }
    const ux = dx / length
    const uy = dy / length
    // To the left of the direction of travel.
    const nx = -uy
    const ny = ux
    const limit = Math.min(BOWS.max, length * BOWS.maxShare)

    // Neighbours that leave either end in nearly the same direction push
    // the line aside, away from themselves.
    let wanted = 0
    for (const end of [a, b]) {
      const mates = at.get(end.id)
      if (!mates || mates.length < 2) continue
      // This line's own direction as it leaves this end.
      const sign = end === a ? 1 : -1
      for (const mate of mates) {
        if (mate === link) continue
        const far = mate.a.id === end.id ? mate.b : mate.a
        const mx = far.x - end.x
        const my = far.y - end.y
        const mateLength = Math.hypot(mx, my)
        if (mateLength < 1) continue
        const cos = (mx * ux * sign + my * uy * sign) / mateLength
        if (cos <= 0) continue
        const angle = Math.acos(Math.min(1, cos))
        if (angle >= BOWS.fanAngle) continue
        const weight = (1 - angle / BOWS.fanAngle) ** 2
        // Which side of this line the neighbour points to; right on top of
        // it, the two part by their keys so that each goes its own way.
        const side = (mx * nx + my * ny) / mateLength
        const away = Math.abs(side) > 1e-6 ? -Math.sign(side) : link.key < mate.key ? 1 : -1
        wanted += away * weight * BOWS.fanStep
      }
    }
    wanted = Math.max(-limit, Math.min(limit, wanted))

    // Every device near the line rules out the bows that would run through
    // it: the line's offset at the device is 3t(1-t) times the bow.
    const reach = BOWS.clearance + limit
    const near: Near[] = []
    const minX = cellOf(Math.min(a.x, b.x) - reach)
    const maxX = cellOf(Math.max(a.x, b.x) + reach)
    const minY = cellOf(Math.min(a.y, b.y) - reach)
    const maxY = cellOf(Math.max(a.y, b.y) + reach + BOWS.labelDrop)
    for (let cx = minX; cx <= maxX; cx++) {
      for (let cy = minY; cy <= maxY; cy++) {
        const cell = grid.get(`${cx}:${cy}`)
        if (!cell) continue
        for (const obstacle of cell) {
          if (obstacle.id === a.id || obstacle.id === b.id) continue
          const rx = obstacle.x - a.x
          const ry = obstacle.y + BOWS.labelDrop - a.y
          const t = (rx * ux + ry * uy) / length
          if (t <= BOWS.ends || t >= 1 - BOWS.ends) continue
          const distance = rx * nx + ry * ny
          const clear = obstacle.r ?? BOWS.clearance
          if (Math.abs(distance) >= clear + limit) continue
          near.push({ shape: 3 * t * (1 - t), distance, clear })
        }
      }
    }
    bows.set(link.key, bowFor(near, wanted, limit, previous?.get(link.key)))
  }
  return bows
}

/** The keys whose bow differs between two results by enough to see. */
export function changedBows(
  before: ReadonlyMap<string, number>,
  after: ReadonlyMap<string, number>,
): string[] {
  const changed: string[] = []
  for (const [key, bow] of after) {
    if (Math.abs((before.get(key) ?? 0) - bow) > BOWS.settle) changed.push(key)
  }
  return changed
}

interface Point {
  x: number
  y: number
}

/**
 * The control points of the cubic curve that draws a line from `from` to
 * `to`, bowed by `bow` to the left of that direction. With no bow the four
 * points lie on the straight line.
 */
export function bowedCurve(from: Point, to: Point, bow: number): number[] {
  const dx = to.x - from.x
  const dy = to.y - from.y
  const length = Math.hypot(dx, dy) || 1
  const ox = (-dy / length) * bow
  const oy = (dx / length) * bow
  return [
    from.x,
    from.y,
    from.x + dx / 3 + ox,
    from.y + dy / 3 + oy,
    from.x + (dx * 2) / 3 + ox,
    from.y + (dy * 2) / 3 + oy,
    to.x,
    to.y,
  ]
}
