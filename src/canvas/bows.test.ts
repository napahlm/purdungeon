import { describe, expect, it } from 'vitest'
import { BOWS, bowedCurve, changedBows, computeBows, type BowLink, type BowObstacle } from './bows'

function device(id: number, x: number, y: number): BowObstacle {
  return { id, x, y }
}

function link(a: BowObstacle, b: BowObstacle): BowLink {
  return { key: `${a.id}-${b.id}`, a, b }
}

/** How far the curve of a bow is off the straight line at `t` along it. */
function offsetAt(bow: number, t: number): number {
  return 3 * t * (1 - t) * bow
}

describe('how far a link bows', () => {
  it('is straight between two devices with nothing near the line', () => {
    const a = device(1, 0, 0)
    const b = device(2, 300, 120)
    const far = device(3, 150, 400)
    const bows = computeBows([link(a, b)], [a, b, far])
    expect(bows.get('1-2')).toBe(0)
    // And a bow of nothing draws the straight line: every point is on it.
    const points = bowedCurve(a, b, 0)
    expect(points).toEqual([0, 0, 100, 40, 200, 80, 300, 120])
  })

  it('passes a device that sits in its way, above it and by no more than it takes', () => {
    const a = device(1, 0, 0)
    const b = device(2, 400, 0)
    const between = device(3, 200, 0)
    const bows = computeBows([link(a, b)], [a, b, between])
    const bow = bows.get('1-2')!
    // To the left of a line drawn left to right is below it on a screen, so
    // above is a bow below zero: clear of the label under the device.
    expect(bow).toBeLessThan(0)
    const clearOf = Math.abs(offsetAt(bow, 0.5) - BOWS.labelDrop)
    expect(clearOf).toBeCloseTo(BOWS.clearance, 6)
  })

  it('stays straight past a device that is beside the line, not in it', () => {
    const a = device(1, 0, 0)
    const b = device(2, 400, 0)
    const beside = device(3, 200, -(BOWS.clearance + BOWS.labelDrop + 1))
    expect(computeBows([link(a, b)], [a, b, beside]).get('1-2')).toBe(0)
  })

  it('bows further for a device near one end than for one in the middle', () => {
    const a = device(1, 0, 0)
    const b = device(2, 600, 0)
    const middle = computeBows([link(a, b)], [a, b, device(3, 300, 0)]).get('1-2')!
    const early = computeBows([link(a, b)], [a, b, device(3, 100, 0)]).get('1-2')!
    expect(Math.abs(early)).toBeGreaterThan(Math.abs(middle))
    // Either way the curve is clear of the device where it passes it.
    expect(Math.abs(offsetAt(early, 100 / 600) - BOWS.labelDrop)).toBeCloseTo(BOWS.clearance, 6)
  })

  it('clears every device of a row it runs along with one arc', () => {
    const row = [0, 1, 2, 3, 4, 5].map((i) => device(i + 1, i * 104, 0))
    const ends = link(row[0], row[5])
    const bow = computeBows([ends], row).get(ends.key)!
    expect(bow).toBeLessThan(0)
    for (const passed of row.slice(1, 5)) {
      const t = passed.x / row[5].x
      expect(Math.abs(offsetAt(bow, t) - BOWS.labelDrop)).toBeGreaterThanOrEqual(
        BOWS.clearance - 1e-6,
      )
    }
    // Its neighbours in the row are joined by straight lines.
    const next = link(row[0], row[1])
    expect(computeBows([next], row).get(next.key)).toBe(0)
  })

  it('does not bow into a device beside the line to get past one in it', () => {
    const a = device(1, 0, 0)
    const b = device(2, 400, 0)
    const inTheWay = device(3, 200, 0)
    // Right where the shortest way around would run.
    const above = device(4, 200, -45)
    const bow = computeBows([link(a, b)], [a, b, inTheWay, above]).get('1-2')!
    for (const passed of [inTheWay, above]) {
      const gap = Math.abs(offsetAt(bow, 0.5) - (passed.y + BOWS.labelDrop))
      expect(gap).toBeGreaterThanOrEqual(BOWS.clearance - 1e-6)
    }
  })

  it('parts two links that leave a device on top of each other', () => {
    const hub = device(1, 0, 0)
    const near = device(2, 0, 200)
    const far = device(3, 0, 400)
    const bows = computeBows([link(hub, near), link(hub, far)], [hub, near, far])
    const toNear = bows.get('1-2')!
    const toFar = bows.get('1-3')!
    // The longer one has the nearer device to get around; the shorter one is
    // pushed the other way, so the two are apart all the way from the hub.
    expect(Math.sign(toNear)).not.toBe(0)
    expect(Math.sign(toFar)).toBe(-Math.sign(toNear))
    expect(Math.abs(offsetAt(toFar, 0.5))).toBeGreaterThanOrEqual(BOWS.clearance - 1e-6)
  })

  it('leaves links that leave a device in clearly different directions straight', () => {
    const hub = device(1, 0, 0)
    const spokes = [0, 1, 2, 3, 4, 5, 6, 7].map((i) => {
      const angle = (i / 8) * Math.PI * 2
      return device(i + 2, Math.cos(angle) * 300, Math.sin(angle) * 300)
    })
    const bows = computeBows(
      spokes.map((spoke) => link(hub, spoke)),
      [hub, ...spokes],
    )
    for (const bow of bows.values()) expect(bow).toBe(0)
  })

  it('pushes neighbours less the further apart they point, and not at all beyond the angle', () => {
    const hub = device(1, 0, 0)
    const straight = device(2, 500, 0)
    const at = (angle: number) => device(3, Math.cos(angle) * 500, Math.sin(angle) * 500)
    const bowWith = (angle: number) =>
      computeBows([link(hub, straight), link(hub, at(angle))], [hub, straight, at(angle)]).get(
        '1-2',
      )!
    const close = Math.abs(bowWith(0.02))
    const wider = Math.abs(bowWith(0.1))
    expect(close).toBeGreaterThan(wider)
    expect(wider).toBeGreaterThan(0)
    expect(bowWith(BOWS.fanAngle + 0.01)).toBe(0)
    // Away from the neighbour: it points below the line, so the line goes up.
    expect(bowWith(0.05)).toBeLessThan(0)
  })

  it('gives the same answer whatever order the links come in', () => {
    const devices = [
      device(1, 0, 0),
      device(2, 400, 0),
      device(3, 200, 0),
      device(4, 200, 300),
      device(5, 420, 20),
    ]
    const links = [
      link(devices[0], devices[1]),
      link(devices[0], devices[4]),
      link(devices[2], devices[3]),
    ]
    const forwards = computeBows(links, devices)
    const backwards = computeBows([...links].reverse(), [...devices].reverse())
    expect([...backwards].sort()).toEqual([...forwards].sort())
  })

  it('keeps as far as it can from what it passes when nothing clears them all', () => {
    // A long line straight across a grid of devices: every bow within its
    // limit runs close to one of them.
    const grid: BowObstacle[] = []
    for (let row = 0; row < 5; row++) {
      for (let column = 0; column < 5; column++) {
        grid.push(device(row * 5 + column + 1, column * 104, row * 104))
      }
    }
    const across = link(grid[0], grid[24])
    const bow = computeBows([across], grid).get(across.key)!
    const length = Math.hypot(grid[24].x, grid[24].y)
    const room = (tried: number) =>
      Math.min(
        ...grid.slice(1, 24).flatMap((passed) => {
          const t = (passed.x + passed.y + BOWS.labelDrop) / (2 * (length / Math.SQRT2))
          if (t <= BOWS.ends || t >= 1 - BOWS.ends) return []
          const distance = (passed.y + BOWS.labelDrop - passed.x) / Math.SQRT2
          return [Math.abs(offsetAt(tried, t) - distance)]
        }),
      )
    // No worse than the straight line, and no worse than any other bow tried.
    expect(room(bow)).toBeGreaterThanOrEqual(room(0) - 1e-6)
    for (const other of [-100, -60, -30, 30, 60, 100]) {
      expect(room(bow)).toBeGreaterThanOrEqual(room(other) - 1e-6)
    }
  })

  it('never bows by more than its limit', () => {
    const a = device(1, 0, 0)
    const b = device(2, 120, 0)
    // A wall of devices no bow within the limit gets around.
    const wall = [-2, -1, 0, 1, 2].map((i) => device(10 + i, 60, i * 40))
    const bow = computeBows([link(a, b)], [a, b, ...wall]).get('1-2')!
    expect(Math.abs(bow)).toBeLessThanOrEqual(Math.min(BOWS.max, 120 * BOWS.maxShare) + 1e-9)
  })

  it('keeps its side of a device that drifts across the line, until the other is clearly shorter', () => {
    const a = device(1, 0, 0)
    const b = device(2, 400, 0)
    const at = (y: number) => [a, b, device(3, 200, y)]
    // The device a little above the line: the line passes below it.
    let bows = computeBows([link(a, b)], at(-30))
    expect(bows.get('1-2')!).toBeGreaterThan(0)
    // It drifts down across the line. Passing above would now be a little
    // shorter, but the line stays where it is.
    bows = computeBows([link(a, b)], at(-8), bows)
    expect(bows.get('1-2')!).toBeGreaterThan(0)
    // Without the memory it would have gone over.
    expect(computeBows([link(a, b)], at(-8)).get('1-2')!).toBeLessThan(0)
    // Well across, the other side is clearly shorter and it changes.
    bows = computeBows([link(a, b)], at(15), bows)
    expect(bows.get('1-2')!).toBeLessThan(0)
  })

  it('moves smoothly as a device comes into the way', () => {
    const a = device(1, 0, 0)
    const b = device(2, 400, 0)
    const edge = -(BOWS.clearance + BOWS.labelDrop)
    let before = 0
    for (let step = 0; step <= 10; step++) {
      const bow = computeBows([link(a, b)], [a, b, device(3, 200, edge + step)]).get('1-2')!
      // A pixel of the device is never more than a couple of pixels of bow.
      expect(Math.abs(bow - before)).toBeLessThan(2)
      before = bow
    }
    expect(before).toBeGreaterThan(0)
  })

  it('says which lines changed enough to redraw', () => {
    const before = new Map([
      ['a', 0],
      ['b', 10],
      ['c', -4],
    ])
    const after = new Map([
      ['a', 0.1],
      ['b', 12],
      ['c', -4],
      ['d', 3],
    ])
    expect(changedBows(before, after)).toEqual(['b', 'd'])
  })

  it('works a large picture out in the time of a frame or two', () => {
    const devices: BowObstacle[] = []
    for (let i = 0; i < 1500; i++) devices.push(device(i, (i % 50) * 104, Math.floor(i / 50) * 104))
    const links: BowLink[] = []
    for (let i = 0; i < 3000; i++) {
      const from = devices[(i * 7) % devices.length]
      const to = devices[(i * 13 + 5) % devices.length]
      if (from !== to) links.push({ key: `${i}`, a: from, b: to })
    }
    const started = performance.now()
    const bows = computeBows(links, devices)
    expect(bows.size).toBe(links.length)
    expect(performance.now() - started).toBeLessThan(400)
  })
})
