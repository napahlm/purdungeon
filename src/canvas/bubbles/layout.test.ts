import { afterEach, describe, expect, it } from 'vitest'
import { BubbleLayout, type LayoutInput, type Leg } from './layout'
import { radiusFor, slotsFor } from './slots'
import { TUNING as T, TUNING_RANGES, resetTuning, setTuning, type TunableKey } from './tuning'

/** Slack allowed on a distance that should hold exactly, in pixels. */
const HAIR = 0.1

/**
 * A session to lay out: `sizes` devices in bubbles `b0`, `b1`, ..., ids
 * counted up from 1 bubble by bubble; then the joints, with the ids after
 * those.
 */
function session(
  sizes: number[],
  joints: Leg[][] = [],
  links: [number, number][] = [],
): LayoutInput {
  const input: LayoutInput = { bubbles: [], members: [], joints: [], links }
  let id = 1
  sizes.forEach((size, index) => {
    const bubble = `b${index}`
    input.bubbles.push(bubble)
    for (let n = 0; n < size; n++) input.members.push({ id: id++, bubble })
  })
  for (const legs of joints) input.joints.push({ id: id++, legs })
  return input
}

function settled(input: LayoutInput): BubbleLayout {
  const layout = new BubbleLayout()
  layout.sync(input)
  layout.settle()
  return layout
}

/** A chain of networks with a router between each neighbouring pair, and
 *  the first device of every network talking to the first of the next. */
function chain(count: number, size: (index: number) => number): LayoutInput {
  const sizes = Array.from({ length: count }, (_, i) => size(i))
  const joints: Leg[][] = []
  const links: [number, number][] = []
  let first = 1
  for (let i = 0; i + 1 < count; i++) {
    if (i % 2 === 0) {
      joints.push([
        { bubble: `b${i}`, kind: 'member' },
        { bubble: `b${i + 1}`, kind: 'member' },
      ])
    }
    const next = first + sizes[i]
    links.push([first, next])
    first = next
  }
  return session(sizes, joints, links)
}

function expectNoBubbleOverlap(layout: BubbleLayout) {
  const { bubbles } = layout
  for (let i = 0; i < bubbles.length; i++) {
    for (let k = i + 1; k < bubbles.length; k++) {
      const a = bubbles[i]
      const b = bubbles[k]
      const apart = Math.hypot(a.x - b.x, a.y - b.y)
      expect(apart, `${a.key} and ${b.key}`).toBeGreaterThanOrEqual(a.r + b.r + T.bubbleGap - HAIR)
    }
  }
}

function expectDevicesSeated(layout: BubbleLayout) {
  for (const b of layout.bubbles) {
    for (let i = 0; i < b.devices.length; i++) {
      const d = b.devices[i]
      // Inside the rim with room to spare for its label.
      expect(Math.hypot(d.x, d.y + T.labelShift), `device ${d.id}`).toBeLessThanOrEqual(
        b.r - T.rimPad + HAIR,
      )
      for (let k = i + 1; k < b.devices.length; k++) {
        const other = b.devices[k]
        expect(
          Math.hypot(d.x - other.x, d.y - other.y),
          `devices ${d.id} and ${other.id}`,
        ).toBeGreaterThanOrEqual(T.deviceSpacing - HAIR)
      }
    }
  }
}

function expectJointsClear(layout: BubbleLayout) {
  for (const j of layout.joints) {
    for (const b of layout.bubbles) {
      expect(Math.hypot(j.x - b.x, j.y - b.y), `joint ${j.id}`).toBeGreaterThanOrEqual(
        b.r + T.jointClearance - HAIR,
      )
    }
  }
}

describe('slots', () => {
  it('seats two devices side by side, centred', () => {
    const [left, right] = slotsFor(2).points
    expect(left.x).toBeCloseTo(-T.slotSpacing / 2)
    expect(right.x).toBeCloseTo(T.slotSpacing / 2)
    expect(left.y).toBeCloseTo(right.y)
  })

  it('keeps every slot a full slot apart, row by row', () => {
    const points = slotsFor(40).points
    for (let i = 0; i < points.length; i++) {
      for (let k = i + 1; k < points.length; k++) {
        const apart = Math.hypot(points[i].x - points[k].x, points[i].y - points[k].y)
        expect(apart).toBeGreaterThanOrEqual(T.slotSpacing - 1e-6)
      }
      // Reading order: never back up a row.
      if (i > 0) expect(points[i].y).toBeGreaterThanOrEqual(points[i - 1].y - 1e-6)
    }
  })

  it('never shrinks a bubble for a device added, and fits its slots', () => {
    let last = 0
    for (let n = 0; n <= 300; n++) {
      const r = radiusFor(n)
      expect(r).toBeGreaterThanOrEqual(last)
      last = r
      for (const p of slotsFor(n).points) {
        expect(Math.hypot(p.x, p.y + T.labelShift)).toBeLessThanOrEqual(r - T.rimPad + 1e-6)
      }
    }
  })
})

describe('bubble layout at rest', () => {
  it('keeps bubbles apart', () => {
    const layout = settled(chain(12, (i) => 1 + ((i * 7) % 23)))
    expect(layout.resting).toBe(true)
    expectNoBubbleOverlap(layout)
  })

  it('keeps every device inside its bubble and apart from the others', () => {
    const layout = settled(chain(8, (i) => 3 + i * 9))
    expectDevicesSeated(layout)
  })

  it('rests a joint outside every bubble, between the two it joins', () => {
    const layout = settled(
      session(
        [12, 30, 5],
        [
          [
            { bubble: 'b0', kind: 'member' },
            { bubble: 'b1', kind: 'member' },
          ],
        ],
      ),
    )
    expectJointsClear(layout)
    const joint = layout.joints[0]
    const a = layout.bubble('b0')!
    const b = layout.bubble('b1')!
    // Its two networks lie on opposite sides of it.
    const dot = (a.x - joint.x) * (b.x - joint.x) + (a.y - joint.y) * (b.y - joint.y)
    expect(dot).toBeLessThan(0)
    // And it sits in the gap, not far off to one side of the line between them.
    const along = Math.hypot(b.x - a.x, b.y - a.y)
    const off = Math.abs((b.x - a.x) * (joint.y - a.y) - (b.y - a.y) * (joint.x - a.x)) / along
    expect(off).toBeLessThan(T.legRest)
    // The joined bubbles sit next to each other, with room for it.
    expect(along - a.r - b.r).toBeLessThan(T.legRest * 2 + 30)
  })

  it('hangs a gateway to somewhere off the canvas on its own network', () => {
    const layout = settled(
      session(
        [9, 4],
        [
          [
            { bubble: 'b0', kind: 'member' },
            { bubble: 'elsewhere', kind: 'gateway' },
          ],
        ],
      ),
    )
    expectJointsClear(layout)
    const joint = layout.joints[0]
    const home = layout.bubble('b0')!
    expect(joint.ties).toEqual([home])
    expect(Math.hypot(joint.x - home.x, joint.y - home.y)).toBeLessThan(home.r + T.legRest + 20)
  })

  it('keeps several joints between the same bubbles apart', () => {
    const legs: Leg[] = [
      { bubble: 'b0', kind: 'member' },
      { bubble: 'b1', kind: 'gateway' },
    ]
    const layout = settled(session([20, 20], [legs, legs, legs]))
    expectJointsClear(layout)
    const { joints } = layout
    for (let i = 0; i < joints.length; i++) {
      for (let k = i + 1; k < joints.length; k++) {
        expect(
          Math.hypot(joints[i].x - joints[k].x, joints[i].y - joints[k].y),
        ).toBeGreaterThanOrEqual(T.jointSpacing - HAIR)
      }
    }
  })

  it('gives the same layout for the same input', () => {
    const input = chain(14, (i) => 2 + ((i * 5) % 17))
    expect(settled(input).snapshot()).toEqual(settled(input).snapshot())
  })

  it('puts related bubbles nearer than unrelated ones', () => {
    // b0 and b3 are joined by a router; b1 and b2 relate to nothing.
    const layout = settled(
      session(
        [10, 10, 10, 10],
        [
          [
            { bubble: 'b0', kind: 'member' },
            { bubble: 'b3', kind: 'member' },
          ],
        ],
      ),
    )
    const a = layout.bubble('b0')!
    const b = layout.bubble('b3')!
    const gap = Math.hypot(a.x - b.x, a.y - b.y) - a.r - b.r
    expect(gap).toBeLessThan(T.legRest * 2 + 30)
  })
})

describe('coming to rest', () => {
  const cases: [string, LayoutInput][] = [
    ['one bubble', session([12])],
    ['ten bubbles', chain(10, (i) => 4 + i * 3)],
    ['sixty bubbles', chain(60, (i) => 1 + ((i * 11) % 14))],
    ['a bubble of 250 devices', session([250])],
  ]
  for (const [name, input] of cases) {
    it(`settles ${name} in a bounded number of steps`, () => {
      const layout = new BubbleLayout()
      layout.sync(input)
      const steps = layout.settle(600)
      expect(layout.resting).toBe(true)
      expect(steps).toBeLessThan(400)
      expectNoBubbleOverlap(layout)
      expectDevicesSeated(layout)
      expectJointsClear(layout)
      // At rest a step does nothing at all.
      const before = layout.snapshot()
      expect(layout.step()).toBe(false)
      expect(layout.snapshot()).toEqual(before)
    })
  }

  it('seats a device that talks across at the rim facing its peers', () => {
    // One device in the first bubble talks to everything in the second.
    const sizes = [19, 19]
    const links: [number, number][] = []
    for (let peer = 20; peer <= 38; peer++) links.push([7, peer])
    const layout = settled(session(sizes, [], links))
    expectDevicesSeated(layout)
    const a = layout.bubble('b0')!
    const b = layout.bubble('b1')!
    const along = (x: number, y: number) => (b.x - a.x) * x + (b.y - a.y) * (y + T.labelShift)
    const talker = a.devices.find((d) => d.id === 7)!
    // Nobody in its bubble sits further toward the other one.
    for (const d of a.devices) {
      expect(along(talker.x, talker.y)).toBeGreaterThanOrEqual(along(d.x, d.y) - 1e-6)
    }
    // The bubble they all talk to has no reason to rearrange: address order.
    const rows = slotsFor(19).points
    b.devices.forEach((d, i) => {
      expect(d.x).toBeCloseTo(rows[i].x, 6)
      expect(d.y).toBeCloseTo(rows[i].y, 6)
    })
  })
})

describe('changes to a settled layout', () => {
  it('moves no other bubble far when a device is added', () => {
    const input = chain(10, (i) => 6 + i * 2)
    const layout = settled(input)
    const before = new Map(layout.bubbles.map((b) => [b.key, { x: b.x, y: b.y, r: b.r }]))
    const revision = layout.revision

    const grown: LayoutInput = {
      ...input,
      members: [...input.members, { id: 9000, bubble: 'b4' }],
    }
    expect(layout.sync(grown)).toBe(true)
    expect(layout.resting).toBe(false)
    layout.settle()

    const growth = layout.bubble('b4')!.r - before.get('b4')!.r
    expect(growth).toBeLessThan(T.slotSpacing)
    for (const b of layout.bubbles) {
      const was = before.get(b.key)!
      // The growing rim pushes its neighbours, and they push it back: no
      // bubble ends up further off than the two together account for.
      expect(Math.hypot(b.x - was.x, b.y - was.y), b.key).toBeLessThanOrEqual(growth * 2 + 1)
    }
    expect(layout.bubble('b4')!.devices.some((d) => d.id === 9000)).toBe(true)
    expectNoBubbleOverlap(layout)
    expectDevicesSeated(layout)
    expect(layout.revision).toBeGreaterThan(revision)
  })

  it('does nothing when the same session is given again', () => {
    const input = chain(6, (i) => 5 + i)
    const layout = settled(input)
    expect(layout.sync(input)).toBe(false)
    expect(layout.resting).toBe(true)
  })

  it('puts a new bubble beside the one it relates to, moving nothing else', () => {
    const input = session([15, 15, 15])
    const layout = settled(input)
    const before = layout.snapshot()

    const next: LayoutInput = {
      bubbles: [...input.bubbles, 'new'],
      members: [...input.members, { id: 500, bubble: 'new' }, { id: 501, bubble: 'new' }],
      joints: [],
      links: [[500, 1]],
    }
    layout.sync(next)
    layout.settle()
    const fresh = layout.bubble('new')!
    const related = layout.bubble('b0')!
    expect(Math.hypot(fresh.x - related.x, fresh.y - related.y)).toBeLessThan(
      fresh.r + related.r + T.bubbleGap + 60,
    )
    const after = layout.snapshot()
    for (const [key, x, y] of before.bubbles) {
      const now = after.bubbles.find((b) => b[0] === key)!
      expect(now[1]).toBeCloseTo(x, 6)
      expect(now[2]).toBeCloseTo(y, 6)
    }
    expectNoBubbleOverlap(layout)
  })

  it('shrinks a bubble when devices leave, and is as it was when they are back', () => {
    const input = session([20, 8])
    const layout = settled(input)
    const bubble = layout.bubble('b0')!
    const radius = bubble.r
    const before = layout.snapshot()

    // Hidden: half its devices take no room.
    const fewer: LayoutInput = {
      ...input,
      members: input.members.filter((m) => m.bubble !== 'b0' || m.id > 10),
    }
    layout.sync(fewer)
    layout.settle()
    expect(bubble.r).toBeLessThan(radius)
    expectDevicesSeated(layout)
    // Those left closed up in rows: still a full slot apart, not huddled.
    for (let i = 0; i < bubble.devices.length; i++) {
      for (let k = i + 1; k < bubble.devices.length; k++) {
        const a = bubble.devices[i]
        const b = bubble.devices[k]
        expect(Math.hypot(a.x - b.x, a.y - b.y)).toBeGreaterThanOrEqual(T.slotSpacing - HAIR)
      }
    }

    // Some of them shown again, then the rest: exactly the arrangement left.
    layout.sync({
      ...input,
      members: input.members.filter((m) => m.bubble !== 'b0' || m.id > 4),
    })
    layout.settle()
    expectDevicesSeated(layout)
    layout.sync(input)
    layout.settle()
    expect(bubble.r).toBe(radius)
    const after = layout.snapshot()
    expect(after.nodes.length).toBe(before.nodes.length)
    for (const [id, x, y] of before.nodes) {
      const now = after.nodes.find((n) => n[0] === id)!
      expect(now[1]).toBeCloseTo(x, 6)
      expect(now[2]).toBeCloseTo(y, 6)
    }
  })

  it('keeps a bubble in rows as devices trickle in', () => {
    const input = session([3, 6])
    const layout = settled(input)
    const members = [...input.members]
    for (let n = 0; n < 30; n++) {
      members.push({ id: 700 + n, bubble: 'b0' })
      layout.sync({ ...input, members: [...members] })
      layout.settle()
    }
    const bubble = layout.bubble('b0')!
    expect(bubble.devices.length).toBe(33)
    expectDevicesSeated(layout)
    // Every device sits on one of the places a bubble of this size has.
    const rows = slotsFor(33).points
    for (const d of bubble.devices) {
      const nearest = Math.min(...rows.map((p) => Math.hypot(p.x - d.x, p.y - d.y)))
      expect(nearest).toBeLessThan(0.01)
    }
  })

  it('loads a saved layout at rest, exactly where it was', () => {
    const input = chain(9, (i) => 3 + i * 4)
    const saved = settled(input).snapshot()

    const reopened = new BubbleLayout()
    reopened.restore(saved)
    reopened.sync(input)
    expect(reopened.resting).toBe(true)
    expect(reopened.snapshot()).toEqual(saved)
    expect(reopened.step()).toBe(false)
    expect(reopened.revision).toBe(0)
  })

  it('settles only what a saved layout does not cover', () => {
    // A size one more device fits into without the bubble growing.
    let size = 8
    while (radiusFor(size) !== radiusFor(size + 1)) size++
    const input = session([10, size])
    const saved = settled(input).snapshot()

    const more: LayoutInput = {
      ...input,
      members: [...input.members, { id: 77, bubble: 'b1' }],
    }
    const reopened = new BubbleLayout()
    reopened.restore(saved)
    reopened.sync(more)
    expect(reopened.resting).toBe(false)
    reopened.settle()
    expectDevicesSeated(reopened)
    const first = reopened.bubble('b0')!
    const was = saved.bubbles.find((b) => b[0] === 'b0')!
    expect(first.x).toBeCloseTo(was[1], 6)
    expect(first.y).toBeCloseTo(was[2], 6)
  })
})

describe('dragging', () => {
  it('pushes a bubble out of the way, which returns when the way is clear', () => {
    const layout = settled(session([10, 10]))
    const moved = layout.bubble('b0')!
    const other = layout.bubble('b1')!
    const home = { x: other.x, y: other.y }
    const start = { x: moved.x, y: moved.y }

    // Carried right onto the other bubble.
    layout.dragBubble('b0', home.x, home.y)
    for (let i = 0; i < 120; i++) layout.step()
    expect(moved.x).toBe(home.x)
    expect(moved.y).toBe(home.y)
    expect(Math.hypot(other.x - home.x, other.y - home.y)).toBeGreaterThan(other.r)
    expectNoBubbleOverlap(layout)

    // Carried back and dropped: the other one goes home.
    layout.dragBubble('b0', start.x, start.y)
    layout.release()
    layout.settle()
    expect(layout.resting).toBe(true)
    expect(Math.hypot(other.x - home.x, other.y - home.y)).toBeLessThan(0.5)
    expect(moved.ax).toBe(start.x)
  })

  it('leaves a dropped bubble where it was dropped and takes its devices along', () => {
    const layout = settled(session([10, 10, 10]))
    const bubble = layout.bubble('b2')!
    const device = bubble.devices[0]
    const offset = { x: device.x, y: device.y }
    layout.dragBubble('b2', bubble.x + 2000, bubble.y - 700)
    const dropped = { x: bubble.x, y: bubble.y }
    layout.release()
    layout.settle()
    expect({ x: bubble.x, y: bubble.y }).toEqual(dropped)
    expect({ x: device.x, y: device.y }).toEqual(offset)
    expect(layout.position(device.id)).toEqual({
      x: dropped.x + offset.x,
      y: dropped.y + offset.y,
    })
  })

  it('does not let a device out of its bubble', () => {
    const layout = settled(session([12]))
    const bubble = layout.bubble('b0')!
    const device = bubble.devices[0]
    const where = layout.dragNode(device.id, bubble.x + 5000, bubble.y)!
    expect(Math.hypot(where.x - bubble.x, where.y - bubble.y + T.labelShift)).toBeLessThanOrEqual(
      bubble.r - T.rimPad + HAIR,
    )
    layout.release()
    layout.settle()
    expectDevicesSeated(layout)
    // It stays near where it was dropped, at the rim.
    expect(device.x).toBeGreaterThan(bubble.r - T.rimPad - T.deviceSpacing)
  })

  it('keeps a joint where it is dropped, and between its bubbles when one moves', () => {
    const layout = settled(
      session(
        [10, 10],
        [
          [
            { bubble: 'b0', kind: 'member' },
            { bubble: 'b1', kind: 'gateway' },
          ],
        ],
      ),
    )
    const joint = layout.joints[0]
    const a = layout.bubble('b0')!
    const b = layout.bubble('b1')!

    // Dropped well clear of both bubbles, it stays.
    const spot = { x: (a.x + b.x) / 2, y: Math.min(a.y - a.r, b.y - b.r) - 300 }
    layout.dragNode(joint.id, spot.x, spot.y)
    layout.release()
    layout.settle()
    expect(joint.x).toBeCloseTo(spot.x, 6)
    expect(joint.y).toBeCloseTo(spot.y, 6)

    // Put back between them; then one bubble is carried far off.
    layout.dragNode(joint.id, (a.x + b.x) / 2, (a.y + b.y) / 2)
    layout.release()
    layout.settle()
    layout.dragBubble('b1', b.x + 1500, b.y + 900)
    layout.release()
    layout.settle()
    expectJointsClear(layout)
    const dot = (a.x - joint.x) * (b.x - joint.x) + (a.y - joint.y) * (b.y - joint.y)
    expect(dot).toBeLessThan(0)
  })

  it('goes quiet while a bubble is held still, without anchoring what it pushed', () => {
    const layout = settled(session([10, 10]))
    const other = layout.bubble('b1')!
    const home = { x: other.ax, y: other.ay }
    layout.dragBubble('b0', other.x, other.y)
    let steps = 0
    while (layout.step() && steps < 600) steps++
    expect(layout.resting).toBe(true)
    expect(steps).toBeLessThan(300)
    expect({ x: other.ax, y: other.ay }).toEqual(home)
  })
})

describe('a bubble folded into one node', () => {
  /** One network of `size` devices, a folded bubble `out`, and whatever
   *  sits between or reaches across. */
  function withFolded(size: number, joints: Leg[][] = []): LayoutInput {
    const input = session([size], joints)
    input.bubbles.push('out')
    input.folded = ['out']
    return input
  }

  it('is one small size, and keeps its distance like any bubble', () => {
    const layout = settled(withFolded(30))
    const out = layout.bubble('out')!
    expect(out.r).toBe(T.foldedRadius)
    expect(out.devices).toEqual([])
    expectNoBubbleOverlap(layout)
  })

  it('sits by the device that leads to it, which may rest right above it', () => {
    const layout = settled(
      withFolded(12, [
        [
          { bubble: 'b0', kind: 'member' },
          { bubble: 'out', kind: 'gateway' },
        ],
      ]),
    )
    expectJointsClear(layout)
    const joint = layout.joints[0]
    const out = layout.bubble('out')!
    expect(Math.hypot(joint.x - out.x, joint.y - out.y)).toBeLessThan(out.r + T.legRest + 20)

    // Above a network's top is where its label is, and a device is kept
    // out of it. A node carries its label below itself.
    const above = { x: out.x, y: out.y - out.r - T.jointClearance - 2 }
    layout.dragNode(joint.id, above.x, above.y)
    layout.release()
    layout.settle()
    expect(joint.x).toBeCloseTo(above.x, 6)
    expect(joint.y).toBeCloseTo(above.y, 6)
  })

  it('is put down near the bubble of a device that talks to it', () => {
    const input = session([8, 8, 8])
    input.bubbles.push('out')
    input.folded = ['out']
    // The first device of the last network.
    input.reaches = [{ id: 17, bubble: 'out' }]
    const layout = settled(input)
    const out = layout.bubble('out')!
    const gap = (key: string) => {
      const b = layout.bubble(key)!
      return Math.hypot(b.x - out.x, b.y - out.y) - b.r - out.r
    }
    expect(gap('b2')).toBeLessThan(T.bubbleGap + 30)
    expect(gap('b2')).toBeLessThan(gap('b0'))
    expect(gap('b2')).toBeLessThan(gap('b1'))
  })

  it('opens into a disc of its devices where it sits, and folds back there', () => {
    const open: LayoutInput = {
      bubbles: ['out'],
      members: [1, 2, 3, 4, 5, 6].map((id) => ({ id, bubble: 'out' })),
      joints: [],
      links: [],
    }
    const layout = settled(open)
    const out = layout.bubble('out')!
    const at = { x: out.x, y: out.y }
    const places = out.devices.map((d) => [d.id, d.x, d.y])

    layout.sync({ bubbles: ['out'], folded: ['out'], members: [], joints: [], links: [] })
    // It closes over a few steps, not at once.
    expect(out.r).toBe(radiusFor(6))
    layout.settle()
    expect(out.r).toBe(T.foldedRadius)
    expect({ x: out.x, y: out.y }).toEqual(at)

    layout.sync(open)
    layout.settle()
    expect(out.r).toBe(radiusFor(6))
    expect({ x: out.x, y: out.y }).toEqual(at)
    expect(out.devices.map((d) => [d.id, d.x, d.y])).toEqual(places)
  })
})

describe('cost', () => {
  it('steps 500 devices in 60 bubbles well inside a frame', () => {
    const layout = new BubbleLayout()
    layout.sync(chain(60, (i) => 2 + ((i * 13) % 14)))
    const started = performance.now()
    let steps = 0
    while (layout.step() && steps < 600) steps++
    const perStep = (performance.now() - started) / Math.max(1, steps)
    // A frame is 16 ms; the first settle, with every device awake, is the
    // most a step ever does.
    expect(perStep).toBeLessThan(4)
  })
})

describe('changing the numbers it runs by', () => {
  afterEach(() => {
    resetTuning()
  })

  /** A value for every number that can be changed. */
  const ends = (pick: (key: TunableKey) => number) =>
    Object.fromEntries(
      (Object.keys(TUNING_RANGES) as TunableKey[]).map((key) => [key, pick(key)]),
    ) as Record<TunableKey, number>

  /** Change the numbers under a layout, as the physics panel does. */
  function retune(layout: BubbleLayout, changes: Partial<Record<TunableKey, number>>) {
    layout.retune(setTuning(changes))
  }

  it('makes the room the new numbers ask for, and keeps the arrangement', () => {
    const layout = settled(chain(6, (i) => 3 + i * 3))
    const revision = layout.revision
    // Which way each bubble lies from the first: the arrangement.
    const bearings = () =>
      layout.bubbles
        .slice(1)
        .map((b) => Math.atan2(b.y - layout.bubbles[0].y, b.x - layout.bubbles[0].x))
    const before = bearings()

    retune(layout, {
      bubbleGap: 110,
      rimPad: 80,
      legRest: 120,
      jointClearance: 100,
      minRadius: 110,
    })
    expect(layout.resting).toBe(false)
    layout.settle()
    expect(layout.resting).toBe(true)
    // The same checks as ever, by the numbers now in force.
    expectNoBubbleOverlap(layout)
    expectDevicesSeated(layout)
    expectJointsClear(layout)
    for (const b of layout.bubbles) expect(b.r).toBe(radiusFor(b.devices.length))
    // Pushed apart, not laid out anew: every bubble is still on its side.
    bearings().forEach((bearing, i) => {
      const turned = Math.abs(
        Math.atan2(Math.sin(bearing - before[i]), Math.cos(bearing - before[i])),
      )
      expect(turned, `bubble ${i + 1}`).toBeLessThan(Math.PI / 4)
    })
    // And where things came to sit is there to be saved.
    expect(layout.revision).toBeGreaterThan(revision)
  })

  it('spreads the devices of a bubble with their slots, each staying in its own place', () => {
    const layout = settled(session([19, 5]))
    const b = layout.bubble('b0')!
    const places = b.devices.map((d) => ({ x: d.x, y: d.y }))

    retune(layout, { slotSpacing: 156 })
    layout.settle()
    expect(b.r).toBe(radiusFor(19))
    b.devices.forEach((d, i) => {
      expect(d.x).toBeCloseTo(places[i].x * 1.5, 6)
      expect(d.y).toBeCloseTo((places[i].y + T.labelShift) * 1.5 - T.labelShift, 6)
    })
    expectDevicesSeated(layout)
    expectNoBubbleOverlap(layout)
    // It is what a layout started by these numbers seats them at.
    const fresh = settled(session([19, 5])).bubble('b0')!
    b.devices.forEach((d, i) => {
      expect(d.x).toBeCloseTo(fresh.devices[i].x, 6)
      expect(d.y).toBeCloseTo(fresh.devices[i].y, 6)
    })
  })

  it('closes the rows up when the slots do, and is as it was when they open again', () => {
    const layout = settled(session([12]))
    const b = layout.bubble('b0')!
    const places = b.devices.map((d) => ({ x: d.x, y: d.y }))

    retune(layout, { slotSpacing: 78 })
    // Closer slots take the spacing between devices down with them.
    expect(T.deviceSpacing).toBe(78)
    layout.settle()
    expect(b.r).toBe(radiusFor(12))
    expectDevicesSeated(layout)
    b.devices.forEach((d, i) => expect(d.x).toBeCloseTo(places[i].x * 0.75, 6))

    // Back to the built-in numbers: back to where everything was.
    layout.retune(resetTuning())
    layout.settle()
    b.devices.forEach((d, i) => {
      expect(d.x).toBeCloseTo(places[i].x, 6)
      expect(d.y).toBeCloseTo(places[i].y, 6)
    })
    expect(b.r).toBe(radiusFor(12))
  })

  it('keeps a device placed by hand where it was put, in the rows as they widen', () => {
    const layout = settled(session([12]))
    const b = layout.bubble('b0')!
    // One device was dragged a little off its slot.
    const dragged = b.devices[3]
    layout.dragNode(dragged.id, b.x + dragged.x + 9, b.y + dragged.y - 7)
    layout.release()
    layout.settle()
    const place = { x: dragged.x, y: dragged.y }

    retune(layout, { slotSpacing: 156 })
    layout.settle()
    expect(dragged.x).toBeCloseTo(place.x * 1.5, 6)
    expect(dragged.y).toBeCloseTo((place.y + T.labelShift) * 1.5 - T.labelShift, 6)
    expectDevicesSeated(layout)
  })

  it('shifts the rows for their labels', () => {
    const layout = settled(session([7]))
    const b = layout.bubble('b0')!
    const places = b.devices.map((d) => ({ x: d.x, y: d.y }))
    retune(layout, { labelShift: 26 })
    layout.settle()
    b.devices.forEach((d, i) => {
      expect(d.x).toBeCloseTo(places[i].x, 6)
      expect(d.y).toBeCloseTo(places[i].y - 14, 6)
    })
    expectDevicesSeated(layout)
  })

  it('gives a device that was away the place it had, in the rows as they are now', () => {
    const all = session([9])
    const without = { ...all, members: all.members.filter((m) => m.id !== 5) }
    const layout = settled(all)
    const b = layout.bubble('b0')!
    const place = { ...b.devices.find((d) => d.id === 5)! }
    layout.sync(without)
    layout.settle()

    retune(layout, { slotSpacing: 130 })
    layout.settle()
    layout.sync(all)
    layout.settle()
    const back = b.devices.find((d) => d.id === 5)!
    expect(back.x).toBeCloseTo((place.x * 130) / 104, 6)
    expect(back.y).toBeCloseTo(((place.y + T.labelShift) * 130) / 104 - T.labelShift, 6)
    expectDevicesSeated(layout)
  })

  it('loads a layout saved by changed numbers at rest by the same numbers', () => {
    setTuning({ slotSpacing: 120, bubbleGap: 70, legRest: 90, damping: 0.8 })
    const input = chain(7, (i) => 2 + i * 3)
    const saved = settled(input).snapshot()

    const reopened = new BubbleLayout()
    reopened.restore(saved)
    reopened.sync(input)
    expect(reopened.resting).toBe(true)
    expect(reopened.snapshot()).toEqual(saved)
  })

  it('shakes a layout up, which settles again with nothing overlapping', () => {
    const layout = settled(chain(5, (i) => 4 + i * 2))
    // One bubble was carried far from the one it shares a router with.
    const stray = layout.bubble('b3')!
    const partner = layout.bubble('b2')!
    layout.dragBubble('b3', stray.x + 2400, stray.y - 1800)
    layout.release()
    layout.settle()
    const far = Math.hypot(stray.x - partner.x, stray.y - partner.y)
    const revision = layout.revision

    layout.shake()
    expect(layout.resting).toBe(false)
    // While it is warm the loop keeps running: there is something to watch.
    let steps = 0
    while (layout.step()) steps++
    expect(steps).toBeGreaterThan(60)
    expect(steps).toBeLessThan(T.maxSettleSteps)
    expect(layout.resting).toBe(true)
    expectNoBubbleOverlap(layout)
    expectDevicesSeated(layout)
    expectJointsClear(layout)
    // Arranged anew: the stray is back among its own.
    expect(Math.hypot(stray.x - partner.x, stray.y - partner.y)).toBeLessThan(far / 3)
    expect(layout.revision).toBeGreaterThan(revision)
    // And cold again: a step does nothing.
    const after = layout.snapshot()
    expect(layout.step()).toBe(false)
    expect(layout.snapshot()).toEqual(after)
  })

  it('calms a layout that will not come to rest by itself', () => {
    // The most spring the sliders allow and the firmest pushing apart, in
    // the tightest room: bubbles pressed together keep each other swinging.
    setTuning(
      ends((key) =>
        TUNING_RANGES[key].step === 1 && key !== 'passes'
          ? TUNING_RANGES[key].min
          : TUNING_RANGES[key].max,
      ),
    )
    const layout = new BubbleLayout()
    layout.sync(chain(20, (i) => 1 + ((i * 11) % 14)))
    layout.settle()
    // Bubbles dropped where there is no room for them, one after another.
    for (const [carried, onto] of [
      ['b0', 'b1'],
      ['b2', 'b0'],
      ['b3', 'b4'],
    ]) {
      const moved = layout.bubble(carried)!
      const other = layout.bubble(onto)!
      const start = { x: moved.x, y: moved.y }
      layout.dragBubble(carried, other.x, other.y)
      for (let i = 0; i < 90; i++) layout.step()
      layout.dragBubble(carried, start.x + 37, start.y - 21)
      layout.release()
      let steps = 0
      while (layout.step() && steps < 3000) steps++
      // However long it swings, it is over well inside the steps a layout
      // is given to settle out of sight.
      expect(steps, `${carried} onto ${onto}`).toBeLessThan(1000)
      expect(layout.resting).toBe(true)
      expectNoBubbleOverlap(layout)
      expectDevicesSeated(layout)
      expectJointsClear(layout)
    }
  })

  // Every slider at one end, and the ends that pull against each other.
  const extremes: [string, Partial<Record<TunableKey, number>>][] = [
    ['every number at its least', ends((key) => TUNING_RANGES[key].min)],
    ['every number at its most', ends((key) => TUNING_RANGES[key].max)],
    [
      'the softest pull, the least damping and the earliest rest',
      {
        anchorPull: TUNING_RANGES.anchorPull.min,
        damping: TUNING_RANGES.damping.min,
        restSpeed: TUNING_RANGES.restSpeed.max,
      },
    ],
    [
      'the hardest pulls and the most spring',
      {
        anchorPull: TUNING_RANGES.anchorPull.max,
        relationPull: TUNING_RANGES.relationPull.max,
        legPull: TUNING_RANGES.legPull.max,
        damping: TUNING_RANGES.damping.max,
        heatDecay: TUNING_RANGES.heatDecay.max,
      },
    ],
    [
      'one pass and tight room',
      { passes: 1, bubbleGap: TUNING_RANGES.bubbleGap.min, slotSpacing: 72, rimPad: 30 },
    ],
  ]
  for (const [name, numbers] of extremes) {
    it(`still lays out, rests and returns what was pushed aside with ${name}`, () => {
      setTuning(numbers)
      const layout = new BubbleLayout()
      layout.sync(chain(8, (i) => 2 + i * 4))
      const steps = layout.settle()
      expect(layout.resting).toBe(true)
      expect(steps).toBeLessThan(T.maxSettleSteps)
      expectNoBubbleOverlap(layout)
      expectDevicesSeated(layout)
      expectJointsClear(layout)
      for (const b of layout.bubbles) {
        expect(Number.isFinite(b.x) && Number.isFinite(b.y), b.key).toBe(true)
      }

      // A bubble carried over another and back: the other goes home, to
      // the very place it had.
      const moved = layout.bubble('b0')!
      const other = layout.bubble('b1')!
      const start = { x: moved.x, y: moved.y }
      const home = { x: other.x, y: other.y }
      layout.dragBubble('b0', home.x, home.y)
      for (let i = 0; i < 120; i++) layout.step()
      layout.dragBubble('b0', start.x, start.y)
      layout.release()
      layout.settle()
      expect(layout.resting).toBe(true)
      expect({ x: other.x, y: other.y }).toEqual(home)
      expectNoBubbleOverlap(layout)
    })
  }
})
