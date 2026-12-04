import { TUNING as T, type Tuning } from './tuning'
import { originFor, radiusFor, slotsFor, type Point } from './slots'

/** How a device between networks is tied to one of them: it has an address
 *  there (`member`), or it only forwards to it (`gateway`). */
export type LegKind = 'member' | 'gateway'

export interface Leg {
  bubble: string
  kind: LegKind
}

/** What the layout arranges. Everything is named by plain keys and ids, so
 *  the simulation knows nothing of hosts, stores or drawing. */
export interface LayoutInput {
  /** Every bubble, in the order they are listed and laid out. */
  bubbles: string[]
  /** Bubbles folded into one node: they hold no devices, keep one small
   *  size, and carry no label on their rim. */
  folded?: string[]
  /** Devices that sit inside a bubble, in address order. */
  members: { id: number; bubble: string }[]
  /** Devices that float between the bubbles they are tied to. */
  joints: { id: number; legs: Leg[] }[]
  /** Pairs of devices that talk to each other. */
  links: [number, number][]
  /** Devices that talk to a folded bubble as a whole, where there is no
   *  second device to pair them with. */
  reaches?: { id: number; bubble: string }[]
}

/** Where things were left: bubbles by key, devices by id. A device inside a
 *  bubble is stored as its offset from the bubble's centre, a device between
 *  bubbles as a position on the canvas. */
export interface SavedLayout {
  bubbles: [string, number, number][]
  nodes: [number, number, number][]
}

interface Body {
  x: number
  y: number
  /** Where it was before this step. */
  px: number
  py: number
  vx: number
  vy: number
  /** Where it belongs: it is drawn back here when pushed aside. */
  ax: number
  ay: number
  /** Above zero while it is new and still being arranged; zero once it is
   *  anchored. */
  heat: number
  /** Set whenever a step or a drag changes where it is. Whoever redraws
   *  from the layout clears it. */
  moved: boolean
}

export interface Bubble extends Body {
  key: string
  /** Drawn as one node: no devices inside, and no label on the rim. */
  folded: boolean
  r: number
  /** The radius its devices need; `r` eases toward it. */
  targetR: number
  devices: Device[]
  /** How many devices its rows are centred for. When that changes, the
   *  rows shift over so the bubble stays balanced around its middle. */
  seated: number
  /** How the bubble was arranged before devices left it: how many it held
   *  and where each belonged. When exactly those are back, so is the
   *  arrangement: hiding a device and showing it again changes nothing. */
  before: { count: number; places: Map<number, Point> } | null
  /** Whether the devices inside are still finding their places. A bubble
   *  that is only being carried around leaves them asleep. */
  awake: boolean
  calm: number
  /** Whether anything inside moved since the layout last came to rest. */
  stirred: boolean
}

/** A device inside a bubble. Its coordinates are offsets from the bubble's
 *  centre, so a bubble that moves takes its devices along for free. */
export interface Device extends Body {
  id: number
  bubble: Bubble
  peers: number[]
  /** On its way to a new place the layout gave it (its bubble closed up,
   *  or went back to how it was). It passes through the others rather than
   *  shove them: where it is going there is room. */
  transit: boolean
}

/** A device between bubbles, in canvas coordinates. */
export interface Joint extends Body {
  id: number
  legs: Leg[]
  /** The bubbles its legs reach that exist, in leg order. */
  ties: Bubble[]
  /** Its anchor relative to those bubbles, so it keeps its place between
   *  them when they move. */
  fu: number
  fv: number
  /** Whether that frame turns and stretches with two reference points, or
   *  only follows one. */
  spanned: boolean
  /** The anchor, and what it was measured against, when the frame was
   *  taken: while the bubbles have not moved the anchor is exactly this,
   *  not what working it back out of the frame would round it to. */
  framed: [number, number, number, number, number, number]
}

interface Relation {
  a: Bubble
  b: Bubble
  weight: number
  /** A device sits between the two, and needs room there. */
  joined: boolean
}

interface Kept extends Point {
  /** For a device that sat inside a bubble, that bubble, and the place is
   *  measured from the middle of its rows; null for a position between
   *  bubbles; undefined when read from a saved project, which stores plain
   *  offsets and positions and does not say which. */
  home?: string | null
}

const JOINT_WEIGHT = 3
const LINK_WEIGHT = 0.5
const MAX_WEIGHT = 3
/** Step of the outward search for a free spot. */
const SEARCH_STEP = 20
const SEARCH_RINGS = 4000
/** Overlap a saved layout may show and still count as settled. */
const SLOP = 0.05
/** Past this many devices a bubble finds close pairs by sweeping along x
 *  instead of comparing every pair. */
const SWEEP_FROM = 48
const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5))
/** After this many steps without a new disturbance, motion below this many
 *  pixels a step counts as rest. */
const WEDGED_AFTER = 600
const WEDGED_SPEED = 0.5
/** Left alone for longer than that and still not at rest, a layout is
 *  calmed: over this many steps its bodies stop carrying speed over from
 *  one step to the next. */
const CALMED_OVER = 300
/** A body this near its anchor when the layout comes to rest is put on it. */
const SNAP = 0.5
/** How far the direction of a device's peers must differ from the average
 *  over its bubble (both are directions, so at most 2) for it to be seated
 *  at the rim that faces them. */
const STANDS_OUT = 0.5
/** Bubbles are told apart in pair keys by their place in the list. */
const PAIR = 65536

function newBody(): Body {
  return { x: 0, y: 0, px: 0, py: 0, vx: 0, vy: 0, ax: 0, ay: 0, heat: 0, moved: false }
}

/** Put a body somewhere, still. */
function put(body: Body, x: number, y: number, heat: number): void {
  body.x = body.px = body.ax = x
  body.y = body.py = body.ay = y
  body.vx = body.vy = 0
  body.heat = heat
  body.moved = true
}

/** A direction for two bodies that sit exactly on top of each other, which
 *  have none of their own. Fixed by their indices so a layout repeats. */
function apartAngle(i: number, j: number): number {
  return (i * 0.618 + j * 0.382) * Math.PI * 2
}

/**
 * The network view's layout: bubbles that keep apart, devices that keep
 * apart inside them, and devices that float between the bubbles they join.
 *
 * Everything has an anchor, the place it belongs. A body pushed aside is
 * drawn back to its anchor; when the layout comes to rest, wherever things
 * came to sit becomes their anchor. Only a bubble or a device between
 * bubbles that is new is arranged by forces (toward the bubbles it relates
 * to), and only while it cools: once anchored, nothing but a collision or
 * a drag moves it, so the picture never drifts.
 *
 * Nothing here draws, and nothing is random: the same input gives the same
 * layout.
 */
export class BubbleLayout {
  bubbles: Bubble[] = []
  joints: Joint[] = []
  /** Nothing is moving and nothing wants to: `step` does no work. */
  resting = true
  /** Counts the times the layout came to rest with something in a new
   *  place: when it changes there is something to save. */
  revision = 0

  private byKey = new Map<string, Bubble>()
  private devices = new Map<number, Device>()
  private jointsById = new Map<number, Joint>()
  /** Where bubbles and devices that are gone last were, for when they
   *  return: a device unhidden goes back to its place. */
  private keptBubbles = new Map<string, Point>()
  private keptNodes = new Map<number, Kept>()
  private relations: Relation[] = []
  private related = new Map<Bubble, Relation[]>()
  /** Pairs of bubbles with a device between them, by place in the list. */
  private joined = new Set<number>()
  private held: Body | null = null
  private calm = 0
  /** Steps since something last disturbed the layout. */
  private restless = 0
  /** Something belongs somewhere new since the last rest. */
  private dirty = false
  // Scratch space for the steps, reused so the loop allocates nothing.
  private order: number[] = []
  private cx = 0
  private cy = 0

  /** Take in where things were left. Call before the first `sync`. */
  restore(saved: SavedLayout): void {
    for (const [key, x, y] of saved.bubbles) this.keptBubbles.set(key, { x, y })
    for (const [id, x, y] of saved.nodes) this.keptNodes.set(id, { x, y })
  }

  /** Where everything belongs now, in the form `restore` reads. */
  snapshot(): SavedLayout {
    const saved: SavedLayout = { bubbles: [], nodes: [] }
    for (const b of this.bubbles) {
      saved.bubbles.push([b.key, b.ax, b.ay])
      for (const d of b.devices) saved.nodes.push([d.id, d.ax, d.ay])
    }
    for (const j of this.joints) saved.nodes.push([j.id, j.ax, j.ay])
    return saved
  }

  bubble(key: string): Bubble | undefined {
    return this.byKey.get(key)
  }

  /** Where a device is on the canvas. */
  position(id: number): Point | null {
    const d = this.devices.get(id)
    if (d) return { x: d.bubble.x + d.x, y: d.bubble.y + d.y }
    const j = this.jointsById.get(id)
    return j ? { x: j.x, y: j.y } : null
  }

  // ── Membership ────────────────────────────────────────────────────────

  /**
   * Make the layout hold exactly what `input` names. What is already there
   * stays where it is; what is new is put down (where it was before, if it
   * is remembered); what is gone is remembered. Returns whether anything
   * changed.
   */
  sync(input: LayoutInput): boolean {
    let changed = false
    // Something was put where it may overlap what is there.
    let crowded = false
    // Something has to move: an anchor shifted, or a new body is warm.
    let unsettled = false

    const homes = new Map<number, string>()
    for (const member of input.members) homes.set(member.id, member.bubble)
    const jointIds = new Set<number>()
    for (const joint of input.joints) jointIds.add(joint.id)

    // Devices that left their bubble: gone (remembered), or now elsewhere.
    for (const [id, d] of this.devices) {
      if (homes.get(id) === d.bubble.key) continue
      if (!homes.has(id) && !jointIds.has(id)) {
        const origin = originFor(d.bubble.seated)
        this.keptNodes.set(id, { x: d.ax - origin.x, y: d.ay - origin.y, home: d.bubble.key })
      } else {
        this.keptNodes.delete(id)
      }
      this.devices.delete(id)
      if (this.held === d) this.held = null
      changed = true
    }
    for (const [id, j] of this.jointsById) {
      if (jointIds.has(id)) continue
      if (homes.has(id)) this.keptNodes.delete(id)
      else this.keptNodes.set(id, { x: j.ax, y: j.ay, home: null })
      this.jointsById.delete(id)
      if (this.held === j) this.held = null
      changed = true
    }

    // Bubbles, in the caller's order.
    const folded = new Set(input.folded)
    const wanted = new Set(input.bubbles)
    for (const b of this.bubbles) {
      if (wanted.has(b.key)) continue
      this.keptBubbles.set(b.key, { x: b.ax, y: b.ay })
      this.byKey.delete(b.key)
      if (this.held === b) this.held = null
      changed = true
    }
    const freshBubbles = new Set<Bubble>()
    const bubbles: Bubble[] = []
    for (const key of input.bubbles) {
      let b = this.byKey.get(key)
      if (!b) {
        b = {
          ...newBody(),
          key,
          folded: false,
          r: 0,
          targetR: 0,
          devices: [],
          seated: 0,
          before: null,
          awake: false,
          calm: 0,
          stirred: false,
        }
        this.byKey.set(key, b)
        freshBubbles.add(b)
        changed = true
      }
      bubbles.push(b)
    }
    this.bubbles = bubbles

    // Who sits in each bubble, in address order.
    const seats = new Map<Bubble, Device[]>()
    const freshDevices = new Map<Bubble, Device[]>()
    for (const b of bubbles) seats.set(b, [])
    for (const member of input.members) {
      const b = this.byKey.get(member.bubble)
      if (!b) continue
      let d = this.devices.get(member.id)
      if (!d) {
        d = { ...newBody(), id: member.id, bubble: b, peers: [], transit: false }
        this.devices.set(member.id, d)
        const list = freshDevices.get(b)
        if (list) list.push(d)
        else freshDevices.set(b, [d])
        changed = true
      }
      seats.get(b)!.push(d)
    }
    for (const b of bubbles) {
      const previous = b.devices
      b.devices = seats.get(b)!
      const count = b.devices.length
      b.folded = folded.has(b.key)
      const target = b.folded ? T.foldedRadius : radiusFor(count)
      // A new bubble is its full size at once; only a change of size eases.
      if (freshBubbles.has(b)) {
        b.r = b.targetR = target
      } else if (target !== b.targetR) {
        b.targetR = target
        changed = true
        unsettled = true
      }
      const fresh = freshDevices.get(b)
      const staying = fresh ? b.devices.filter((d) => !fresh.includes(d)) : b.devices
      if (staying.length < previous.length && !b.before) {
        // Devices are leaving: note how things were, in case they return.
        b.before = {
          count: previous.length,
          places: new Map(previous.map((d) => [d.id, { x: d.ax, y: d.ay }])),
        }
      }
      if (b.before && !b.devices.every((d) => b.before!.places.has(d.id))) b.before = null
      if (count === b.seated) continue

      if (b.before && count === b.before.count) {
        // Everyone is back: so is the arrangement they left.
        for (const d of b.devices) {
          const place = b.before.places.get(d.id)!
          if (fresh?.includes(d)) put(d, place.x, place.y, 0)
          d.ax = place.x
          d.ay = place.y
          d.transit = true
          this.keptNodes.delete(d.id)
        }
        b.before = null
        freshDevices.delete(b)
        this.wake(b)
        this.dirty = true
        unsettled = true
      } else if (b.seated > 0 && staying.length > 0) {
        // The rows are centred for the devices there are. With one more or
        // one fewer, those that stay shift over to keep the bubble balanced,
        // and any the smaller rim would catch move into the places left free.
        const from = originFor(b.seated)
        const to = originFor(count)
        for (const d of staying) {
          d.ax += to.x - from.x
          d.ay += to.y - from.y
        }
        if (count < b.seated) this.closeRanks(b, staying)
        this.wake(b)
        this.dirty = true
        unsettled = true
      }
      b.seated = count
    }

    // Devices between bubbles.
    const freshJoints: Joint[] = []
    const retied: Joint[] = []
    const joints: Joint[] = []
    this.joined.clear()
    for (const spec of input.joints) {
      let j = this.jointsById.get(spec.id)
      if (!j) {
        j = {
          ...newBody(),
          id: spec.id,
          legs: spec.legs,
          ties: [],
          fu: 0,
          fv: 0,
          spanned: false,
          framed: [0, 0, 0, 0, 0, 0],
        }
        this.jointsById.set(spec.id, j)
        freshJoints.push(j)
        changed = true
      }
      j.legs = spec.legs
      const ties: Bubble[] = []
      for (const leg of spec.legs) {
        const b = this.byKey.get(leg.bubble)
        if (b && !ties.includes(b)) ties.push(b)
      }
      const same = ties.length === j.ties.length && ties.every((b, i) => b === j.ties[i])
      j.ties = ties
      if (!same && !freshJoints.includes(j)) retied.push(j)
      joints.push(j)
    }
    this.joints = joints
    const place = new Map<Bubble, number>()
    bubbles.forEach((b, i) => place.set(b, i))
    for (const j of joints) {
      for (let m = 0; m < j.ties.length; m++) {
        for (let n = m + 1; n < j.ties.length; n++) {
          const a = place.get(j.ties[m])!
          const b = place.get(j.ties[n])!
          this.joined.add(a < b ? a * PAIR + b : b * PAIR + a)
        }
      }
    }

    this.setPeers(input.links)
    if (changed || bubbles.some((b) => b.heat > 0)) {
      this.relate(input.links, input.reaches ?? [], place)
    }

    // Put down what is new: bubbles first, then what goes between and in them.
    if (freshBubbles.size > 0 && this.placeBubbles(freshBubbles)) crowded = true
    // An anchored device between bubbles keeps its place; only what that
    // place is measured against has changed.
    for (const j of retied) this.frame(j)
    const unplaced = new Set(freshJoints)
    for (const j of freshJoints) {
      unplaced.delete(j)
      if (this.placeJoint(j, unplaced)) crowded = true
    }
    for (const [b, fresh] of freshDevices) {
      if (this.seat(b, fresh)) crowded = true
    }

    if (changed) {
      unsettled ||= bubbles.some((b) => b.heat > 0) || joints.some((j) => j.heat > 0)
      if (unsettled || (crowded && this.strained())) {
        this.stir()
      } else if (this.dirty) {
        // New things, all with room where they were put: nothing moves,
        // but there is something to save.
        this.dirty = false
        this.revision++
      }
    }
    return changed
  }

  private setPeers(links: [number, number][]): void {
    for (const d of this.devices.values()) d.peers.length = 0
    for (const [a, b] of links) {
      if (a === b) continue
      this.devices.get(a)?.peers.push(b)
      this.devices.get(b)?.peers.push(a)
    }
  }

  /** Which bubbles belong near each other: those a device sits between,
   *  those whose devices talk, and a folded one and whoever talks to it. */
  private relate(
    links: [number, number][],
    reaches: { id: number; bubble: string }[],
    place: Map<Bubble, number>,
  ): void {
    const found = new Map<number, Relation>()
    const tie = (a: Bubble, b: Bubble, weight: number, joined: boolean) => {
      const i = place.get(a)!
      const j = place.get(b)!
      if (i === j) return
      const key = i < j ? i * PAIR + j : j * PAIR + i
      const known = found.get(key)
      if (known) {
        known.weight = Math.min(MAX_WEIGHT, known.weight + weight)
        known.joined ||= joined
      } else {
        found.set(key, { a: i < j ? a : b, b: i < j ? b : a, weight, joined })
      }
    }
    for (const j of this.joints) {
      for (let m = 0; m < j.ties.length; m++) {
        for (let n = m + 1; n < j.ties.length; n++) tie(j.ties[m], j.ties[n], JOINT_WEIGHT, true)
      }
    }
    for (const [p, q] of links) {
      const a = this.devices.get(p)
      const b = this.devices.get(q)
      if (a && b && a.bubble !== b.bubble) tie(a.bubble, b.bubble, LINK_WEIGHT, false)
    }
    for (const reach of reaches) {
      const target = this.byKey.get(reach.bubble)
      if (!target) continue
      // A device between bubbles brings each of its bubbles near.
      const device = this.devices.get(reach.id)
      const homes = device ? [device.bubble] : (this.jointsById.get(reach.id)?.ties ?? [])
      for (const b of homes) tie(b, target, LINK_WEIGHT, false)
    }
    this.relations = [...found.values()]
    this.related = new Map()
    for (const relation of this.relations) {
      for (const end of [relation.a, relation.b]) {
        const list = this.related.get(end)
        if (list) list.push(relation)
        else this.related.set(end, [relation])
      }
    }
  }

  /** The combined weight of a bubble's relations, never less than the most
   *  one relation can weigh: what its pulls are divided by, so a bubble
   *  related to everything is not torn at harder than one related to two. */
  private load(b: Bubble): number {
    let sum = 0
    for (const relation of this.related.get(b) ?? []) sum += relation.weight
    return Math.max(MAX_WEIGHT, sum)
  }

  // ── Putting down what is new ──────────────────────────────────────────

  /** Put new bubbles down: one that was here before where it was, the rest
   *  one at a time, each as near to the bubbles it relates to as there is
   *  room. Returns whether any went back to a remembered place, which may
   *  be taken by now. */
  private placeBubbles(fresh: Set<Bubble>): boolean {
    let returned = false
    const placed = this.bubbles.filter((b) => !fresh.has(b))
    const waiting: Bubble[] = []
    for (const b of fresh) {
      const kept = this.keptBubbles.get(b.key)
      if (kept) {
        put(b, kept.x, kept.y, 0)
        this.keptBubbles.delete(b.key)
        placed.push(b)
        returned = true
      } else {
        waiting.push(b)
      }
    }

    const there = new Set(placed)
    while (waiting.length > 0) {
      // Next, the one most strongly related to what is down; with nothing
      // down or nothing related, the most connected, then the largest.
      let best = 0
      let bestPull = -1
      let bestLoad = -1
      for (let i = 0; i < waiting.length; i++) {
        const b = waiting[i]
        let pull = 0
        let load = 0
        for (const relation of this.related.get(b) ?? []) {
          load += relation.weight
          if (there.has(relation.a === b ? relation.b : relation.a)) pull += relation.weight
        }
        const better =
          pull > bestPull ||
          (pull === bestPull &&
            (load > bestLoad || (load === bestLoad && b.targetR > waiting[best].targetR)))
        if (better) {
          best = i
          bestPull = pull
          bestLoad = load
        }
      }
      const b = waiting.splice(best, 1)[0]
      const spot = this.roomFor(b, this.wantedSpot(b, placed, there), placed)
      put(b, spot.x, spot.y, 1)
      placed.push(b)
      there.add(b)
      this.dirty = true
    }
    return returned
  }

  /** Where a new bubble would sit if nothing were in the way: among the
   *  bubbles it relates to, else in the middle of them all. */
  private wantedSpot(b: Bubble, placed: Bubble[], there: Set<Bubble>): Point {
    let x = 0
    let y = 0
    let weight = 0
    for (const relation of this.related.get(b) ?? []) {
      const other = relation.a === b ? relation.b : relation.a
      if (!there.has(other)) continue
      x += other.x * relation.weight
      y += other.y * relation.weight
      weight += relation.weight
    }
    if (weight > 0) return { x: x / weight, y: y / weight }
    return this.middle(placed)
  }

  private middle(bubbles: Bubble[]): Point {
    if (bubbles.length === 0) return { x: 0, y: 0 }
    let x = 0
    let y = 0
    for (const b of bubbles) {
      x += b.x
      y += b.y
    }
    return { x: x / bubbles.length, y: y / bubbles.length }
  }

  private joinedTo(a: Bubble, b: Bubble): boolean {
    for (const relation of this.related.get(a) ?? []) {
      if ((relation.a === b || relation.b === b) && relation.joined) return true
    }
    return false
  }

  /** The free spot for a bubble nearest to `target`, looking outward ring by
   *  ring and, on each ring, first on the side facing away from the rest. */
  private roomFor(b: Bubble, target: Point, placed: Bubble[]): Point {
    const gaps = placed.map((other) => (this.joinedTo(b, other) ? T.legRest * 2 : T.bubbleGap))
    const fits = (x: number, y: number) => {
      for (let i = 0; i < placed.length; i++) {
        const other = placed[i]
        const min = other.targetR + b.targetR + gaps[i]
        if ((x - other.x) ** 2 + (y - other.y) ** 2 < min * min) return false
      }
      return true
    }
    const centre = this.middle(placed)
    const away = Math.hypot(target.x - centre.x, target.y - centre.y)
    const facing =
      away > 1 ? Math.atan2(target.y - centre.y, target.x - centre.x) : placed.length * GOLDEN_ANGLE
    return this.search(target, facing, fits)
  }

  private search(target: Point, facing: number, fits: (x: number, y: number) => boolean): Point {
    if (fits(target.x, target.y)) return target
    for (let ring = 1; ring <= SEARCH_RINGS; ring++) {
      const radius = ring * SEARCH_STEP
      const samples = Math.max(12, Math.ceil((Math.PI * 2 * radius) / SEARCH_STEP))
      for (let k = 0; k < samples; k++) {
        // 0, +1, -1, +2, -2, ...: nearest the facing side first.
        const turn = (k % 2 === 1 ? (k + 1) / 2 : -k / 2) * ((Math.PI * 2) / samples)
        const x = target.x + Math.cos(facing + turn) * radius
        const y = target.y + Math.sin(facing + turn) * radius
        if (fits(x, y)) return { x, y }
      }
    }
    return target
  }

  /** Seat a bubble's new devices. Returns whether any may have been put
   *  on top of another. */
  private seat(b: Bubble, fresh: Device[]): boolean {
    let crowded = false
    this.wake(b)
    const origin = originFor(b.devices.length)
    const late = new Set(fresh)
    const seated = b.devices.filter((d) => !late.has(d))
    const waiting: Device[] = []
    for (const d of fresh) {
      const kept = this.keptNodes.get(d.id)
      this.keptNodes.delete(d.id)
      if (kept && kept.home === undefined && Math.hypot(kept.x, kept.y) < b.targetR) {
        // From a saved project: exactly where it was.
        put(d, kept.x, kept.y, 0)
        seated.push(d)
        crowded = true
        continue
      }
      // A device that was here before goes back to its place if nobody has
      // taken it. An offset kept for another bubble, or a position kept
      // while the device sat between bubbles, means nothing here.
      if (kept && kept.home === b.key) {
        const x = kept.x + origin.x
        const y = kept.y + origin.y
        if (Math.hypot(x, y) < b.targetR && this.roomAt(x, y, seated, null) >= T.deviceSpacing) {
          put(d, x, y, 0)
          seated.push(d)
          this.dirty = true
          continue
        }
      }
      waiting.push(d)
    }
    if (waiting.length === 0) return crowded
    this.dirty = true

    const slots = slotsFor(b.devices.length).points
    if (seated.length === 0) {
      // Nobody is seated yet: address order onto the slots, row by row,
      // but for the devices that belong at the rim.
      const seats = this.facingSeats(b, slots)
      b.devices.forEach((d, i) => put(d, slots[seats[i]].x, slots[seats[i]].y, 0))
      return crowded
    }

    // Each newcomer takes the free slot nearest the peers it talks to; when
    // none is free, the emptiest, and its neighbours make room.
    for (const d of waiting) {
      let wantX = origin.x
      let wantY = origin.y
      if (this.peerCentre(d, b)) {
        wantX = this.cx - b.x
        wantY = this.cy - b.y
      }
      if (this.freeSlot(slots, seated, null, wantX, wantY) < T.deviceSpacing) crowded = true
      put(d, this.cx, this.cy, 0)
      seated.push(d)
    }
    return crowded
  }

  /** The clear distance around a place among a bubble's devices, by where
   *  they belong; never more than a full spacing. */
  private roomAt(x: number, y: number, devices: Device[], skip: Device | null): number {
    let room = T.deviceSpacing
    for (const other of devices) {
      if (other === skip) continue
      const gap = Math.hypot(x - other.ax, y - other.ay)
      if (gap < room) room = gap
    }
    return room
  }

  /** The slot with the most room, and of those with enough the nearest to
   *  a wanted place: left in `cx`, `cy`. Returns the room it has. */
  private freeSlot(
    slots: readonly Point[],
    devices: Device[],
    skip: Device | null,
    wantX: number,
    wantY: number,
  ): number {
    let bestRoom = -1
    let bestAway = Infinity
    for (const slot of slots) {
      const room = this.roomAt(slot.x, slot.y, devices, skip)
      const away = (slot.x - wantX) ** 2 + (slot.y - wantY) ** 2
      if (room > bestRoom || (room === bestRoom && away < bestAway)) {
        this.cx = slot.x
        this.cy = slot.y
        bestRoom = room
        bestAway = away
      }
    }
    return bestRoom
  }

  /** A bubble has lost devices and will shrink. Those the smaller rim would
   *  push inward instead move to the nearest slot left free, so the bubble
   *  closes up in rows rather than in a huddle. */
  private closeRanks(b: Bubble, staying: Device[]): void {
    const limit = b.targetR - T.rimPad
    const slots = slotsFor(b.devices.length).points
    for (const d of staying) {
      if (Math.hypot(d.ax, d.ay + T.labelShift) <= limit + 1e-6) continue
      this.freeSlot(slots, staying, d, d.ax, d.ay)
      d.ax = this.cx
      d.ay = this.cy
      d.transit = true
    }
  }

  /**
   * Which slot each device of a newly seated bubble takes: its own in
   * address order, except that a device whose peers lie elsewhere than the
   * rest of its bubble's do trades places with whoever holds the slot
   * furthest out that way. An HMI among workstations ends up at the rim
   * facing the controllers it polls; a bubble whose devices all talk the
   * same way keeps its order.
   */
  private facingSeats(b: Bubble, slots: readonly Point[]): number[] {
    const count = b.devices.length
    const origin = originFor(count)
    const seatOf: number[] = []
    const holder: number[] = []
    const ux: number[] = []
    const uy: number[] = []
    let meanX = 0
    let meanY = 0
    for (let i = 0; i < count; i++) {
      seatOf.push(i)
      holder.push(i)
      ux.push(0)
      uy.push(0)
      if (!this.peerCentre(b.devices[i], b)) continue
      const dx = this.cx - b.x
      const dy = this.cy - b.y
      const distance = Math.hypot(dx, dy)
      if (distance < 1e-6) continue
      ux[i] = dx / distance
      uy[i] = dy / distance
      meanX += ux[i]
      meanY += uy[i]
    }
    meanX /= count
    meanY /= count

    const claimed = new Set<number>()
    for (let i = 0; i < count; i++) {
      if (ux[i] === 0 && uy[i] === 0) continue
      const ex = ux[i] - meanX
      const ey = uy[i] - meanY
      if (ex * ex + ey * ey < STANDS_OUT * STANDS_OUT) continue
      let best = -1
      let bestReach = -Infinity
      for (let slot = 0; slot < count; slot++) {
        if (claimed.has(slot)) continue
        const reach = (slots[slot].x - origin.x) * ex + (slots[slot].y - origin.y) * ey
        if (reach > bestReach) {
          best = slot
          bestReach = reach
        }
      }
      if (best < 0) break
      claimed.add(best)
      const other = holder[best]
      const mine = seatOf[i]
      seatOf[i] = best
      holder[best] = i
      seatOf[other] = mine
      holder[mine] = other
    }
    return seatOf
  }

  /** Put a new device between its bubbles, clear of every rim and of the
   *  others between bubbles (`unplaced` are those still to be put down).
   *  Returns whether it went back to a remembered place. */
  private placeJoint(j: Joint, unplaced: Set<Joint>): boolean {
    const kept = this.keptNodes.get(j.id)
    this.keptNodes.delete(j.id)
    // A position kept while the device sat inside a bubble is an offset,
    // and would land it in the middle of nowhere or inside a disc.
    if (kept && !kept.home && !this.bubbles.some((b) => this.inside(b, kept.x, kept.y))) {
      put(j, kept.x, kept.y, 0)
      this.frame(j)
      if (kept.home === null) this.dirty = true
      return true
    }

    const centre = this.middle(this.bubbles)
    let x = centre.x
    let y = centre.y
    let facing = Math.PI / 2
    if (j.ties.length === 1) {
      // A gateway to somewhere not on the canvas hangs off the far side of
      // its network, or below it when that network is the middle of things.
      const b = j.ties[0]
      const away = Math.hypot(b.x - centre.x, b.y - centre.y)
      if (away > 1) facing = Math.atan2(b.y - centre.y, b.x - centre.x)
      x = b.x + Math.cos(facing) * (b.targetR + T.legRest)
      y = b.y + Math.sin(facing) * (b.targetR + T.legRest)
    } else if (j.ties.length > 1) {
      // In the gap: for each bubble the point just off its rim that faces
      // the others, and the middle of those points.
      x = 0
      y = 0
      for (const b of j.ties) {
        let ox = 0
        let oy = 0
        for (const other of j.ties) {
          if (other === b) continue
          ox += other.x
          oy += other.y
        }
        ox = ox / (j.ties.length - 1) - b.x
        oy = oy / (j.ties.length - 1) - b.y
        const length = Math.hypot(ox, oy) || 1
        x += b.x + (ox / length) * (b.targetR + T.legRest)
        y += b.y + (oy / length) * (b.targetR + T.legRest)
      }
      x /= j.ties.length
      y /= j.ties.length
      facing = Math.atan2(y - centre.y, x - centre.x)
    }
    const fits = (px: number, py: number) => {
      for (const b of this.bubbles) {
        const min = b.targetR + T.jointClearance
        if ((px - b.x) ** 2 + (py - b.y) ** 2 < min * min) return false
        if (this.overLabel(b, b.targetR, px, py)) return false
      }
      for (const other of this.joints) {
        if (other === j || unplaced.has(other)) continue
        if ((px - other.x) ** 2 + (py - other.y) ** 2 < T.jointSpacing * T.jointSpacing) {
          return false
        }
      }
      return true
    }
    const spot = this.search({ x, y }, facing, fits)
    put(j, spot.x, spot.y, 1)
    this.dirty = true
    return false
  }

  private inside(b: Bubble, x: number, y: number): boolean {
    return (x - b.x) ** 2 + (y - b.y) ** 2 < b.targetR * b.targetR
  }

  /**
   * Whether a device between bubbles at this point would sit in the space
   * above a bubble's top where the bubble's label is, so that the two
   * labels ran into each other. The nearest point out of that space is
   * left in `cx`, `cy`. A folded bubble has no label there.
   */
  private overLabel(b: Bubble, r: number, x: number, y: number): boolean {
    if (b.folded) return false
    const dx = x - b.x
    const top = b.y - r
    const floor = top - T.labelRise
    if (Math.abs(dx) >= T.labelReach || y <= floor || y >= top) return false
    const side = T.labelReach - Math.abs(dx)
    if (side < y - floor) {
      this.cx = b.x + (dx < 0 ? -T.labelReach : T.labelReach)
      this.cy = y
    } else {
      this.cx = x
      this.cy = floor
    }
    return true
  }

  // ── Dragging ──────────────────────────────────────────────────────────

  /** Carry a bubble to a place on the canvas. Its devices come along and
   *  the others get out of the way. */
  dragBubble(key: string, x: number, y: number): void {
    const b = this.byKey.get(key)
    if (!b) return
    this.hold(b)
    b.x = b.ax = x
    b.y = b.ay = y
    b.moved = true
    this.stir()
  }

  /** Carry a device toward a place on the canvas and say where it ended
   *  up: one inside a bubble cannot leave it. */
  dragNode(id: number, x: number, y: number): Point | null {
    const d = this.devices.get(id)
    if (d) {
      const b = d.bubble
      this.hold(d)
      this.clampInside(b, x - b.x, y - b.y)
      d.x = d.ax = this.cx
      d.y = d.ay = this.cy
      d.moved = true
      // Rearranged by hand, the bubble has no earlier arrangement to go
      // back to.
      b.before = null
      this.wake(b)
      this.stir()
      return { x: b.x + d.x, y: b.y + d.y }
    }
    const j = this.jointsById.get(id)
    if (!j) return null
    this.hold(j)
    j.x = j.ax = x
    j.y = j.ay = y
    j.moved = true
    this.stir()
    return { x, y }
  }

  /** Let go: what was carried stays where it was dropped. */
  release(): void {
    const body = this.held
    if (!body) return
    this.held = null
    if ('legs' in body) this.frame(body as Joint)
    this.stir()
  }

  // ── Tuning ────────────────────────────────────────────────────────────

  /**
   * The numbers the layout runs by have changed; they were `before`. What
   * was worked out from the old ones is brought in line: every bubble eases
   * to the size it has now, and devices keep their places in the wider or
   * closer rows (a place is an offset from the middle of the bubble, in
   * slots, with the shift that leaves room for the labels). Everything else
   * is read at each step, so setting the layout going is enough: the
   * arrangement stays, and makes whatever room the new numbers ask for.
   */
  retune(before: Readonly<Tuning>): void {
    const scale = T.slotSpacing / before.slotSpacing
    const reseat = scale !== 1 || T.labelShift !== before.labelShift
    const across = (x: number) => x * scale
    const down = (y: number) => (y + before.labelShift) * scale - T.labelShift
    for (const b of this.bubbles) {
      b.targetR = b.folded ? T.foldedRadius : radiusFor(b.devices.length)
      if (reseat) {
        for (const d of b.devices) {
          d.ax = across(d.ax)
          d.ay = down(d.ay)
        }
        for (const place of b.before?.places.values() ?? []) {
          place.x = across(place.x)
          place.y = down(place.y)
        }
      }
      this.wake(b)
    }
    if (scale !== 1) {
      // A place kept for a device that is away is measured from the middle
      // of its bubble's rows, where the shift cancels out.
      for (const kept of this.keptNodes.values()) {
        if (typeof kept.home !== 'string') continue
        kept.x *= scale
        kept.y *= scale
      }
    }
    this.dirty = true
    this.stir()
  }

  /**
   * Warm everything up again: each bubble and each device between bubbles
   * is arranged by the forces that put it down when it was new, from where
   * it is now, and anchored where it comes to sit as it cools. For watching
   * how the numbers in force settle a layout.
   */
  shake(): void {
    for (const b of this.bubbles) {
      if (b !== this.held) b.heat = 1
      this.wake(b)
    }
    for (const j of this.joints) {
      if (j !== this.held) j.heat = 1
    }
    this.dirty = true
    this.stir()
  }

  private hold(body: Body): void {
    if (this.held === body) return
    this.release()
    this.held = body
    body.heat = 0
    body.vx = body.vy = 0
    this.dirty = true
  }

  private stir(): void {
    this.resting = false
    this.calm = 0
    this.restless = 0
  }

  private wake(b: Bubble): void {
    b.awake = true
    b.calm = 0
    b.stirred = true
  }

  // ── The simulation ────────────────────────────────────────────────────

  /** Run until nothing moves. For a layout that is shown already settled:
   *  the first one, and every one when motion is to be avoided. Returns the
   *  steps it took. */
  settle(maxSteps = T.maxSettleSteps): number {
    let steps = 0
    while (!this.resting && steps < maxSteps) {
      this.step()
      steps++
    }
    return steps
  }

  /** Advance a sixtieth of a second. Returns whether there is more to come. */
  step(): boolean {
    if (this.resting) return false
    let motion = 0
    let settling = false

    // By the numbers built in, a layout left alone is at rest within a few
    // seconds. With more spring in them (less damping, a harder pull home),
    // bodies pressed against each other can keep one another swinging for
    // good. So one that is still moving long after it was last disturbed
    // has the speed its bodies carry from step to step taken away, little
    // by little. What is left is a creep toward where each belongs, which
    // has no swing in it and always ends.
    if (this.restless > WEDGED_AFTER) {
      this.slow(Math.max(0, 1 - (this.restless - WEDGED_AFTER) / CALMED_OVER))
    }

    for (const b of this.bubbles) {
      if (b.r === b.targetR) continue
      const gap = b.targetR - b.r
      const next = Math.abs(gap) < 0.25 ? b.targetR : b.r + gap * T.radiusEase
      motion = Math.max(motion, Math.abs(next - b.r))
      // A rim closing in may catch the devices nearest to it.
      if (gap < 0) this.wake(b)
      b.r = next
      b.moved = true
      if (b.r !== b.targetR) settling = true
    }
    for (const j of this.joints) {
      // An anchored one keeps its place between its bubbles as they move.
      if (j.heat === 0 && j !== this.held) this.unframe(j)
    }

    this.arrangeBubbles()
    this.arrangeJoints()
    for (const b of this.bubbles) this.advance(b)
    for (const j of this.joints) this.advance(j)
    for (let pass = 0; pass < T.passes; pass++) this.separate(true)

    for (const b of this.bubbles) {
      motion = Math.max(motion, this.finish(b))
      if (b.heat > 0) settling = true
    }
    for (const j of this.joints) {
      const warm = j.heat > 0
      motion = Math.max(motion, this.finish(j))
      if (warm && j.heat === 0) this.frame(j)
      if (j.heat > 0) settling = true
    }
    for (const b of this.bubbles) {
      if (b.awake) motion = Math.max(motion, this.stepInside(b))
    }

    if (motion < T.restSpeed && !settling) this.calm++
    else this.calm = 0
    // A safety net: bodies wedged against each other can keep trading a
    // fraction of a pixel. Nobody can see that, so it must not keep the
    // loop running.
    this.restless++
    const wedged = this.restless > WEDGED_AFTER && motion < WEDGED_SPEED && !settling
    if (this.calm >= T.restSteps || wedged) {
      // While something is being carried the rest only waits: what it
      // pushed aside goes back when the way is clear.
      if (!this.held) this.commit()
      this.resting = true
    }
    return !this.resting
  }

  /** Leave every body this share of its speed. */
  private slow(keep: number): void {
    for (const b of this.bubbles) {
      b.vx *= keep
      b.vy *= keep
      if (!b.awake) continue
      for (const d of b.devices) {
        d.vx *= keep
        d.vy *= keep
      }
    }
    for (const j of this.joints) {
      j.vx *= keep
      j.vy *= keep
    }
  }

  /** Forces on new bubbles: toward the bubbles they relate to, until they
   *  are as close as they may come. */
  private arrangeBubbles(): void {
    for (const relation of this.relations) {
      const { a, b } = relation
      if (a.heat === 0 && b.heat === 0) continue
      const dx = b.x - a.x
      const dy = b.y - a.y
      const distance = Math.hypot(dx, dy) || 1
      const stretch = distance - a.r - b.r - (relation.joined ? T.legRest * 2 : T.bubbleGap)
      if (stretch <= 0) continue
      const pull = (T.relationPull * MAX_WEIGHT * relation.weight * stretch) / distance
      if (a.heat > 0 && a !== this.held) {
        const share = (pull * a.heat) / this.load(a)
        a.vx += dx * share
        a.vy += dy * share
      }
      if (b.heat > 0 && b !== this.held) {
        const share = (pull * b.heat) / this.load(b)
        b.vx -= dx * share
        b.vy -= dy * share
      }
    }
  }

  /** Forces on new devices between bubbles: each leg a spring to its
   *  resting distance from the rim it reaches. */
  private arrangeJoints(): void {
    for (const j of this.joints) {
      if (j.heat === 0 || j === this.held || j.ties.length === 0) continue
      const pull = (T.legPull * j.heat) / j.ties.length
      for (const b of j.ties) {
        const dx = b.x - j.x
        const dy = b.y - j.y
        const distance = Math.hypot(dx, dy) || 1
        const stretch = distance - (b.r + T.legRest)
        j.vx += (dx / distance) * stretch * pull
        j.vy += (dy / distance) * stretch * pull
      }
    }
  }

  /** Move a body by its speed, drawing an anchored one home first. */
  private advance(body: Body): void {
    body.px = body.x
    body.py = body.y
    if (body === this.held) return
    if (body.heat === 0) {
      body.vx += (body.ax - body.x) * T.anchorPull
      body.vy += (body.ay - body.y) * T.anchorPull
    }
    body.vx *= T.damping
    body.vy *= T.damping
    body.x += body.vx
    body.y += body.vy
  }

  /** After the pushing apart: a body's speed is how far it really got, and
   *  a warm one cools. Returns that distance. */
  private finish(body: Body): number {
    if (body === this.held) {
      body.vx = body.vy = 0
      return 0
    }
    body.vx = body.x - body.px
    body.vy = body.y - body.py
    const travelled = Math.max(Math.abs(body.vx), Math.abs(body.vy))
    if (travelled > 0) body.moved = true
    if (body.heat > 0) {
      body.heat *= T.heatDecay
      if (body.heat < T.heatMin) {
        body.heat = 0
        body.ax = body.x
        body.ay = body.y
      }
    }
    return travelled
  }

  /**
   * Push apart what overlaps: bubbles from bubbles, devices between bubbles
   * from every rim, from the labels on top of the rims and from each other.
   * With `apply` off it only measures. Returns the deepest overlap found.
   */
  private separate(apply: boolean): number {
    let worst = 0
    const bubbles = this.bubbles
    for (let i = 0; i < bubbles.length; i++) {
      const a = bubbles[i]
      for (let k = i + 1; k < bubbles.length; k++) {
        const b = bubbles[k]
        // Two with a device between them leave it room in the gap.
        const gap = this.joined.has(i * PAIR + k) ? T.legRest * 2 : T.bubbleGap
        const min = a.r + b.r + gap
        let dx = b.x - a.x
        let dy = b.y - a.y
        const d2 = dx * dx + dy * dy
        if (d2 >= min * min) continue
        let distance = Math.sqrt(d2)
        const overlap = min - distance
        if (overlap > worst) worst = overlap
        if (!apply) continue
        if (distance < 1e-6) {
          const angle = apartAngle(i, k)
          dx = Math.cos(angle)
          dy = Math.sin(angle)
          distance = 1
        }
        // What is carried does not give way; nor does what is anchored to
        // what is new. Otherwise the larger gives way less.
        let giveA = 1 / (a.r * a.r)
        let giveB = 1 / (b.r * b.r)
        if (a === this.held) giveA = 0
        else if (b === this.held) giveB = 0
        else if (a.heat === 0 && b.heat > 0) giveA = 0
        else if (b.heat === 0 && a.heat > 0) giveB = 0
        const push = overlap / (distance * (giveA + giveB))
        a.x -= dx * push * giveA
        a.y -= dy * push * giveA
        b.x += dx * push * giveB
        b.y += dy * push * giveB
        a.moved = b.moved = true
      }
    }

    const joints = this.joints
    for (let i = 0; i < joints.length; i++) {
      const j = joints[i]
      // One being carried passes over everything, and is put right when
      // it is dropped.
      if (j === this.held) continue
      for (const b of bubbles) {
        const min = b.r + T.jointClearance
        let dx = j.x - b.x
        let dy = j.y - b.y
        const d2 = dx * dx + dy * dy
        if (d2 < min * min) {
          let distance = Math.sqrt(d2)
          const overlap = min - distance
          if (overlap > worst) worst = overlap
          if (apply) {
            if (distance < 1e-6) {
              dx = Math.cos(apartAngle(i, 1))
              dy = Math.sin(apartAngle(i, 1))
              distance = 1
            }
            j.x += (dx / distance) * overlap
            j.y += (dy / distance) * overlap
            j.moved = true
          }
        }
        if (this.overLabel(b, b.r, j.x, j.y)) {
          const overlap = Math.abs(this.cx - j.x) + Math.abs(this.cy - j.y)
          if (overlap > worst) worst = overlap
          if (apply) {
            j.x = this.cx
            j.y = this.cy
            j.moved = true
          }
        }
      }
    }
    for (let i = 0; i < joints.length; i++) {
      const a = joints[i]
      for (let k = i + 1; k < joints.length; k++) {
        const b = joints[k]
        let dx = b.x - a.x
        let dy = b.y - a.y
        const d2 = dx * dx + dy * dy
        if (d2 >= T.jointSpacing * T.jointSpacing) continue
        let distance = Math.sqrt(d2)
        const overlap = T.jointSpacing - distance
        if (overlap > worst) worst = overlap
        if (!apply) continue
        if (distance < 1e-6) {
          dx = Math.cos(apartAngle(i, k))
          dy = Math.sin(apartAngle(i, k))
          distance = 1
        }
        const giveA = a === this.held ? 0 : b === this.held ? 1 : 0.5
        const push = overlap / distance
        a.x -= dx * push * giveA
        a.y -= dy * push * giveA
        b.x += dx * push * (1 - giveA)
        b.y += dy * push * (1 - giveA)
        a.moved = b.moved = true
      }
    }
    return worst
  }

  /** One step for the devices inside a bubble. Returns how far the fastest
   *  of them moved. */
  private stepInside(b: Bubble): number {
    for (const d of b.devices) this.advance(d)
    for (let pass = 0; pass < T.passes; pass++) this.spaceOut(b, true)
    let motion = 0
    for (const d of b.devices) {
      motion = Math.max(motion, this.finish(d))
      if (d.transit && Math.abs(d.x - d.ax) < SNAP && Math.abs(d.y - d.ay) < SNAP) {
        d.transit = false
      }
    }

    if (motion < T.restSpeed && b.r === b.targetR) b.calm++
    else b.calm = 0
    if (b.calm >= T.restSteps) b.awake = false
    return motion
  }

  /** The middle of the devices `d` talks to outside its bubble, left in
   *  `cx`, `cy`. False when there are none. */
  private peerCentre(d: Device, home: Bubble): boolean {
    let x = 0
    let y = 0
    let found = 0
    for (const id of d.peers) {
      const peer = this.devices.get(id)
      if (peer) {
        if (peer.bubble === home) continue
        x += peer.bubble.x + peer.x
        y += peer.bubble.y + peer.y
        found++
        continue
      }
      const joint = this.jointsById.get(id)
      if (joint) {
        x += joint.x
        y += joint.y
        found++
      }
    }
    if (found === 0) return false
    this.cx = x / found
    this.cy = y / found
    return true
  }

  /** The nearest point to an offset that a device may sit at, left in `cx`,
   *  `cy`. While a bubble grows its devices already have the room it is
   *  growing into. */
  private clampInside(b: Bubble, x: number, y: number): void {
    const limit = Math.max(0, Math.max(b.r, b.targetR) - T.rimPad)
    const dy = y + T.labelShift
    const distance = Math.hypot(x, dy)
    if (distance <= limit) {
      this.cx = x
      this.cy = y
      return
    }
    this.cx = (x / distance) * limit
    this.cy = (dy / distance) * limit - T.labelShift
  }

  /** Keep a bubble's devices apart and inside the rim. With `apply` off it
   *  only measures. Returns the deepest overlap found. */
  private spaceOut(b: Bubble, apply: boolean): number {
    let worst = 0
    const devices = b.devices
    const count = devices.length
    const min = T.deviceSpacing
    const pair = (i: number, k: number) => {
      const a = devices[i]
      const c = devices[k]
      if (a.transit || c.transit) return
      let dx = c.x - a.x
      let dy = c.y - a.y
      const d2 = dx * dx + dy * dy
      if (d2 >= min * min) return
      let distance = Math.sqrt(d2)
      const overlap = min - distance
      if (overlap > worst) worst = overlap
      if (!apply) return
      if (distance < 1e-6) {
        const angle = apartAngle(i, k)
        dx = Math.cos(angle)
        dy = Math.sin(angle)
        distance = 1
      }
      const giveA = a === this.held ? 0 : c === this.held ? 1 : 0.5
      const push = overlap / distance
      a.x -= dx * push * giveA
      a.y -= dy * push * giveA
      c.x += dx * push * (1 - giveA)
      c.y += dy * push * (1 - giveA)
      a.moved = c.moved = true
    }

    if (count <= SWEEP_FROM) {
      for (let i = 0; i < count; i++) {
        for (let k = i + 1; k < count; k++) pair(i, k)
      }
    } else {
      // Only devices close along x can be close at all.
      const order = this.order
      order.length = count
      for (let i = 0; i < count; i++) order[i] = i
      order.sort((i, k) => devices[i].x - devices[k].x || i - k)
      for (let m = 0; m < count; m++) {
        const i = order[m]
        const reach = devices[i].x + min
        for (let n = m + 1; n < count && devices[order[n]].x < reach; n++) {
          const k = order[n]
          if (i < k) pair(i, k)
          else pair(k, i)
        }
      }
    }

    for (const d of devices) {
      if (d === this.held) continue
      this.clampInside(b, d.x, d.y)
      const off = Math.hypot(d.x - this.cx, d.y - this.cy)
      if (off === 0) continue
      if (off > worst) worst = off
      if (apply) {
        d.x = this.cx
        d.y = this.cy
        d.moved = true
      }
    }
    return worst
  }

  /** Whether anything overlaps by more than a hair. */
  private strained(): boolean {
    if (this.separate(false) > SLOP) return true
    for (const b of this.bubbles) {
      if (b.stirred && this.spaceOut(b, false) > SLOP) return true
    }
    return false
  }

  /** The layout has come to rest: where things sit is where they belong. */
  private commit(): void {
    // The steps stop while a body drawn home is still a fraction of a pixel
    // short of its anchor. Put it there, so that being pushed aside and
    // coming back leaves it exactly where it was.
    // How near that is follows from the numbers in force: the softer the
    // pull home and the sooner the layout is told to rest, the further out
    // the steps stop.
    const reach = Math.max(SNAP, T.restSpeed / (T.anchorPull * T.damping))
    const home = (body: Body) => {
      if (body.x === body.ax && body.y === body.ay) return
      if (Math.abs(body.x - body.ax) > reach || Math.abs(body.y - body.ay) > reach) return
      body.x = body.ax
      body.y = body.ay
      body.moved = true
    }
    for (const b of this.bubbles) {
      home(b)
      if (b.stirred) for (const d of b.devices) home(d)
    }
    for (const j of this.joints) {
      this.unframe(j)
      home(j)
    }
    // A few more rounds of pushing apart then leave nothing overlapping by
    // more than a hair.
    for (let round = 0; round < 60; round++) {
      let worst = this.separate(true)
      for (const b of this.bubbles) {
        if (b.stirred) worst = Math.max(worst, this.spaceOut(b, true))
      }
      if (worst < SLOP / 10) break
    }

    const settle = (body: Body) => {
      if (body.ax !== body.x || body.ay !== body.y) this.dirty = true
      body.ax = body.px = body.x
      body.ay = body.py = body.y
      body.vx = body.vy = 0
    }
    for (const b of this.bubbles) {
      settle(b)
      if (!b.stirred) continue
      for (const d of b.devices) {
        settle(d)
        d.transit = false
      }
      b.stirred = false
      b.awake = false
    }
    for (const j of this.joints) {
      settle(j)
      this.frame(j)
    }
    if (this.dirty) {
      this.dirty = false
      this.revision++
    }
  }

  // ── A device's place between its bubbles ──────────────────────────────

  /**
   * Note a joint's anchor relative to its bubbles. Between two or more it
   * is measured along and across the line from its first bubble to the
   * middle of the others, in units of that line: the bubbles can part,
   * close up or swing around each other and it stays between them. With
   * one bubble it simply rides along.
   */
  private frame(j: Joint): void {
    j.spanned = false
    if (j.ties.length === 0) return
    const first = j.ties[0]
    this.others(j)
    const ex = this.cx - first.x
    const ey = this.cy - first.y
    j.framed = [j.ax, j.ay, first.x, first.y, ex, ey]
    j.fu = j.ax - first.x
    j.fv = j.ay - first.y
    const length2 = ex * ex + ey * ey
    // One bubble, or bubbles on top of each other, give no line to measure
    // along.
    if (j.ties.length === 1 || length2 < 1) return
    const dx = j.fu
    const dy = j.fv
    j.fu = (dx * ex + dy * ey) / length2
    j.fv = (dy * ex - dx * ey) / length2
    j.spanned = true
  }

  /** Work the anchor back out from where the bubbles are now. */
  private unframe(j: Joint): void {
    if (j.ties.length === 0) return
    const first = j.ties[0]
    this.others(j)
    const ex = this.cx - first.x
    const ey = this.cy - first.y
    const [ax, ay, x, y, fx, fy] = j.framed
    if (first.x === x && first.y === y && ex === fx && ey === fy) {
      j.ax = ax
      j.ay = ay
    } else if (j.spanned) {
      j.ax = first.x + j.fu * ex - j.fv * ey
      j.ay = first.y + j.fu * ey + j.fv * ex
    } else {
      j.ax = first.x + j.fu
      j.ay = first.y + j.fv
    }
  }

  /** The middle of a joint's bubbles other than the first, left in `cx`,
   *  `cy`; with only the one bubble, that bubble. */
  private others(j: Joint): void {
    if (j.ties.length < 2) {
      this.cx = j.ties[0].x
      this.cy = j.ties[0].y
      return
    }
    let x = 0
    let y = 0
    for (let i = 1; i < j.ties.length; i++) {
      x += j.ties[i].x
      y += j.ties[i].y
    }
    this.cx = x / (j.ties.length - 1)
    this.cy = y / (j.ties.length - 1)
  }
}
