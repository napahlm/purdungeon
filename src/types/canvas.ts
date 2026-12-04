import type { Host, Connection } from './network'
import type { ProtoFamily } from '@/canvas/palette'
import type { Leg } from '@/canvas/bubbles/layout'
import type { Swatch } from '@/ui/swatches'

export interface CanvasNode {
  host: Host
  x: number
  y: number
  /** The group the device belongs to: its band in the Purdue view, its
   *  bubble in the network view. */
  bandKey: string
  color: string
  /** First label line: the address, else the name, else the MAC. */
  label: string
  /** Second line: the name when the first line is an address, else the role. */
  sublabel: string | null
  shape: 'circle' | 'square' | 'diamond'
  dashed: boolean
  /** Known from scans, tables or inventories only: no capture has seen it
   *  talk. Drawn as an outline that fills in once one does. */
  hollow: boolean
  /** Greyed out: by the user, or because every file that knows it is. */
  dimmed: boolean
  /** In the network view, the bubbles a device that sits between networks
   *  is tied to (a router, a firewall, a gateway); its own first. Null for
   *  a device inside its one bubble, and always in the Purdue view. */
  ties: Leg[] | null
}

export interface CanvasEdge {
  connection: Connection
  source: CanvasNode
  target: CanvasNode
  color: string
  family: ProtoFamily
  crossZone: boolean
}

/**
 * All conversations between one unordered pair of hosts, collapsed into a
 * single link. The canvas draws links, not individual edges; the
 * underlying `edges` drive the conversations list and finding highlights.
 */
export interface CanvasLink {
  key: string // pairKey(source.host.id, target.host.id)
  source: CanvasNode
  target: CanvasNode
  edges: CanvasEdge[]
  color: string
  width: number
  crossZone: boolean
  dominantFamily: ProtoFamily
  conversationCount: number
  /** Greyed out: every conversation in it is, or one of its two devices. */
  dimmed: boolean
}

/**
 * A conversation between a device on the canvas and an address outside the
 * site, while the outside is folded into one node.
 */
export interface OutsideEdge {
  connection: Connection
  /** The device inside the site that took part. */
  inside: CanvasNode
  /** The address outside it, which is not drawn. */
  outside: Host
  /** The device the line to the Outside node starts at: the way out the
   *  address was seen through when that is known, else the inside device. */
  carrier: CanvasNode
  family: ProtoFamily
}

/**
 * Everything that went between the site and the outside through one device:
 * one line from it to the Outside node, however many addresses and
 * conversations it stands for.
 */
export interface OutsideLink {
  key: string // outsideKey(carrier.host.id)
  carrier: CanvasNode
  edges: OutsideEdge[]
  color: string
  width: number
  /** Never: the network view, where the outside is folded, maps no levels. */
  crossZone: false
  dominantFamily: ProtoFamily
  conversationCount: number
  /** Greyed out: the carrier is, or every conversation in it. */
  dimmed: boolean
}

/** What it takes to draw a line that stands for conversations, whichever
 *  kind it is. */
export type DrawnLink = Pick<
  CanvasLink,
  'key' | 'color' | 'width' | 'crossZone' | 'conversationCount'
>

/**
 * Two devices that are neighbours on a route a scan traced. Drawn apart from
 * links, in a style of its own: it says how the network is laid out, not
 * that the two ever talked.
 */
export interface CanvasRoute {
  key: string // pairKey(source.host.id, target.host.id)
  source: CanvasNode
  target: CanvasNode
  /** How many traced routes run over it. */
  routes: number
  /** Hops between the two that did not answer. */
  silentHops: number
  /** Greyed out: every file that traced it is, or a device at either end. */
  dimmed: boolean
}

/**
 * A populated horizontal band in the laid-out Purdue view. It carries
 * everything the canvas needs to draw it.
 */
export interface BandLayout {
  key: string
  /** A zone heading, which the canvas sets in spaced capitals. */
  label: string
  /** Colour of the band's wash, accent bar and label. */
  color: string
  /** The IT/OT boundary runs along this band's top edge. */
  boundaryAbove: boolean
  y: number
  height: number
  index: number
}

/**
 * A bubble of the network view: one network, the hosts outside the site, or
 * the devices without an address. Where it is and how large is the
 * layout's to decide; the canvas reads it from here.
 */
export interface CanvasBubble {
  /** `net:<cidr>`, `external` or `no-address`: what its position is saved under. */
  key: string
  /** The network's name and range, as written. */
  title: string
  /** Other ranges on the same link (a dual-stack network's IPv6 prefix),
   *  said more quietly beside the title. */
  also: string[]
  /** The range of the network it stands for, which is what can be named and
   *  coloured; null for the outside and for the devices without an address. */
  network: string | null
  /** The colour the user gave it; null for the usual neutral. */
  color: Swatch
  /** Whether it is drawn as one node standing for everything in it
   *  (`folded`) or as a disc of devices that could be (`open`). Only the
   *  outside can be either; null for a network, which is always a disc. */
  fold: Fold | null
  x: number
  y: number
  r: number
}

export type Fold = 'folded' | 'open'

/** The line from a device between networks to the rim of one of them. */
export interface CanvasLeg {
  key: string
  node: CanvasNode
  bubble: CanvasBubble
  /** Solid for a network the device has an address in, dashed for one it
   *  only forwards to. */
  kind: Leg['kind']
}

/** One line of the legend: a band or a bubble that can be hidden. */
export interface LegendGroup {
  key: string
  label: string
  /** Other ranges of a network, for the line's tooltip. */
  also: string[]
  color: string
  /** For a network, its range: the line offers to name and colour it. Null
   *  for anything else, which keeps its name and the neutral. */
  network: string | null
  /** The colour the user gave a network's bubble, which its dot takes in
   *  place of `color`; null for the neutral. */
  swatch: Swatch
  /** Devices in view in a bubble; null for a band, which says so on the
   *  canvas, and for a bubble that is switched off. */
  count: number | null
  /** For the outside, whether it is folded into one node or open as a
   *  bubble: the line carries the switch between the two. Null otherwise. */
  fold: Fold | null
}

/** What a step of the bubble layout moved, for the canvas to redraw. */
export interface LayoutChanges {
  /** Whether the layout is still in motion. */
  moving: boolean
  nodes: CanvasNode[]
  bubbles: CanvasBubble[]
}
