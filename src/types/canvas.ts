import type { Host, Connection } from './network'
import type { ProtoFamily } from '@/canvas/palette'
import type { Leg } from '@/canvas/bubbles/layout'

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
  x: number
  y: number
  r: number
}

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
  color: string
  /** Devices in view in a bubble; null for a band, which says so on the
   *  canvas, and for a bubble that is switched off. */
  count: number | null
}

/** What a step of the bubble layout moved, for the canvas to redraw. */
export interface LayoutChanges {
  /** Whether the layout is still in motion. */
  moving: boolean
  nodes: CanvasNode[]
  bubbles: CanvasBubble[]
}
