import type { Host, Connection } from './network'
import type { ProtoFamily } from '@/canvas/palette'

export interface CanvasNode {
  host: Host
  x: number
  y: number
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
 * single straight link. The canvas draws links, not individual edges; the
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
}

/**
 * A populated horizontal band in the laid-out view. It carries everything the
 * canvas needs to draw it, so the canvas never asks which view is active.
 */
export interface BandLayout {
  key: string
  label: string
  /** Set the label in capitals, as a zone heading. Off for a label holding an
   *  address or a name someone typed, which must read exactly as written. */
  uppercase: boolean
  /** Colour of the band's wash, accent bar and label. */
  color: string
  /** The IT/OT boundary runs along this band's top edge. */
  boundaryAbove: boolean
  y: number
  height: number
  index: number
}
