import type { CanvasNode, BandLayout } from '@/types/canvas'
import { purdueBands } from '@/canvas/views'
import { compareAddresses } from '@/utils/search'

/**
 * The Purdue view's layout: devices in horizontal bands, one per level,
 * the process at the bottom and enterprise at the top.
 */

const BAND_HEIGHT = 200
/** How close to its band's edge a node may sit. */
const BAND_PAD = 28
const NODE_SPACING = 120
const BARYCENTER_SWEEPS = 4

/** A node's saved spot: host id, x, y. */
export type SavedPosition = [number, number, number]

/** The bands the nodes occupy, stacked top to bottom. */
export function stackBands(nodes: CanvasNode[]): BandLayout[] {
  const occupied = new Set(nodes.map((n) => n.bandKey))
  return purdueBands(occupied).map((band, index) => ({
    ...band,
    y: index * BAND_HEIGHT,
    height: BAND_HEIGHT,
    index,
  }))
}

function respace(band: CanvasNode[], layout: BandLayout): void {
  const n = band.length
  for (let i = 0; i < n; i++) {
    band[i].x = (i - (n - 1) / 2) * NODE_SPACING
    band[i].y = layout.y + layout.height / 2
  }
}

/**
 * Static banded layout. Within a band, a few barycenter sweeps pull
 * connected nodes toward their peers in other bands, then nodes are spaced
 * evenly - deterministic and overlap-free.
 */
export function layoutBands(nodes: CanvasNode[], adjacency: Map<number, number[]>): BandLayout[] {
  const byBand = new Map<string, CanvasNode[]>()
  for (const node of nodes) {
    let arr = byBand.get(node.bandKey)
    if (!arr) {
      arr = []
      byBand.set(node.bandKey, arr)
    }
    arr.push(node)
  }

  const layouts = stackBands(nodes)

  const nodeById = new Map<number, CanvasNode>()
  for (const node of nodes) nodeById.set(node.host.id, node)

  // Initial order: by IP, spaced around x = 0
  for (const layout of layouts) {
    const band = byBand.get(layout.key)!
    band.sort((a, b) => compareAddresses(a.host.ip_address ?? '', b.host.ip_address ?? ''))
    respace(band, layout)
  }

  // Barycenter sweeps: pull nodes under their neighbors, keep even spacing
  for (let sweep = 0; sweep < BARYCENTER_SWEEPS; sweep++) {
    for (const layout of layouts) {
      const band = byBand.get(layout.key)!
      const desired = new Map<number, number>()
      for (const node of band) {
        const peers = adjacency.get(node.host.id) ?? []
        const xs = peers
          .map((id) => nodeById.get(id))
          .filter((n): n is CanvasNode => !!n && n.bandKey !== node.bandKey)
          .map((n) => n.x)
        desired.set(
          node.host.id,
          xs.length > 0 ? xs.reduce((a, b) => a + b, 0) / xs.length : node.x,
        )
      }
      band.sort((a, b) => desired.get(a.host.id)! - desired.get(b.host.id)!)
      respace(band, layout)
    }
  }

  return layouts
}

/** Drop each node onto its band's centre line, keeping its x. */
export function centreInBands(nodes: CanvasNode[], layouts: BandLayout[]): void {
  const byKey = new Map(layouts.map((l) => [l.key, l]))
  for (const node of nodes) {
    const layout = byKey.get(node.bandKey)
    if (layout) node.y = layout.y + layout.height / 2
  }
}

/** The height nearest to `y` at which a node may sit in a band. */
export function clampToBand(band: BandLayout, y: number): number {
  return Math.max(band.y + BAND_PAD, Math.min(band.y + band.height - BAND_PAD, y))
}

/**
 * Move laid-out nodes to the spots the user arranged; a node without one
 * keeps its computed spot. A saved height only counts inside the node's
 * band: bands restack when a level appears, and a height saved before that
 * would strand the node in a neighbouring band.
 */
export function applySavedPositions(
  nodes: CanvasNode[],
  positions: SavedPosition[],
  layouts: BandLayout[],
): void {
  const saved = new Map(positions.map(([id, x, y]) => [id, { x, y }]))
  const byKey = new Map(layouts.map((l) => [l.key, l]))
  for (const node of nodes) {
    const spot = saved.get(node.host.id)
    if (!spot) continue
    node.x = spot.x
    const band = byKey.get(node.bandKey)
    if (band && spot.y === clampToBand(band, spot.y)) node.y = spot.y
  }
}

/**
 * Nudge `node` right along its band until it is clear of the `others`
 * sharing that band, so it never lands on top of one and hides it.
 */
export function clearInBand(node: CanvasNode, others: Iterable<CanvasNode>): void {
  const taken: number[] = []
  for (const other of others) {
    if (other !== node && other.bandKey === node.bandKey) taken.push(other.x)
  }
  while (taken.some((t) => Math.abs(t - node.x) < NODE_SPACING * 0.75)) node.x += NODE_SPACING
}

/**
 * Where a node that just appeared goes: under the neighbours it talks to
 * in other bands if any are placed, else to the right of its band, nudged
 * right until it is clear of the nodes already there. Nothing else moves.
 */
export function placeNewNode(
  node: CanvasNode,
  placed: CanvasNode[],
  peers: CanvasNode[],
  band: BandLayout,
): void {
  const inBand = placed.filter((n) => n.bandKey === node.bandKey)
  const elsewhere = peers.filter((p) => p.bandKey !== node.bandKey)
  if (elsewhere.length > 0) {
    node.x = elsewhere.reduce((sum, p) => sum + p.x, 0) / elsewhere.length
  } else if (inBand.length > 0) {
    node.x = Math.max(...inBand.map((n) => n.x)) + NODE_SPACING
  } else {
    node.x = 0
  }
  clearInBand(node, inBand)
  node.y = band.y + band.height / 2
}
