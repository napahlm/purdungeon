import type { Host, ViewMode } from '@/types/network'
import { effectiveLevel } from '@/types/network'
import type { BandLayout } from '@/types/canvas'
import { BANDS, bandKeyForHost, isCrossZone, levelColor, levelColorFor } from '@/canvas/palette'
import { homeBubble } from '@/canvas/bubbles/membership'
import { UI } from '@/ui/tokens'

/** How a band looks, before it is given its place in the stack. */
export type BandStyle = Pick<BandLayout, 'key' | 'label' | 'color' | 'boundaryAbove'>

/**
 * One way of reading the same devices: which group each falls into (a band
 * of the Purdue view, a bubble of the network view), what colour it is
 * drawn in, and which conversations stand out. The store builds the graph
 * through this, so nothing downstream of it asks which view is active.
 */
export interface Grouping {
  /** The band or bubble a host belongs in; null means it isn't drawn
   *  (broadcast noise). */
  bandKey(host: Host): string | null
  nodeColor(host: Host): string
  /** Whether a conversation between the two hosts crosses a zone boundary. */
  crossZone(a: Host, b: Host): boolean
}

/** Devices by Purdue level, coloured by level, with the IT/OT boundary drawn. */
const purdueGrouping: Grouping = {
  bandKey: bandKeyForHost,
  nodeColor: levelColor,
  crossZone: (a, b) => isCrossZone(effectiveLevel(a), effectiveLevel(b)),
}

/**
 * Devices by the network they sit in. No Purdue mapping is shown here, so
 * every device takes the one neutral colour and nothing is cross-zone.
 */
const networkGrouping: Grouping = {
  bandKey: homeBubble,
  nodeColor: () => UI.textSecondary,
  crossZone: () => false,
}

export function groupingFor(mode: ViewMode): Grouping {
  return mode === 'purdue' ? purdueGrouping : networkGrouping
}

/** The occupied bands of the Purdue view, top to bottom. */
export function purdueBands(occupied: ReadonlySet<string>): BandStyle[] {
  const populated = BANDS.filter((band) => occupied.has(band.key))
  return populated.map((band, i) => {
    // The control/IT boundary (levels 2 and 3) is the line a consultant
    // draws first: it sits on top of the highest control band, when there
    // is an IT band above it.
    const above = i > 0 ? populated[i - 1].level : null
    return {
      key: band.key,
      label: band.label,
      color: levelColorFor(band.level),
      boundaryAbove: band.level !== null && band.level <= 2 && above !== null && above >= 3,
    }
  })
}
