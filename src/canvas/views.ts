import type { Host, NetworkInfo, ViewMode } from '@/types/network'
import { effectiveLevel, effectiveRole } from '@/types/network'
import type { BandLayout } from '@/types/canvas'
import { BANDS, bandKeyForHost, isCrossZone, levelColor, levelColorFor } from '@/canvas/palette'
import { UI } from '@/ui/tokens'
import { compareAddresses } from '@/utils/search'

/** How a band looks, before it is given its place in the stack. */
export type BandStyle = Pick<BandLayout, 'key' | 'label' | 'uppercase' | 'color' | 'boundaryAbove'>

/**
 * One way of reading the same devices: which band each falls into, what
 * colour it is drawn in, and which conversations stand out. The store lays
 * the graph out through this, so nothing downstream asks which view is active.
 */
export interface Grouping {
  /** Which band a host belongs in; null means it isn't drawn (broadcast noise). */
  bandKey(host: Host): string | null
  nodeColor(host: Host): string
  /** Whether a conversation between the two hosts crosses a zone boundary. */
  crossZone(a: Host, b: Host): boolean
  /** The occupied bands, top to bottom. */
  bands(occupied: ReadonlySet<string>): BandStyle[]
}

/** Devices by Purdue level, coloured by level, with the IT/OT boundary drawn. */
const purdueGrouping: Grouping = {
  bandKey: bandKeyForHost,
  nodeColor: levelColor,
  crossZone: (a, b) => isCrossZone(effectiveLevel(a), effectiveLevel(b)),
  bands(occupied) {
    const populated = BANDS.filter((band) => occupied.has(band.key))
    return populated.map((band, i) => {
      // The control/IT boundary (levels 2 and 3) is the line a consultant
      // draws first: it sits on top of the highest control band, when there
      // is an IT band above it.
      const above = i > 0 ? populated[i - 1].level : null
      return {
        key: band.key,
        label: band.label,
        uppercase: true,
        color: levelColorFor(band.level),
        boundaryAbove: band.level !== null && band.level <= 2 && above !== null && above >= 3,
      }
    })
  },
}

const EXTERNAL_BAND = 'external'
const NO_ADDRESS_BAND = 'no-address'
const NETWORK_BAND_PREFIX = 'net:'

/** Networks in address order, IPv4 before IPv6; of two that start at the same
 *  address, the wider one first. */
function compareNetworks(a: string, b: string): number {
  const [addressA, prefixA = ''] = a.split('/')
  const [addressB, prefixB = ''] = b.split('/')
  return compareAddresses(addressA, addressB) || Number(prefixA) - Number(prefixB)
}

/**
 * Devices by the network they sit in. No Purdue mapping is shown here, so
 * every device and band takes the one neutral colour and nothing is cross-zone.
 */
function networkGrouping(networks: NetworkInfo[]): Grouping {
  const names = new Map(networks.map((network) => [network.cidr, network.name]))
  const band = (key: string, label: string): BandStyle => ({
    key,
    label,
    uppercase: false,
    color: UI.textSecondary,
    boundaryAbove: false,
  })
  return {
    bandKey(host) {
      if (effectiveRole(host) === 'broadcast') return null
      if (host.is_external) return EXTERNAL_BAND
      if (host.ip_address === null || !host.network) return NO_ADDRESS_BAND
      return NETWORK_BAND_PREFIX + host.network
    },
    nodeColor: () => UI.textSecondary,
    crossZone: () => false,
    bands(occupied) {
      const cidrs = [...occupied]
        .filter((key) => key.startsWith(NETWORK_BAND_PREFIX))
        .map((key) => key.slice(NETWORK_BAND_PREFIX.length))
        .sort(compareNetworks)
      const styles: BandStyle[] = []
      if (occupied.has(EXTERNAL_BAND)) styles.push(band(EXTERNAL_BAND, 'External'))
      for (const cidr of cidrs) {
        const name = names.get(cidr)
        styles.push(band(NETWORK_BAND_PREFIX + cidr, name ? `${name} · ${cidr}` : cidr))
      }
      if (occupied.has(NO_ADDRESS_BAND)) styles.push(band(NO_ADDRESS_BAND, 'No address'))
      return styles
    },
  }
}

/** The grouping a view applies. The network view needs the session's
 *  networks for the names it puts on their bands. */
export function groupingFor(mode: ViewMode, networks: NetworkInfo[]): Grouping {
  return mode === 'purdue' ? purdueGrouping : networkGrouping(networks)
}
