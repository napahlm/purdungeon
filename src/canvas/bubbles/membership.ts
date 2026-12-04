import type { Host } from '@/types/network'
import { effectiveRole } from '@/types/network'
import { compareAddresses } from '@/utils/search'
import type { Leg } from './layout'

/**
 * Which bubble a device belongs to in the network view, and which devices
 * sit between bubbles instead. The keys are the ones bubble positions are
 * saved under.
 */

export const EXTERNAL_BUBBLE = 'external'
export const NO_ADDRESS_BUBBLE = 'no-address'
const NETWORK_PREFIX = 'net:'

/** The bubble of a network a host names, where `external` stands for
 *  everything outside the site. */
function bubbleOf(network: string): string {
  return network === EXTERNAL_BUBBLE ? EXTERNAL_BUBBLE : NETWORK_PREFIX + network
}

/** The bubble a device belongs to; null means it isn't drawn (broadcast
 *  noise). */
export function homeBubble(host: Host): string | null {
  if (effectiveRole(host) === 'broadcast') return null
  if (host.is_external) return EXTERNAL_BUBBLE
  if (host.ip_address === null || !host.network) return NO_ADDRESS_BUBBLE
  return NETWORK_PREFIX + host.network
}

/**
 * The bubbles a device is tied to when it sits between networks: a router,
 * a firewall, a gateway. Its own network first, then the others it has an
 * address in, then those it only forwards to. Null for a device that sits
 * inside its one bubble.
 */
export function hostLegs(host: Host, home: string): Leg[] | null {
  if (host.networks.length <= 1 && host.gateway_to.length === 0) return null
  const legs: Leg[] = [{ bubble: home, kind: 'member' }]
  const add = (bubble: string, kind: Leg['kind']) => {
    if (!legs.some((leg) => leg.bubble === bubble)) legs.push({ bubble, kind })
  }
  for (const network of host.networks) add(bubbleOf(network), 'member')
  for (const network of host.gateway_to) add(bubbleOf(network), 'gateway')
  return legs
}

/** External first, then networks in address order (IPv4 before IPv6; of
 *  two that start at the same address, the wider first), then the devices
 *  without an address. */
export function compareBubbles(a: string, b: string): number {
  const rank = (key: string) => (key === EXTERNAL_BUBBLE ? 0 : key === NO_ADDRESS_BUBBLE ? 2 : 1)
  if (rank(a) !== rank(b)) return rank(a) - rank(b)
  if (rank(a) !== 1) return 0
  const [addressA, prefixA = ''] = a.slice(NETWORK_PREFIX.length).split('/')
  const [addressB, prefixB = ''] = b.slice(NETWORK_PREFIX.length).split('/')
  return compareAddresses(addressA, addressB) || Number(prefixA) - Number(prefixB)
}

/** What a bubble is called: a network by its name and range, or by its
 *  range alone while it has no name. */
export function bubbleTitle(key: string, names: ReadonlyMap<string, string | null>): string {
  if (key === EXTERNAL_BUBBLE) return 'External'
  if (key === NO_ADDRESS_BUBBLE) return 'No address'
  const cidr = key.slice(NETWORK_PREFIX.length)
  const name = names.get(cidr)
  return name ? `${name} · ${cidr}` : cidr
}
