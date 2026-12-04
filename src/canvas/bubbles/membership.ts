import type { Host, NetworkInfo } from '@/types/network'
import { effectiveRole } from '@/types/network'
import type { Fold } from '@/types/canvas'
import { compareAddresses } from '@/utils/search'
import { swatchOf, type Swatch } from '@/ui/swatches'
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
 *  noise). A device does not need an address to have a network: a router
 *  known only by its MAC sits on the link it was seen forwarding on. */
export function homeBubble(host: Host): string | null {
  if (effectiveRole(host) === 'broadcast') return null
  if (host.is_external) return EXTERNAL_BUBBLE
  if (!host.network) return NO_ADDRESS_BUBBLE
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

/** Whether the outside is one node or a bubble of every address; null for
 *  any other bubble, which is always a disc of its devices. */
export function foldOf(key: string, collapsed: boolean): Fold | null {
  if (key !== EXTERNAL_BUBBLE) return null
  return collapsed ? 'folded' : 'open'
}

/**
 * What a bubble is called and the colour it is drawn in: a network by its
 * name and range, or by its range alone while it has no name, with the
 * other ranges on the same link to say more quietly beside it, in the
 * colour the user gave it. The outside goes by what it is drawn as, and
 * like the devices without an address it is always the neutral.
 */
export function bubbleLabel(
  key: string,
  networks: ReadonlyMap<string, NetworkInfo>,
  fold: Fold | null,
): { title: string; also: string[]; color: Swatch } {
  if (key === EXTERNAL_BUBBLE) {
    return { title: fold === 'folded' ? 'Outside' : 'External', also: [], color: null }
  }
  if (key === NO_ADDRESS_BUBBLE) return { title: 'No address', also: [], color: null }
  const cidr = key.slice(NETWORK_PREFIX.length)
  const network = networks.get(cidr)
  return {
    title: network?.name ? `${network.name} · ${cidr}` : cidr,
    also: network?.also ?? [],
    color: swatchOf(network?.color),
  }
}

/**
 * The range of the network a bubble stands for: the one its name and colour
 * are kept under. Null for the outside and for the devices without an
 * address, which are no network and can be given neither.
 */
export function bubbleNetwork(key: string): string | null {
  return key.startsWith(NETWORK_PREFIX) ? key.slice(NETWORK_PREFIX.length) : null
}

/**
 * Where the line to the Outside node starts for a conversation between a
 * device inside the site and an address outside it: at the device the
 * address was reached through, when that is known and on the canvas: a
 * network whose router is known shows one line out, not one per device.
 * Otherwise at the inside device itself, which is all the capture can say.
 */
export function carrierOf<T>(outside: Host, inside: T, drawn: ReadonlyMap<number, T>): T {
  return (outside.via === null ? undefined : drawn.get(outside.via)) ?? inside
}
