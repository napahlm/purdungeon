import { describe, expect, it } from 'vitest'
import type { NetworkInfo } from '@/types/network'
import { bubbleLabel, bubbleNetwork } from './membership'

function network(cidr: string, over: Partial<NetworkInfo> = {}): NetworkInfo {
  return { cidr, also: [], name: null, color: null, origin: 'inferred', devices: 1, ...over }
}

const NETWORKS = new Map(
  [
    network('10.0.1.0/24', { name: 'Control', color: 'green', also: ['fd00:1::/64'] }),
    network('10.0.2.0/24'),
    network('10.0.3.0/24', { name: 'Lab', color: 'deep-blue' }),
    network('10.0.4.0/24', { color: 'pink' }),
  ].map((n) => [n.cidr, n]),
)

describe('what a bubble is called and the colour it is drawn in', () => {
  it('calls a network by its name and range, in the colour it was given', () => {
    expect(bubbleLabel('net:10.0.1.0/24', NETWORKS, null)).toEqual({
      title: 'Control · 10.0.1.0/24',
      also: ['fd00:1::/64'],
      color: 'green',
    })
    // By its range alone while it has no name, coloured or not.
    expect(bubbleLabel('net:10.0.2.0/24', NETWORKS, null)).toEqual({
      title: '10.0.2.0/24',
      also: [],
      color: null,
    })
    expect(bubbleLabel('net:10.0.4.0/24', NETWORKS, null)).toMatchObject({
      title: '10.0.4.0/24',
      color: 'pink',
    })
    // A network nothing is known of yet.
    expect(bubbleLabel('net:10.9.9.0/24', NETWORKS, null)).toEqual({
      title: '10.9.9.0/24',
      also: [],
      color: null,
    })
  })

  it('draws a colour this build does not know as the neutral', () => {
    expect(bubbleLabel('net:10.0.3.0/24', NETWORKS, null)).toMatchObject({
      title: 'Lab · 10.0.3.0/24',
      color: null,
    })
  })

  it('keeps the outside and the devices without an address as they are', () => {
    expect(bubbleLabel('external', NETWORKS, 'folded')).toEqual({
      title: 'Outside',
      also: [],
      color: null,
    })
    expect(bubbleLabel('external', NETWORKS, 'open')).toMatchObject({ title: 'External' })
    expect(bubbleLabel('no-address', NETWORKS, null)).toEqual({
      title: 'No address',
      also: [],
      color: null,
    })
  })

  it('knows which bubbles are networks, by the range they are named under', () => {
    expect(bubbleNetwork('net:10.0.1.0/24')).toBe('10.0.1.0/24')
    expect(bubbleNetwork('net:fd00:1::/64')).toBe('fd00:1::/64')
    expect(bubbleNetwork('external')).toBeNull()
    expect(bubbleNetwork('no-address')).toBeNull()
  })
})
