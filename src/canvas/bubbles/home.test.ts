import { describe, expect, it } from 'vitest'
import type { Host } from '@/types/network'
import { homeBubble, hostLegs } from './membership'

function host(extra: Partial<Host>): Host {
  return {
    id: 1,
    mac_address: '02:00:5e:10:00:01',
    ip_address: null,
    hostname: null,
    vendor: null,
    role: 'network-gear',
    role_confidence: 0.7,
    role_evidence: null,
    purdue_level: 3,
    role_override: null,
    level_override: null,
    protocols: '',
    link_protocols: '',
    is_external: false,
    first_seen: 0,
    last_seen: 0,
    services: '',
    observed: true,
    addresses: [],
    network: null,
    networks: [],
    gateway_to: [],
    via: null,
    mark: null,
    display: 'shown',
    open_ports: 0,
    open_ports_display: 'shown',
    findings_critical: 0,
    findings_high: 0,
    findings_display: 'shown',
    ...extra,
  }
}

describe('where a device without an address belongs', () => {
  it('sits in its network when it has one: a router known only by its MAC', () => {
    const router = host({
      network: '10.10.10.0/24',
      networks: ['10.10.10.0/24'],
      gateway_to: ['external'],
    })
    const home = homeBubble(router)
    expect(home).toBe('net:10.10.10.0/24')
    // It is the way out of that network, drawn between it and the outside.
    expect(hostLegs(router, home!)).toEqual([
      { bubble: 'net:10.10.10.0/24', kind: 'member' },
      { bubble: 'external', kind: 'gateway' },
    ])
  })

  it('sits with the other devices without an address when nothing says where it is', () => {
    expect(homeBubble(host({}))).toBe('no-address')
    expect(hostLegs(host({}), 'no-address')).toBeNull()
  })
})
