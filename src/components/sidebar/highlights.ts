import type { Host } from '@/types/network'
import type { Highlight } from '@/types/project'

/** What a highlight still has in the project. A file taken out can leave it
 *  naming devices that are gone; those are kept with it but not counted. */
export interface Members {
  devices: number[]
  links: [number, number][]
}

export function highlightMembers(highlight: Highlight, hosts: Map<number, Host>): Members {
  return {
    devices: highlight.host_ids.filter((id) => hosts.has(id)),
    links: highlight.links.filter(([a, b]) => hosts.has(a) && hosts.has(b)),
  }
}

function plural(n: number, one: string): string {
  return `${n.toLocaleString()} ${n === 1 ? one : `${one}s`}`
}

/** A highlight's count line: "3 devices · 2 connections". */
export function describeMembers({ devices, links }: Members): string {
  if (devices.length === 0 && links.length === 0) return 'Nothing in it yet'
  const parts: string[] = []
  if (devices.length > 0) parts.push(plural(devices.length, 'device'))
  if (links.length > 0) parts.push(plural(links.length, 'connection'))
  return parts.join(' · ')
}

/** The devices to bring into view for a highlight: its own, and the two
 *  ends of each of its connections. */
export function focusHostIds({ devices, links }: Members): number[] {
  return [...new Set([...devices, ...links.flat()])]
}
