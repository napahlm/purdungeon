import { describe, expect, it } from 'vitest'
import type { Highlight } from '@/types/project'
import { describeMembers, focusHostIds, highlightMembers } from './highlights'
import { host } from './fixtures'

const hosts = new Map([1, 2, 3].map((id) => [id, host(id)]))

function highlight(over: Partial<Highlight>): Highlight {
  return { id: 1, name: 'Walk-through', note: '', host_ids: [], links: [], ...over }
}

describe('what a highlight still has', () => {
  it('counts only the devices and connections that are still in the project', () => {
    // Device 9 went with a file that was taken out, and so did one end of a connection.
    const members = highlightMembers(
      highlight({
        host_ids: [1, 9, 2],
        links: [
          [1, 2],
          [2, 9],
        ],
      }),
      hosts,
    )
    expect(members).toEqual({ devices: [1, 2], links: [[1, 2]] })
    expect(describeMembers(members)).toBe('2 devices · 1 connection')
  })

  it('says so in words, in the singular and for an empty one', () => {
    expect(describeMembers({ devices: [1], links: [] })).toBe('1 device')
    expect(
      describeMembers({
        devices: [],
        links: [
          [1, 2],
          [2, 3],
        ],
      }),
    ).toBe('2 connections')
    expect(describeMembers({ devices: [], links: [] })).toBe('Nothing in it yet')
  })

  it('brings its devices and both ends of its connections into view, each once', () => {
    expect(focusHostIds({ devices: [1], links: [[1, 3]] })).toEqual([1, 3])
    expect(focusHostIds({ devices: [], links: [] })).toEqual([])
  })
})
