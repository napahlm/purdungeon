import { describe, expect, it } from 'vitest'
import type { PacketRow } from '@/types/capture'
import { BLOCK, MAX_BLOCKS, RowCache } from './rowCache'

function rows(from: number, count: number): PacketRow[] {
  return Array.from({ length: count }, (_, i) => ({
    no: from + i,
    timestamp: from + i,
    src: '10.0.0.1',
    dst: '10.0.0.2',
    protocol: 'TCP',
    app_protocol: null,
    length: 60,
    info: `frame ${from + i}`,
  }))
}

describe('the row cache', () => {
  it('keeps the row it already holds when the same one arrives again', () => {
    const cache = new RowCache()
    const first = rows(100, 10)
    expect(cache.put(100, first)).toBe(10)
    // The same frames fetched again, as new objects, with two more after.
    expect(cache.put(100, rows(100, 12))).toBe(2)
    expect(cache.get(105)).toBe(first[5])
    expect(cache.get(111)?.no).toBe(111)
    expect(cache.get(112)).toBeUndefined()
  })

  it('says which rows of a range it lacks', () => {
    const cache = new RowCache()
    cache.put(200, rows(200, 50))
    expect(cache.firstMissing(200, 250)).toBeNull()
    expect(cache.lastMissing(200, 250)).toBeNull()
    expect(cache.firstMissing(190, 260)).toBe(190)
    expect(cache.lastMissing(190, 260)).toBe(259)
    expect(cache.firstMissing(210, 260)).toBe(250)
    expect(cache.firstMissing(300, 300)).toBeNull()
  })

  it('finds a frame by its number', () => {
    const cache = new RowCache()
    // A filtered list: frames 3, 6, 9... in consecutive slots from 40.
    const matching = rows(1, 30).filter((row) => row.no % 3 === 0)
    cache.put(40, matching)
    expect(cache.slotsByNo().get(9)).toBe(42)
    expect(cache.slotsByNo().get(10)).toBeUndefined()
  })

  it('lets go of rows the list has lost and of the ones furthest from the screen', () => {
    const cache = new RowCache()
    // An hour of following: every tick brings rows further along.
    for (let slot = 1; slot < 400 * BLOCK; slot += 500) {
      cache.put(slot, rows(slot, 100))
      cache.trim(Math.max(1, slot - 200_000), slot + 100)
    }
    const held = [...cache.slotsByNo().values()]
    expect(held.length).toBeLessThanOrEqual(MAX_BLOCKS * BLOCK)
    // What is left is the newest stretch, where the screen is.
    expect(Math.max(...held)).toBe(51_100)
    expect(Math.min(...held)).toBeGreaterThan(51_100 - (MAX_BLOCKS + 1) * 500)

    cache.trim(51_050, 51_100)
    expect(Math.min(...cache.slotsByNo().values())).toBeGreaterThanOrEqual(51_001)
  })
})
