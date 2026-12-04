import type { PacketRow } from '@/types/capture'

/** Rows are held in blocks of this many slots, so the far ones can be let
 *  go a block at a time. */
export const BLOCK = 128
/** Blocks held at most: some 8,000 rows, a megabyte or two, however long
 *  the capture runs. */
export const MAX_BLOCKS = 64

export function blockStart(slot: number): number {
  return Math.floor(slot / BLOCK) * BLOCK
}

/**
 * The rows the packet list has in hand, by slot.
 *
 * A slot is a row's place in the list counted from where the list began,
 * not from its current first row, so it stays the same for as long as the
 * row exists: when the ring drops its oldest rows the list's head moves up,
 * and the rows keep their slots. A row never changes either, which is why
 * nothing here is ever invalidated: rows are only added, and let go when
 * they are far from the screen or gone from the ring.
 */
export class RowCache {
  private readonly blocks = new Map<number, (PacketRow | undefined)[]>()

  get(slot: number): PacketRow | undefined {
    return this.blocks.get(Math.floor(slot / BLOCK))?.[slot % BLOCK]
  }

  /** Put consecutive rows in place from `slot` on, and say how many were
   *  new. A row already held stays the object it was, so whoever draws it
   *  can tell that nothing changed. */
  put(slot: number, rows: readonly PacketRow[]): number {
    let added = 0
    rows.forEach((row, i) => {
      const at = slot + i
      const index = Math.floor(at / BLOCK)
      let block = this.blocks.get(index)
      if (!block) {
        block = new Array<PacketRow | undefined>(BLOCK)
        this.blocks.set(index, block)
      }
      if (block[at % BLOCK] === undefined) {
        block[at % BLOCK] = row
        added += 1
      }
    })
    return added
  }

  /** The first slot in `[from, to)` without a row, or null when all are held. */
  firstMissing(from: number, to: number): number | null {
    for (let slot = from; slot < to; slot++) {
      if (this.get(slot) === undefined) return slot
    }
    return null
  }

  /** The last slot in `[from, to)` without a row, or null when all are held. */
  lastMissing(from: number, to: number): number | null {
    for (let slot = to - 1; slot >= from; slot--) {
      if (this.get(slot) === undefined) return slot
    }
    return null
  }

  /** Where each frame in hand sits, by frame number. */
  slotsByNo(): Map<number, number> {
    const slots = new Map<number, number>()
    for (const [index, block] of this.blocks) {
      block.forEach((row, i) => {
        if (row) slots.set(row.no, index * BLOCK + i)
      })
    }
    return slots
  }

  /** Let go of what the list can no longer show (the blocks before `head`)
   *  and, past the bound, of the blocks furthest from the slot on screen. */
  trim(head: number, onScreen: number): void {
    const first = Math.floor(head / BLOCK)
    for (const index of [...this.blocks.keys()]) {
      if (index < first) this.blocks.delete(index)
    }
    if (this.blocks.size <= MAX_BLOCKS) return
    const centre = Math.floor(onScreen / BLOCK)
    const furthestFirst = [...this.blocks.keys()].sort(
      (a, b) => Math.abs(b - centre) - Math.abs(a - centre),
    )
    for (const index of furthestFirst.slice(0, this.blocks.size - MAX_BLOCKS)) {
      this.blocks.delete(index)
    }
  }
}
