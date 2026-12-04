import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { Highlight, HighlightDraft } from '@/types/project'

// The store talks to the backend through `invoke`; here a small in-memory
// stand-in answers, and can be told to fail.
const backend = vi.hoisted(() => ({
  highlights: [] as Highlight[],
  nextId: 1,
  fail: false,
  calls: [] as string[],
}))

// What crosses the IPC boundary is JSON, which is also what turns the
// store's reactive objects back into plain ones.
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    backend.calls.push(command)
    if (backend.fail) throw new Error('database error: disk full')
    switch (command) {
      case 'get_highlights':
        return copy(backend.highlights)
      case 'save_highlight': {
        const draft = copy(args.highlight as HighlightDraft)
        const saved: Highlight = { ...draft, id: draft.id ?? backend.nextId++ }
        backend.highlights = [...backend.highlights.filter((h) => h.id !== saved.id), saved]
        return copy(saved)
      }
      case 'delete_highlight':
        backend.highlights = backend.highlights.filter((h) => h.id !== args.id)
        return null
      case 'reorder_highlights':
        return null
      default:
        throw new Error(`unexpected command ${command}`)
    }
  },
}))

import { useHighlightsStore } from './highlights'

describe('highlights', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    backend.highlights = []
    backend.nextId = 1
    backend.fail = false
    backend.calls = []
  })

  it('opens an empty highlight for editing, and only shows a seeded one', async () => {
    const store = useHighlightsStore()
    const empty = await store.create('  Path to the PLCs ')
    expect(empty.name).toBe('Path to the PLCs')
    expect(store.activeId).toBe(empty.id)
    expect(store.editingId).toBe(empty.id)

    const seeded = await store.create('Laptop', { hostIds: [7], links: [[9, 3]] })
    expect(seeded.links).toEqual([[3, 9]])
    expect(store.activeId).toBe(seeded.id)
    expect(store.editingId).toBeNull()
  })

  it('puts devices and connections in and takes them out again', async () => {
    const store = useHighlightsStore()
    const { id } = await store.create('Walk-through')
    await store.toggleHost(id, 4)
    await store.toggleHost(id, 5)
    await store.toggleLink(id, 5, 4)
    expect(store.activeHostIds).toEqual(new Set([4, 5]))
    // A link is the same whichever end is named first.
    expect(store.hasLink(id, 4, 5)).toBe(true)
    expect(store.activeLinkKeys).toEqual(new Set(['4-5']))
    expect(backend.highlights[0].links).toEqual([[4, 5]])

    await store.toggleHost(id, 4)
    await store.toggleLink(id, 4, 5)
    expect(backend.highlights[0]).toMatchObject({ host_ids: [5], links: [] })
  })

  it('says how much of several things it holds, and takes them in or out in one write', async () => {
    const store = useHighlightsStore()
    const { id } = await store.create('Cell 4', { hostIds: [9, 1], links: [[7, 8]] })
    const picked = {
      hostIds: [1, 2],
      links: [[4, 3]] as [number, number][],
    }
    expect(store.holds(id, picked)).toBe('some')
    expect(store.holds(id, { hostIds: [2], links: [[3, 4]] })).toBe('none')
    expect(store.holds(id, { hostIds: [1], links: [[8, 7]] })).toBe('all')

    backend.calls = []
    await store.addAll(id, picked)
    expect(backend.calls).toEqual(['save_highlight'])
    // What was in stays where it was; what is new follows, a link by its
    // lower end first.
    expect(backend.highlights[0]).toMatchObject({
      host_ids: [9, 1, 2],
      links: [
        [7, 8],
        [3, 4],
      ],
    })
    expect(store.holds(id, picked)).toBe('all')
    // Adding what is in already changes nothing.
    await store.addAll(id, picked)
    expect(backend.highlights[0].host_ids).toEqual([9, 1, 2])

    backend.calls = []
    await store.removeAll(id, picked)
    expect(backend.calls).toEqual(['save_highlight'])
    expect(backend.highlights[0]).toMatchObject({ host_ids: [9], links: [[7, 8]] })
    expect(store.holds(id, picked)).toBe('none')
  })

  it('shows one at a time, and showing another ends the editing', async () => {
    const store = useHighlightsStore()
    const first = await store.create('First')
    const second = await store.create('Second', { hostIds: [1] })
    store.edit(first.id)
    expect(store.activeId).toBe(first.id)
    store.show(second.id)
    expect(store.editingId).toBeNull()
    expect(store.active?.name).toBe('Second')
    // Showing the one that is showing goes back to the plain view.
    store.show(second.id)
    expect(store.active).toBeNull()
  })

  it('never claims more than the project holds when storing fails', async () => {
    const store = useHighlightsStore()
    const { id } = await store.create('Kept', { hostIds: [1] })
    backend.fail = true
    await expect(store.toggleHost(id, 2)).rejects.toThrow('disk full')
    backend.fail = false
    await store.load()
    expect(store.list[0].host_ids).toEqual([1])
  })

  it('forgets a deleted highlight that was showing', async () => {
    const store = useHighlightsStore()
    const { id } = await store.create('Gone')
    await store.remove(id)
    expect(store.list).toEqual([])
    expect(store.activeId).toBeNull()
    expect(store.editingId).toBeNull()
  })
})
