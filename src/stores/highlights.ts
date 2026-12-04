import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import type { Highlight } from '@/types/project'
import { useTauri } from '@/composables/useTauri'
import { pairKey } from '@/stores/topology'

/** The lower device id first, which is how a link is stored and compared. */
function ordered(a: number, b: number): [number, number] {
  return a < b ? [a, b] : [b, a]
}

/** Devices and connections named together: one thing from a panel, or
 *  everything a selection of several holds. */
export interface Picked {
  hostIds: number[]
  links: [number, number][]
}

/** How much of what was picked a highlight holds. */
export type Held = 'all' | 'some' | 'none'

/**
 * Saved highlights: named sets of devices and connections the user picked
 * out for a purpose, kept with the project. One of them can be showing (the
 * canvas dims everything else), and one can be being edited (a click on a
 * device or a connection puts it in or takes it out).
 *
 * The backend is the truth. A change is shown at once and then stored; if
 * storing fails, the list is read back so the screen never claims more than
 * the project holds.
 */
export const useHighlightsStore = defineStore('highlights', () => {
  const list = ref<Highlight[]>([])
  // The highlight showing on the canvas, and the one clicks are editing.
  // Editing one always shows it.
  const activeId = ref<number | null>(null)
  const editingId = ref<number | null>(null)

  const active = computed(() => list.value.find((h) => h.id === activeId.value) ?? null)
  const editing = computed(() => list.value.find((h) => h.id === editingId.value) ?? null)

  /** The devices and links of the highlight that is showing, for the canvas. */
  const activeHostIds = computed(() => new Set(active.value?.host_ids ?? []))
  const activeLinkKeys = computed(
    () => new Set((active.value?.links ?? []).map(([a, b]) => pairKey(a, b))),
  )

  function find(id: number): Highlight {
    const highlight = list.value.find((h) => h.id === id)
    if (!highlight) throw new Error(`no highlight ${id}`)
    return highlight
  }

  /** Read the project's highlights. One that is gone stops showing. */
  async function load() {
    list.value = await useTauri().getHighlights()
    if (!list.value.some((h) => h.id === activeId.value)) activeId.value = null
    if (!list.value.some((h) => h.id === editingId.value)) editingId.value = null
  }

  /** Put `next` in place of the highlight it replaces, then store it. */
  async function store(next: Highlight) {
    list.value = list.value.map((h) => (h.id === next.id ? next : h))
    try {
      await useTauri().saveHighlight(next)
    } catch (e) {
      await load()
      throw e
    }
  }

  /**
   * Start a highlight. With nothing in it yet it opens for editing, so the
   * next clicks on the canvas fill it; seeded from a selection it just shows.
   */
  async function create(name: string, seed: Partial<Picked> = {}): Promise<Highlight> {
    const created = await useTauri().saveHighlight({
      name: name.trim() || 'Highlight',
      note: '',
      host_ids: seed.hostIds ?? [],
      links: (seed.links ?? []).map(([a, b]) => ordered(a, b)),
    })
    list.value = [...list.value, created]
    activeId.value = created.id
    editingId.value = created.host_ids.length + created.links.length === 0 ? created.id : null
    return created
  }

  async function rename(id: number, name: string) {
    const trimmed = name.trim()
    if (trimmed) await store({ ...find(id), name: trimmed })
  }

  async function setNote(id: number, note: string) {
    await store({ ...find(id), note })
  }

  async function remove(id: number) {
    list.value = list.value.filter((h) => h.id !== id)
    if (activeId.value === id) activeId.value = null
    if (editingId.value === id) editingId.value = null
    try {
      await useTauri().deleteHighlight(id)
    } catch (e) {
      await load()
      throw e
    }
  }

  /** Put the highlights in the order given (ids). */
  async function reorder(ids: number[]) {
    const byId = new Map(list.value.map((h) => [h.id, h]))
    const named = ids.flatMap((id) => byId.get(id) ?? [])
    list.value = [...named, ...list.value.filter((h) => !ids.includes(h.id))]
    try {
      await useTauri().reorderHighlights(list.value.map((h) => h.id))
    } catch (e) {
      await load()
      throw e
    }
  }

  /** Show a highlight on the canvas, or with `null` (or the one already
   *  showing) go back to the plain view. Showing another ends any editing. */
  function show(id: number | null) {
    const next = id === activeId.value ? null : id
    activeId.value = next
    if (editingId.value !== next) editingId.value = null
  }

  /** Open a highlight for editing (which shows it), or with `null` finish. */
  function edit(id: number | null) {
    editingId.value = id
    if (id !== null) activeId.value = id
  }

  function hasHost(id: number, hostId: number): boolean {
    return find(id).host_ids.includes(hostId)
  }

  function hasLink(id: number, a: number, b: number): boolean {
    const [low, high] = ordered(a, b)
    return find(id).links.some(([x, y]) => x === low && y === high)
  }

  /** Whether a highlight holds all of what was picked, some of it, or none. */
  function holds(id: number, picked: Picked): Held {
    let held = 0
    for (const hostId of picked.hostIds) if (hasHost(id, hostId)) held++
    for (const [a, b] of picked.links) if (hasLink(id, a, b)) held++
    if (held === 0) return 'none'
    return held === picked.hostIds.length + picked.links.length ? 'all' : 'some'
  }

  /** Put everything picked in a highlight, in one write. What is in already
   *  stays where it is in it. */
  async function addAll(id: number, picked: Picked) {
    const highlight = find(id)
    const host_ids = [...highlight.host_ids]
    for (const hostId of picked.hostIds) if (!host_ids.includes(hostId)) host_ids.push(hostId)
    const links = [...highlight.links]
    for (const [a, b] of picked.links) if (!hasLink(id, a, b)) links.push(ordered(a, b))
    await store({ ...highlight, host_ids, links })
  }

  /** Take everything picked out of a highlight, in one write. */
  async function removeAll(id: number, picked: Picked) {
    const highlight = find(id)
    const gone = new Set(picked.links.map(([a, b]) => pairKey(a, b)))
    await store({
      ...highlight,
      host_ids: highlight.host_ids.filter((hostId) => !picked.hostIds.includes(hostId)),
      links: highlight.links.filter(([a, b]) => !gone.has(pairKey(a, b))),
    })
  }

  /** Put a device in a highlight, or take it out if it is in. */
  async function toggleHost(id: number, hostId: number) {
    const highlight = find(id)
    const host_ids = highlight.host_ids.includes(hostId)
      ? highlight.host_ids.filter((h) => h !== hostId)
      : [...highlight.host_ids, hostId]
    await store({ ...highlight, host_ids })
  }

  /** Put the connection between two devices in a highlight, or take it out. */
  async function toggleLink(id: number, a: number, b: number) {
    const highlight = find(id)
    const [low, high] = ordered(a, b)
    const links: [number, number][] = hasLink(id, a, b)
      ? highlight.links.filter(([x, y]) => !(x === low && y === high))
      : [...highlight.links, [low, high]]
    await store({ ...highlight, links })
  }

  function reset() {
    list.value = []
    activeId.value = null
    editingId.value = null
  }

  return {
    list,
    activeId,
    editingId,
    active,
    editing,
    activeHostIds,
    activeLinkKeys,
    load,
    create,
    rename,
    setNote,
    remove,
    reorder,
    show,
    edit,
    hasHost,
    hasLink,
    holds,
    addAll,
    removeAll,
    toggleHost,
    toggleLink,
    reset,
  }
})
