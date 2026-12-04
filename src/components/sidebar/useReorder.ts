import { nextTick, ref } from 'vue'

/** How close to the top or bottom of the list a drag starts scrolling it. */
const SCROLL_EDGE = 28
const SCROLL_STEP = 10

/**
 * Reordering a list of rows by hand: drag a row's handle, or move it with
 * the arrow keys while the handle has focus.
 *
 * Pointer events rather than HTML drag and drop: the window's own file-drop
 * handling takes over native drags on Windows. The pointer is captured by the
 * list, not by the handle, because the handle moves in the page with its row
 * and a moved element lets go of the pointer.
 *
 * The list element carries `ref="listEl"` and the `move`, `end` handlers
 * (pointermove; pointerup, pointercancel, lostpointercapture); each row
 * carries `data-row="<id>"` and its handle `data-handle`. A scrolling
 * ancestor marked `data-scroller` follows a drag towards its edges.
 */
export function useReorder(options: {
  /** The ids in the order they stand in now, as the store has them. */
  ids: () => number[]
  /** Whether rows can be moved at all right now. */
  enabled: () => boolean
  /** How many rows at the top stay where they are. */
  pinned?: () => number
  /** Store the new order. Its failures are its own to report. */
  commit: (ids: number[]) => Promise<void>
}) {
  const listEl = ref<HTMLElement | null>(null)
  const draggingId = ref<number | null>(null)
  // While a row is being dragged the list follows the hand, not the store.
  const draft = ref<number[] | null>(null)

  const pinned = () => options.pinned?.() ?? 0

  function canMove(id: number): boolean {
    return options.enabled() && options.ids().indexOf(id) >= pinned()
  }

  function start(event: PointerEvent, id: number) {
    // One move at a time: while a draft stands, the last one is still being
    // stored.
    if (draft.value !== null || event.button !== 0 || !canMove(id) || !listEl.value) return
    listEl.value.setPointerCapture(event.pointerId)
    draggingId.value = id
    draft.value = [...options.ids()]
  }

  function move(event: PointerEvent) {
    const order = draft.value
    const list = listEl.value
    if (draggingId.value === null || !order || !list) return

    const scroller = list.closest<HTMLElement>('[data-scroller]')
    if (scroller) {
      const box = scroller.getBoundingClientRect()
      if (event.clientY < box.top + SCROLL_EDGE) scroller.scrollTop -= SCROLL_STEP
      else if (event.clientY > box.bottom - SCROLL_EDGE) scroller.scrollTop += SCROLL_STEP
    }

    const rowEls = [...list.querySelectorAll<HTMLElement>('[data-row]')]
    // The row the pointer is over; past either end counts as that end.
    let target = rowEls.findIndex((el) => event.clientY < el.getBoundingClientRect().bottom)
    if (target === -1) target = rowEls.length - 1
    target = Math.max(target, pinned())
    const from = order.indexOf(draggingId.value)
    if (from === -1 || from === target) return
    const next = [...order]
    next.splice(target, 0, ...next.splice(from, 1))
    draft.value = next
  }

  async function end() {
    const order = draft.value
    if (draggingId.value === null || !order) return
    draggingId.value = null
    const before = options.ids()
    const changed = order.length !== before.length || order.some((id, i) => before[i] !== id)
    try {
      // The store takes the new order before the draft lets go, so the row
      // never jumps back.
      if (changed) await options.commit(order)
    } finally {
      draft.value = null
    }
  }

  /** The same move from the keyboard: arrows on the focused handle. */
  async function nudge(id: number, step: -1 | 1) {
    if (draft.value !== null || !canMove(id)) return
    const order = [...options.ids()]
    const from = order.indexOf(id)
    const to = from + step
    if (to < pinned() || to >= order.length) return
    order.splice(to, 0, ...order.splice(from, 1))
    await options.commit(order)
    // Moving a row in the page can take the focus off its handle; the next
    // arrow key must still land on the row being moved.
    await nextTick()
    listEl.value?.querySelector<HTMLElement>(`[data-row="${id}"] [data-handle]`)?.focus()
  }

  return { listEl, draggingId, draft, start, move, end, nudge }
}
