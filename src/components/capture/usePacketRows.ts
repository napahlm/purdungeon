import { ref, watch } from 'vue'
import { useCaptureStore } from '@/stores/capture'
import { useTauri } from '@/composables/useTauri'
import type { PacketPage, PacketRow } from '@/types/capture'
import { BLOCK, blockStart, RowCache } from './rowCache'

/** Rows drawn beyond each edge of the screen, so a scroll finds rows there. */
export const OVERSCAN = 20
/** The most the backend hands out in one page. */
const MAX_PAGE = 1000
/** Rows asked for past the newest one known: what arrived since the tick. */
const SPARE = 64
/** How far before the screen a filtered page reaches once the ring has
 *  dropped rows, to find the rows on screen again wherever that moved them. */
const REACH = 512

/** What the list shows of itself, in rows. */
export interface Viewport {
  /** Rows between the first of the list and the one at the top of the screen. */
  top: number
  /** Rows the screen shows at once; none while the list is hidden. */
  rows: number
}

/** A list being put together off screen: it is shown whole or not at all. */
interface Draft {
  rows: RowCache
  /** The slot of the list's first row. */
  head: number
  /** The slot after its last. */
  end: number
  query: string
  /** The ring's oldest frame when a filtered list's rows were counted into
   *  their slots; null while there is nothing to hold them against. */
  front: number | null
  /** The ring a filtered list was last counted against. */
  counted: string
  /** Built to be shown at its newest rows, whatever the screen was on. */
  newest: boolean
  /** Rows that were not in hand before. */
  added: number
}

function clamp(value: number, low: number, high: number): number {
  return Math.max(low, Math.min(high, value))
}

/**
 * The packet list's rows: which ones exist, and the ones near the screen.
 *
 * Nothing is ever thrown away because a tick arrived. Packet rows never
 * change, the ring only adds them at its end and drops them at its front, so
 * a tick can only make the list longer or move its head. Every change is put
 * together off screen first (the rows about to show are fetched before the
 * list is told it has grown) and then lands at once, so there is no moment
 * when a row that was drawn is blank.
 *
 * One pass runs at a time. Whatever asks for another while it is out (a
 * tick, a scroll, a keystroke in the filter) is folded into a single pass
 * after it, so a slow backend makes the list later, never busier.
 */
export function usePacketRows(viewport: () => Viewport) {
  const captureStore = useCaptureStore()
  const { getPackets } = useTauri()

  let rows = new RowCache()
  /** The slot of the first row in the list as it is drawn. */
  const head = ref(1)
  /** Goes up when rows land, for whoever draws them. */
  const version = ref(0)
  /** See `Draft.front` and `Draft.counted`, for the rows in hand. */
  let front: number | null = null
  let counted = ''
  // The newest word on the ring's extent that came with a page rather than
  // a tick. Either can be ahead of the other; the larger is right.
  let seenFirst = 1
  let seenEnd = 1
  /** Counts the lists this has served, to drop an answer meant for one that is gone. */
  let generation = 0
  /** The user asked for the newest rows and they are not on screen yet. */
  let wantNewest = false
  let again = false
  let draining: Promise<void> | null = null

  /**
   * The list without a filter is the ring itself. A row's slot is its frame
   * number, and the tick has already said which frames there are, so the
   * only thing to ask for is rows about to be on screen that are not in hand:
   * the newly arrived ones while following, nothing at all while the user
   * reads further up.
   */
  async function everyRow(view: Viewport, mine: number): Promise<Draft | null> {
    const same = captureStore.shownQuery === ''
    const newest = wantNewest || !same
    const follow = captureStore.follow || newest
    const count = view.rows + 2 * OVERSCAN
    const draft: Draft = {
      rows: same ? rows : new RowCache(),
      head: Math.max(captureStore.ringFirstNo, seenFirst),
      end: Math.max(captureStore.ringFirstNo + captureStore.ringTotal, seenEnd),
      query: '',
      front: null,
      counted: '',
      newest,
      added: 0,
    }

    const take = async (slot: number, limit: number): Promise<PacketRow[] | null> => {
      const offset = Math.max(0, slot - draft.head)
      const page = await getPackets(offset, Math.min(MAX_PAGE, limit), null)
      if (mine !== generation) return null
      seenFirst = Math.max(seenFirst, page.first_no)
      seenEnd = Math.max(seenEnd, page.first_no + page.total)
      draft.head = Math.max(draft.head, page.first_no)
      draft.end = Math.max(draft.end, page.first_no + page.total)
      if (page.rows.length > 0) draft.added += draft.rows.put(page.rows[0].no, page.rows)
      return page.rows
    }

    if (follow) {
      const missing = draft.rows.firstMissing(Math.max(draft.head, draft.end - count), draft.end)
      if (missing === null) return draft
      // From the first row not in hand to the newest, and whatever arrived
      // since the tick said how many there were.
      let got = await take(missing, draft.end - missing + SPARE)
      if (got === null) return null
      const upTo = (page: PacketRow[]) =>
        page.length > 0 ? page[page.length - 1].no + 1 : draft.end
      let end = upTo(got)
      if (draft.rows.firstMissing(Math.max(draft.head, end - count), end) !== null) {
        // The ring moved on between the tick and the answer, so the page
        // does not join up with the rows in hand. Take the newest rows whole.
        got = await take(Math.max(draft.head, draft.end - count), count + SPARE)
        if (got === null) return null
        end = upTo(got)
      }
      // The list ends at the newest row in hand. Newer ones come with the
      // next tick; drawing their places empty until then is the flash this
      // is here to avoid.
      draft.end = end
      return draft
    }

    const from = clamp(head.value + view.top - OVERSCAN, draft.head, draft.end)
    const to = Math.min(draft.end, from + count)
    const missing = draft.rows.firstMissing(from, to)
    if (missing !== null) {
      const last = draft.rows.lastMissing(from, to) ?? missing
      const start = Math.max(draft.head, blockStart(missing))
      const asked = draft.head
      const got = await take(start, Math.min(draft.end, blockStart(last) + BLOCK) - start)
      if (got === null) return null
      if (draft.head !== asked) {
        // Counted from a ring that had moved on, the answer holds later rows
        // than the ones asked for. Go round again before showing anything.
        again = true
        return null
      }
    }
    return draft
  }

  /**
   * Put a filtered page's rows in their slots. While the ring's oldest frame
   * stands, a row's offset among the matches is fixed, and so is its slot.
   * Once the ring has dropped rows, every offset has moved up by however
   * many of the dropped rows matched, which no answer says: the page is laid
   * over the rows in hand, frame number against frame number, to find out.
   * A page that shares no row with them starts the slots over.
   */
  function place(draft: Draft, page: PacketPage) {
    if (draft.front !== null && page.first_no !== draft.front) {
      const known = draft.rows.slotsByNo()
      const shared = page.rows.findIndex((row) => known.has(row.no))
      const slot = shared < 0 ? undefined : known.get(page.rows[shared].no)
      if (slot === undefined) draft.rows = new RowCache()
      else draft.head = slot - (page.offset + shared)
    }
    draft.front = page.first_no
    draft.added += draft.rows.put(draft.head + page.offset, page.rows)
    draft.end = draft.head + page.total
  }

  /**
   * A filtered list is only known by asking: the backend counts the matches
   * and hands out a page of them by offset, scanning the whole ring to do
   * it. So a tick costs one question here, never more than two, and the page
   * asked for is the one that also says what is about to be on screen.
   */
  async function matchingRows(query: string, view: Viewport, mine: number): Promise<Draft | null> {
    const same = captureStore.shownQuery === query
    const newest = wantNewest || !same
    const follow = captureStore.follow || newest
    const count = view.rows + 2 * OVERSCAN
    const total = same ? captureStore.total : 0
    // Which ring the answers below are at least as new as. A scroll or a
    // keystroke with this unchanged finds the count it already has.
    const ring = `${captureStore.ringFirstNo}:${captureStore.ringTotal}`
    const news = !same || ring !== counted
    const draft: Draft = {
      rows: same ? rows : new RowCache(),
      head: head.value,
      end: head.value + total,
      query,
      front: same ? front : null,
      counted: ring,
      newest,
      added: 0,
    }
    const moved =
      draft.front !== null && Math.max(captureStore.ringFirstNo, seenFirst) !== draft.front

    const take = async (offset: number, limit: number): Promise<PacketPage | null> => {
      const page = await getPackets(offset, Math.min(MAX_PAGE, limit), query)
      if (mine !== generation) return null
      seenFirst = Math.max(seenFirst, page.first_no)
      return page
    }

    let page: PacketPage | null
    if (!same) {
      // Nothing is known about another filter's list until it is counted.
      page = await take(0, count + SPARE)
    } else if (follow) {
      // While the front stands, the news is whatever follows the rows in
      // hand. Once it has moved, the newest rows are asked for whole, to be
      // found again among the ones in hand.
      let offset = Math.max(0, total - count)
      if (!moved) {
        const missing = draft.rows.firstMissing(draft.head + offset, draft.end)
        if (missing === null && !news) return draft
        offset = missing === null ? total : missing - draft.head
      }
      page = await take(offset, MAX_PAGE)
    } else {
      const from = clamp(view.top - OVERSCAN, 0, total)
      const to = Math.min(total, from + count)
      // The rows on screen and a stretch before them, which is where they
      // are found once rows ahead of them have left the list.
      const onScreen = () => {
        const offset = Math.max(0, from - REACH)
        return take(offset, from - offset + count)
      }
      const missing = draft.rows.firstMissing(draft.head + from, draft.head + to)
      if (moved) {
        page = await onScreen()
      } else if (missing === null) {
        if (!news) return draft
        // Rows only join at the end: what is on screen stands, and only the
        // count is news.
        page = await take(total, 0)
        // Unless the ring dropped rows between the tick and the count.
        if (page !== null && page.first_no !== draft.front) page = await onScreen()
      } else {
        const last = draft.rows.lastMissing(draft.head + from, draft.head + to) ?? missing
        const start = Math.max(0, blockStart(missing) - draft.head)
        page = await take(start, blockStart(last) + BLOCK - draft.head - start)
      }
    }
    if (page === null) return null
    place(draft, page)

    if (follow) {
      if (draft.rows.firstMissing(Math.max(draft.head, draft.end - count), draft.end) !== null) {
        // More arrived than a page holds, or the list shrank under the
        // question. Take the newest rows whole.
        page = await take(Math.max(0, page.total - count), MAX_PAGE)
        if (page === null) return null
        place(draft, page)
      }
      // Up to the newest row in hand, as without a filter.
      if (page.rows.length > 0) {
        draft.end = Math.min(draft.end, draft.head + page.offset + page.rows.length)
      }
      return draft
    }

    // Rows that moved further than the page reached are still to be had.
    const first = clamp(head.value + view.top - OVERSCAN, draft.head, draft.end)
    if (draft.rows.firstMissing(first, Math.min(draft.end, first + count)) !== null) again = true
    return draft
  }

  /** Show a draft: the rows, how many there are and where the list begins
   *  change together, in one update of the screen. */
  function commit(draft: Draft) {
    const landed = draft.rows !== rows || draft.added > 0
    // Another filter is another list, which opens at its newest rows; and
    // the newest rows are where the user asked to go. Either way they are in
    // hand now, so following starts with them on screen.
    if (draft.newest) {
      captureStore.follow = true
      wantNewest = false
    }
    rows = draft.rows
    rows.trim(draft.head, captureStore.follow ? draft.end : head.value + viewport().top)
    front = draft.front
    counted = draft.counted
    head.value = draft.head
    captureStore.total = draft.end - draft.head
    captureStore.shownQuery = draft.query
    if (landed) version.value += 1
  }

  async function pass() {
    const view = viewport()
    // With nothing to list or nobody looking there is nothing to fetch; the
    // list is brought up to date when it shows again.
    if (!captureStore.hasCapture || view.rows === 0) return
    const mine = generation
    const query = captureStore.query
    try {
      const draft =
        query === '' ? await everyRow(view, mine) : await matchingRows(query, view, mine)
      // A draft for a filter the user has typed past is not worth showing.
      if (draft === null || mine !== generation || query !== captureStore.query) return
      commit(draft)
    } catch (e) {
      console.warn('packet rows unavailable', e)
    }
  }

  async function drain() {
    try {
      while (again) {
        again = false
        await pass()
      }
    } finally {
      draining = null
    }
  }

  /** Bring the list up to date with the ring, the filter and the screen.
   *  Resolves once it is, however many requests were folded into that. */
  function refresh(): Promise<void> {
    again = true
    draining ??= drain()
    return draining
  }

  /** Go to the newest rows and stay with them. Following begins when they
   *  are in hand, not before, so the way there shows no empty rows. */
  function showNewest(): Promise<void> {
    wantNewest = true
    return refresh()
  }

  /** The row in a slot, when it is in hand. */
  function rowAt(slot: number): PacketRow | undefined {
    return rows.get(slot)
  }

  /** The slot frame `no` is in, when the list has it. */
  function slotOf(no: number): number | null {
    if (captureStore.shownQuery !== '') return rows.slotsByNo().get(no) ?? null
    return no >= head.value && no < head.value + captureStore.total ? no : null
  }

  // Another run, or none: nothing in hand belongs to it, and an answer still
  // on its way is for a list that is gone.
  watch(
    () => captureStore.run,
    () => {
      generation += 1
      wantNewest = false
      rows = new RowCache()
      front = null
      counted = ''
      seenFirst = 1
      seenEnd = 1
      head.value = 1
      version.value += 1
    },
  )
  // The ring grew or dropped rows, the filter changed, or the user asked
  // for the newest rows.
  watch(
    [
      () => captureStore.ringFirstNo,
      () => captureStore.ringTotal,
      () => captureStore.query,
      () => captureStore.follow,
    ],
    () => void refresh(),
  )

  return { head, version, rowAt, slotOf, refresh, showNewest }
}
