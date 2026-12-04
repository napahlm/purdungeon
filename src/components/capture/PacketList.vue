<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useCaptureStore } from '@/stores/capture'
import { PROTO_COLORS } from '@/canvas/palette'
import { formatClock } from '@/utils/format'
import type { PacketRow } from '@/types/capture'
import { familyForProtocol } from './protocolFamily'
import { OVERSCAN, usePacketRows } from './usePacketRows'

const captureStore = useCaptureStore()

/** Rows are fixed-height so any row's position is arithmetic. The rows'
 *  own `h-[22px]` in the template is this number. */
const ROW_HEIGHT = 22
/** Scrolling up by more than this leaves the newest rows... */
const LEAVE_PX = 2
/** ...and scrolling back down to within a row of them follows again. */
const RETURN_PX = ROW_HEIGHT
/** The header and every row share one set of columns. */
const COLUMNS =
  'grid grid-cols-[72px_104px_minmax(120px,1fr)_minmax(120px,1fr)_88px_64px_minmax(200px,2fr)] gap-x-3 px-3'

const viewportRef = ref<HTMLDivElement | null>(null)
const viewportHeight = ref(0)
/** The width the scrollbar takes from the rows, which the header gives up too. */
const scrollbarWidth = ref(0)
const timeMode = ref<'clock' | 'relative'>('clock')

const total = computed(() => captureStore.total)
const screenRows = computed(() => Math.ceil(viewportHeight.value / ROW_HEIGHT))
/** The slot of the row the user scrolled to the top of the screen. A slot
 *  and not a pixel offset, so it still names the same row after the ring
 *  has dropped rows off the front of the list. */
const scrolledTo = ref(1)

const list = usePacketRows(() => ({ top: topRow.value, rows: screenRows.value }))

// ── What is drawn ───────────────────────────────────────────────────────────

// How many rows down the list the screen begins. While following, that is
// wherever the newest row comes to rest at the bottom, known the moment the
// list grows; otherwise it is the row the user scrolled to. Either way the
// rows to draw are settled in the same update as the list itself, before the
// scroll position is put right, so no row is taken out only to be put back.
const topRow = computed(() => {
  if (captureStore.follow) return Math.max(0, total.value - screenRows.value)
  return Math.max(0, Math.min(total.value - 1, scrolledTo.value - list.head.value))
})
const firstDrawn = computed(() => Math.max(0, topRow.value - OVERSCAN))
const drawn = computed(() => {
  // Rows landing redraw the list; the rows themselves are not reactive.
  void list.version.value
  const last = Math.min(total.value, topRow.value + screenRows.value + OVERSCAN)
  const items: { key: number | string; slot: number; row: PacketRow | undefined }[] = []
  for (let i = firstDrawn.value; i < last; i++) {
    const slot = list.head.value + i
    const row = list.rowAt(slot)
    // A frame keeps its number for life, so its row keeps its place in the
    // page across every tick. A place still waiting for its row has no
    // number to go by.
    items.push({ key: row ? row.no : `slot-${slot}`, slot, row })
  }
  return items
})

watch([scrolledTo, screenRows], () => void list.refresh())

// ── Scrolling and follow mode ───────────────────────────────────────────────

/** The furthest the list scrolls: its newest row at the bottom of the screen. */
function endTop(): number {
  return Math.max(0, total.value * ROW_HEIGHT - viewportHeight.value)
}

// The scroll position last seen or set here, which is how the user's own
// scrolling is told from this component's.
let lastTop = 0
let scrollFrame = 0

/** Take in where the list is scrolled to. Going up leaves the newest rows;
 *  coming back down to them follows again. */
function readScroll() {
  const el = viewportRef.value
  if (!el || viewportHeight.value === 0) return
  const top = el.scrollTop
  const gap = endTop() - top
  if (top < lastTop && gap > LEAVE_PX) captureStore.follow = false
  else if (top > lastTop && gap <= RETURN_PX) captureStore.follow = true
  lastTop = top
  scrolledTo.value = list.head.value + Math.floor(top / ROW_HEIGHT)
}

function onScroll() {
  if (scrollFrame) return
  scrollFrame = requestAnimationFrame(() => {
    scrollFrame = 0
    readScroll()
  })
}

function scrollTo(top: number) {
  const el = viewportRef.value
  if (!el) return
  el.scrollTop = top
  lastTop = el.scrollTop
  scrolledTo.value = list.head.value + Math.floor(lastTop / ROW_HEIGHT)
}

// The list changed length, lost rows off its front, or began to follow. Once
// the page has been redrawn, and before it is painted, the scroll position
// is put where the rows now are: at the end while following, otherwise on
// the same rows, which sit that much higher once the ring has dropped rows
// ahead of them.
watch(
  [list.head, total, () => captureStore.follow],
  ([head], [headBefore]) => {
    if (viewportHeight.value === 0) return
    // The user may have scrolled since the last frame was read.
    readScroll()
    if (captureStore.follow) scrollTo(endTop())
    else if (head !== headBefore) scrollTo(Math.max(0, lastTop - (head - headBefore) * ROW_HEIGHT))
  },
  { flush: 'post' },
)

// ── Selection ───────────────────────────────────────────────────────────────

function select(row: PacketRow | undefined) {
  if (!row) return
  captureStore.selectedNo = row.no === captureStore.selectedNo ? null : row.no
}

function onKeydown(e: KeyboardEvent) {
  if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
  e.preventDefault()
  if (total.value === 0) return
  const step = e.key === 'ArrowDown' ? 1 : -1
  const head = list.head.value
  const selected = captureStore.selectedNo === null ? null : list.slotOf(captureStore.selectedNo)
  // With nothing selected, the first arrow takes the row at the edge of the
  // screen it points away from: one step in from just outside that edge.
  const outside = step > 0 ? topRow.value - 1 : topRow.value + screenRows.value
  const slot = Math.max(head, Math.min(head + total.value - 1, (selected ?? head + outside) + step))
  const row = list.rowAt(slot)
  if (!row) return
  captureStore.selectedNo = row.no
  captureStore.follow = false
  const top = (slot - head) * ROW_HEIGHT
  if (top < lastTop) scrollTo(top)
  else if (top + ROW_HEIGHT > lastTop + viewportHeight.value) {
    scrollTo(top + ROW_HEIGHT - viewportHeight.value)
  }
}

// ── Formatting ──────────────────────────────────────────────────────────────

const startedAt = computed(() => captureStore.status?.started_at ?? 0)

function formatRowTime(ts: number): string {
  if (timeMode.value === 'relative') return (ts - startedAt.value).toFixed(3)
  return formatClock(ts)
}

function protocolColor(row: PacketRow): string {
  return PROTO_COLORS[familyForProtocol(row.protocol, row.app_protocol)]
}

let resizeObserver: ResizeObserver | null = null
onMounted(() => {
  resizeObserver = new ResizeObserver(() => {
    const el = viewportRef.value
    if (!el) return
    const wasHidden = viewportHeight.value === 0
    viewportHeight.value = el.clientHeight
    scrollbarWidth.value = el.offsetWidth - el.clientWidth
    if (viewportHeight.value === 0) return
    if (captureStore.follow) scrollTo(endTop())
    // A list that was hidden may come back scrolled to its top.
    else if (wasHidden) scrollTo(lastTop)
  })
  if (viewportRef.value) resizeObserver.observe(viewportRef.value)
})
onUnmounted(() => {
  resizeObserver?.disconnect()
  if (scrollFrame) cancelAnimationFrame(scrollFrame)
})
</script>

<template>
  <div class="relative flex min-h-0 flex-1 flex-col">
    <!-- Column headers -->
    <div
      class="shrink-0 border-b border-border bg-bg-secondary py-1 text-[11px] font-medium uppercase tracking-wider text-text-muted"
      :class="COLUMNS"
      :style="{ paddingRight: `calc(0.75rem + ${scrollbarWidth}px)` }"
    >
      <span class="text-right">No.</span>
      <button
        class="text-left uppercase transition-colors hover:text-text-secondary"
        :title="
          timeMode === 'clock' ? 'Show seconds since the capture started' : 'Show the time of day'
        "
        @click="timeMode = timeMode === 'clock' ? 'relative' : 'clock'"
      >
        {{ timeMode === 'clock' ? 'Time' : 'Seconds' }}
      </button>
      <span>Source</span>
      <span>Destination</span>
      <span>Protocol</span>
      <span class="text-right">Length</span>
      <span>Info</span>
    </div>

    <!-- Rows: a spacer the height of every row, with only the ones near the
         screen drawn. The scrollbar's place is kept from the start, so the
         columns do not shift when the list first outgrows the screen. Where
         the list is scrolled to is this component's to decide, so the
         browser's own scroll anchoring (Chromium has it, WebKit does not) is
         off: with both at work the rows would be moved twice. -->
    <div
      ref="viewportRef"
      class="min-h-0 flex-1 overflow-x-hidden overflow-y-scroll outline-none [overflow-anchor:none]"
      tabindex="0"
      @scroll.passive="onScroll"
      @keydown="onKeydown"
    >
      <div
        v-if="total === 0"
        class="flex h-full items-center justify-center text-sm text-text-muted"
      >
        {{
          captureStore.hasCapture
            ? captureStore.shownQuery
              ? 'No packets match'
              : 'Waiting for packets…'
            : 'Packets appear here once a capture starts.'
        }}
      </div>
      <div v-else class="relative" :style="{ height: total * ROW_HEIGHT + 'px' }">
        <div class="absolute inset-x-0" :style="{ top: firstDrawn * ROW_HEIGHT + 'px' }">
          <!-- A row in the same place as before is looked at again only when
               one of the things listed here has changed. -->
          <div
            v-for="item in drawn"
            :key="item.key"
            v-memo="[
              item.row,
              item.slot % 2,
              item.row?.no === captureStore.selectedNo,
              timeMode,
              timeMode === 'relative' ? startedAt : 0,
            ]"
            class="h-[22px] cursor-default select-none items-center text-xs"
            :class="[
              COLUMNS,
              item.row?.no === captureStore.selectedNo
                ? 'bg-accent/20 text-text-primary'
                : item.slot % 2 === 1
                  ? 'bg-bg-secondary/40 hover:bg-bg-elevated'
                  : 'hover:bg-bg-elevated',
            ]"
            :data-no="item.row?.no"
            @click="select(item.row)"
          >
            <template v-if="item.row">
              <span class="text-right font-mono tabular-nums text-text-muted">{{
                item.row.no.toLocaleString()
              }}</span>
              <span class="font-mono tabular-nums text-text-secondary">{{
                formatRowTime(item.row.timestamp)
              }}</span>
              <span class="truncate font-mono text-text-primary">{{ item.row.src }}</span>
              <span class="truncate font-mono text-text-primary">{{ item.row.dst }}</span>
              <span class="truncate font-medium" :style="{ color: protocolColor(item.row) }">{{
                item.row.protocol
              }}</span>
              <span class="text-right font-mono tabular-nums text-text-secondary">{{
                item.row.length
              }}</span>
              <span class="truncate text-text-secondary" :title="item.row.info">{{
                item.row.info
              }}</span>
            </template>
          </div>
        </div>
      </div>
    </div>

    <!-- Scrolled away from the newest frames -->
    <Transition name="overlay">
      <button
        v-if="!captureStore.follow && total > 0"
        class="absolute bottom-3 left-1/2 flex -translate-x-1/2 items-center gap-1.5 rounded-full border border-border bg-bg-elevated/95 px-3 py-1 text-xs text-text-primary shadow-lg backdrop-blur transition-colors hover:bg-border"
        @click="list.showNewest"
      >
        <svg
          viewBox="0 0 16 16"
          class="h-3 w-3 text-text-secondary"
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
        >
          <path d="M8 3v9M4 8.5L8 12.5l4-4" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
        Jump to latest
      </button>
    </Transition>
  </div>
</template>
