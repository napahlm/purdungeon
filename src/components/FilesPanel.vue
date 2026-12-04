<script setup lang="ts">
import { computed, ref } from 'vue'
import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import { humanizeError, useTauri } from '@/composables/useTauri'
import type { SourceInfo } from '@/types/project'
import { formatBytes } from '@/utils/format'

const appStore = useAppStore()
const captureStore = useCaptureStore()
const { removeSource, reorderSources, pickAndLoadFiles } = useTauri()

// `order` is the user's own arrangement, the one the project keeps. The
// others only change how the list reads until one is kept as the order.
type SortKey = 'order' | 'name' | 'type' | 'taken' | 'contains' | 'size' | 'added'
const sortKey = ref<SortKey>('order')
const descending = ref(false)

const COLUMNS: { key: Exclude<SortKey, 'order'>; label: string; numeric: boolean }[] = [
  { key: 'name', label: 'Name', numeric: false },
  { key: 'type', label: 'Type', numeric: false },
  { key: 'taken', label: 'Taken', numeric: false },
  { key: 'contains', label: 'Contains', numeric: true },
  { key: 'size', label: 'Size', numeric: true },
  { key: 'added', label: 'Added', numeric: false },
]

function isTraffic(file: SourceInfo): boolean {
  return file.kind === 'capture' || file.kind === 'live'
}

/** How much a file holds, in the unit its kind is counted in. */
function quantity(file: SourceInfo): number {
  return isTraffic(file) ? (file.frames?.packet_count ?? 0) : file.devices
}

function sortValue(file: SourceInfo, key: Exclude<SortKey, 'order'>): string | number {
  switch (key) {
    case 'name':
      return file.label.toLowerCase()
    case 'type':
      return file.format_label.toLowerCase()
    case 'taken':
      return file.started ?? 0
    case 'contains':
      return quantity(file)
    case 'size':
      return file.size ?? 0
    case 'added':
      return file.added
  }
}

// While a row is being dragged the list follows the hand, not the store.
const draft = ref<number[] | null>(null)

const rows = computed<SourceInfo[]>(() => {
  const files = appStore.files
  if (draft.value) {
    const byId = new Map(files.map((file) => [file.id, file]))
    return draft.value.flatMap((id) => byId.get(id) ?? [])
  }
  const key = sortKey.value
  if (key === 'order') return files
  const sign = descending.value ? -1 : 1
  return [...files].sort((a, b) => {
    const x = sortValue(a, key)
    const y = sortValue(b, key)
    return (x < y ? -1 : x > y ? 1 : 0) * sign
  })
})

function sortBy(key: Exclude<SortKey, 'order'>) {
  if (sortKey.value === key) {
    descending.value = !descending.value
  } else {
    sortKey.value = key
    // Text reads A to Z first; amounts and dates read largest and latest first.
    descending.value = key === 'contains' || key === 'size' || key === 'added' || key === 'taken'
  }
}

function backToOrder() {
  sortKey.value = 'order'
  descending.value = false
}

const sortedLabel = computed(
  () => COLUMNS.find((column) => column.key === sortKey.value)?.label.toLowerCase() ?? '',
)

// Changing the project waits for a running capture and for files landing.
const locked = computed(() => captureStore.running || appStore.loading)
const lockedReason = computed(() =>
  captureStore.running
    ? 'Stop the live capture first'
    : appStore.loading
      ? 'Wait for the files being added'
      : '',
)

const problem = ref<string | null>(null)

async function apply(action: () => Promise<void>) {
  problem.value = null
  try {
    await action()
  } catch (e) {
    problem.value = humanizeError(e instanceof Error ? e.message : String(e))
  }
}

/** Make the order the list is sorted in the project's own. */
async function keepOrder() {
  const ids = rows.value.map((file) => file.id)
  backToOrder()
  await apply(() => reorderSources(ids))
}

// ── Reordering by hand ──────────────────────────────────────────────────
//
// Pointer events rather than HTML drag and drop: the window's own file-drop
// handling takes over native drags on Windows.

const listEl = ref<HTMLElement | null>(null)
const draggingId = ref<number | null>(null)
const canReorder = computed(
  () => sortKey.value === 'order' && appStore.files.length > 1 && !locked.value,
)

function startDrag(event: PointerEvent, id: number) {
  if (!canReorder.value || event.button !== 0) return
  ;(event.currentTarget as HTMLElement).setPointerCapture(event.pointerId)
  draggingId.value = id
  draft.value = appStore.files.map((file) => file.id)
}

function onDrag(event: PointerEvent) {
  const order = draft.value
  if (draggingId.value === null || !order || !listEl.value) return
  const rowEls = [...listEl.value.querySelectorAll<HTMLElement>('[data-row]')]
  // The row the pointer is over; past either end counts as that end.
  let target = rowEls.findIndex((el) => event.clientY < el.getBoundingClientRect().bottom)
  if (target === -1) target = rowEls.length - 1
  const from = order.indexOf(draggingId.value)
  if (from === -1 || from === target) return
  const next = [...order]
  next.splice(target, 0, ...next.splice(from, 1))
  draft.value = next
}

async function endDrag() {
  const order = draft.value
  if (draggingId.value === null || !order) return
  draggingId.value = null
  const changed = order.some((id, index) => appStore.files[index]?.id !== id)
  // The store takes the new order before the draft lets go, so the row
  // never jumps back.
  if (changed) await apply(() => reorderSources(order))
  draft.value = null
}

/** The same move from the keyboard: arrows on the focused handle. */
async function nudge(id: number, step: -1 | 1) {
  if (!canReorder.value) return
  const order = appStore.files.map((file) => file.id)
  const from = order.indexOf(id)
  const to = from + step
  if (from === -1 || to < 0 || to >= order.length) return
  order.splice(to, 0, ...order.splice(from, 1))
  await apply(() => reorderSources(order))
}

// ── Removing ────────────────────────────────────────────────────────────

const confirmingId = ref<number | null>(null)
const removingId = ref<number | null>(null)

async function remove(file: SourceInfo) {
  confirmingId.value = null
  removingId.value = file.id
  await apply(() => removeSource(file.id))
  removingId.value = null
}

// ── Cells ───────────────────────────────────────────────────────────────

function plural(n: number, one: string): string {
  return `${n.toLocaleString()} ${n === 1 ? one : `${one}s`}`
}

function contains(file: SourceInfo): string {
  if (isTraffic(file)) return plural(quantity(file), 'packet')
  const devices = plural(file.devices, 'device')
  return file.services > 0 ? `${devices} · ${plural(file.services, 'open port')}` : devices
}

function day(ts: number): string {
  return new Date(ts * 1000).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  })
}

function clock(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

function taken(file: SourceInfo): string {
  if (file.started === null || file.started <= 0) return ''
  return `${day(file.started)}, ${clock(file.started)}`
}

function name(file: SourceInfo): string {
  return file.kind === 'live' ? `live: ${file.label}` : file.label
}

function origin(file: SourceInfo): string {
  if (file.kind === 'live') return 'Captured live on this interface'
  return file.path
    ? `${file.path}\nRead when it was added. The project keeps what it said, not the file.`
    : file.label
}

const GRID =
  'grid grid-cols-[1.25rem_minmax(9rem,1fr)_8.5rem_9.5rem_11rem_4.5rem_6.5rem_4.5rem] items-center gap-x-3'
</script>

<!-- Every file in the project: sort the list any way, drag it into an order
     of your own, take a file out again. -->
<template>
  <div class="fixed inset-0 z-30" @click="appStore.showFiles = false" />
  <div
    class="absolute left-4 top-11 z-40 mt-1 flex max-h-[75vh] w-[62rem] max-w-[calc(100vw-2rem)] flex-col overflow-hidden rounded-lg border border-border bg-bg-elevated shadow-lg"
  >
    <div class="flex items-baseline justify-between gap-4 border-b border-border px-4 py-3">
      <div class="min-w-0">
        <div class="text-xs font-medium uppercase tracking-wider text-text-muted">Files</div>
        <p class="mt-1 text-xs leading-relaxed text-text-secondary">
          Everything this network was put together from. The project keeps what each file said, so
          the files themselves can move or go.
        </p>
      </div>
      <button
        class="shrink-0 rounded-md bg-bg-secondary px-3 py-1 text-xs text-text-primary transition-colors hover:bg-border disabled:cursor-not-allowed disabled:opacity-40"
        :disabled="captureStore.running"
        :title="captureStore.running ? 'Stop the live capture first' : 'Add files or a folder'"
        @click="pickAndLoadFiles"
      >
        Add files…
      </button>
    </div>

    <p v-if="problem" class="border-b border-border px-4 py-2 text-xs leading-relaxed text-alert">
      {{ problem }}
    </p>

    <!-- Sorted by a column: the user's own order is one click away, and so
         is keeping this one. -->
    <div
      v-if="sortKey !== 'order'"
      class="flex items-center justify-between gap-3 border-b border-border bg-bg-secondary px-4 py-1.5 text-xs text-text-secondary"
    >
      <span>Sorted by {{ sortedLabel }}. Your own order is unchanged.</span>
      <span class="flex shrink-0 items-center gap-3">
        <button
          class="text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-40"
          :disabled="locked"
          :title="lockedReason"
          @click="keepOrder"
        >
          Keep this order
        </button>
        <button
          class="text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
          @click="backToOrder"
        >
          Back to my order
        </button>
      </span>
    </div>

    <div class="overflow-auto">
      <div class="min-w-[56rem]">
        <!-- Column heads: click to sort, again to turn it round. -->
        <div
          :class="GRID"
          class="sticky top-0 z-10 border-b border-border bg-bg-elevated px-4 py-1.5 text-xs text-text-muted"
        >
          <span />
          <button
            v-for="column in COLUMNS"
            :key="column.key"
            class="flex items-center gap-1 truncate transition-colors hover:text-text-primary"
            :class="[
              column.numeric ? 'justify-end text-right' : 'text-left',
              sortKey === column.key ? 'text-text-primary' : '',
            ]"
            :title="`Sort by ${column.label.toLowerCase()}`"
            @click="sortBy(column.key)"
          >
            {{ column.label }}
            <span v-if="sortKey === column.key" aria-hidden="true">{{
              descending ? '↓' : '↑'
            }}</span>
          </button>
          <span />
        </div>

        <p
          v-if="appStore.files.length === 0"
          class="px-4 py-8 text-center text-xs leading-relaxed text-text-muted"
        >
          No files yet. Drop files or a folder anywhere in this window.
        </p>

        <div ref="listEl">
          <div
            v-for="file in rows"
            :key="file.id"
            data-row
            :class="[
              GRID,
              draggingId === file.id ? 'bg-bg-secondary' : '',
              removingId === file.id ? 'opacity-50' : '',
            ]"
            class="border-b border-border/60 px-4 py-2 text-xs last:border-b-0"
          >
            <!-- Handle: drag, or arrow keys, to move the row -->
            <button
              class="flex h-5 w-5 items-center justify-center rounded text-text-muted transition-colors focus-visible:outline focus-visible:outline-1 focus-visible:outline-accent"
              :class="
                canReorder
                  ? 'cursor-grab touch-none hover:text-text-primary active:cursor-grabbing'
                  : 'cursor-default opacity-30'
              "
              :title="
                canReorder
                  ? 'Drag to move, or use the arrow keys'
                  : sortKey !== 'order'
                    ? 'Go back to your order to rearrange'
                    : lockedReason
              "
              :aria-label="`Move ${file.label}`"
              @pointerdown="startDrag($event, file.id)"
              @pointermove="onDrag"
              @pointerup="endDrag"
              @pointercancel="endDrag"
              @keydown.up.prevent="nudge(file.id, -1)"
              @keydown.down.prevent="nudge(file.id, 1)"
            >
              <svg viewBox="0 0 8 12" class="h-3 w-2" fill="currentColor" aria-hidden="true">
                <circle cx="2" cy="2" r="1" />
                <circle cx="6" cy="2" r="1" />
                <circle cx="2" cy="6" r="1" />
                <circle cx="6" cy="6" r="1" />
                <circle cx="2" cy="10" r="1" />
                <circle cx="6" cy="10" r="1" />
              </svg>
            </button>

            <template v-if="confirmingId === file.id">
              <span class="col-span-6 leading-relaxed text-text-secondary">
                Take <span class="font-mono text-text-primary">{{ name(file) }}</span> out? What
                only this file showed goes with it.
              </span>
              <span class="flex items-center justify-end gap-2">
                <button
                  class="text-alert underline decoration-alert/40 underline-offset-2 transition-colors hover:text-text-primary"
                  @click="remove(file)"
                >
                  Remove
                </button>
                <button
                  class="text-text-secondary transition-colors hover:text-text-primary"
                  @click="confirmingId = null"
                >
                  Keep
                </button>
              </span>
            </template>
            <template v-else>
              <span class="truncate font-mono text-text-primary" :title="origin(file)">
                {{ name(file) }}
              </span>
              <span class="truncate text-text-secondary">{{ file.format_label }}</span>
              <span
                class="truncate tabular-nums"
                :class="file.time_known ? 'text-text-secondary' : 'text-text-muted'"
                :title="
                  file.time_known
                    ? ''
                    : 'The file does not say when it was taken. This is the date of the file itself.'
                "
              >
                {{ taken(file) }}
              </span>
              <span class="truncate text-right tabular-nums text-text-secondary">
                {{ contains(file) }}
              </span>
              <span class="truncate text-right tabular-nums text-text-muted">
                {{ file.size === null ? '' : formatBytes(file.size) }}
              </span>
              <span class="truncate tabular-nums text-text-muted">{{ day(file.added) }}</span>
              <span class="flex justify-end">
                <span v-if="removingId === file.id" class="text-text-muted">Removing…</span>
                <button
                  v-else
                  class="text-text-muted transition-colors hover:text-alert disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:text-text-muted"
                  :disabled="locked || removingId !== null"
                  :title="locked ? lockedReason : 'Take this file out of the project'"
                  @click="confirmingId = file.id"
                >
                  Remove
                </button>
              </span>
            </template>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
