<script setup lang="ts">
import { computed, nextTick, ref, shallowRef } from 'vue'
import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import { humanizeError, useTauri } from '@/composables/useTauri'
import type { Display } from '@/types/network'
import { sourceName, type SourceInfo } from '@/types/project'
import IconButton from '@/components/ui/IconButton.vue'
import SelectMenu from '@/components/ui/SelectMenu.vue'
import InlineEdit from '@/components/ui/InlineEdit.vue'
import RowActions from './RowActions.vue'
import RowConfirm from './RowConfirm.vue'
import RowHandle from './RowHandle.vue'
import { useReorder } from './useReorder'
import {
  SORT_OPTIONS,
  arrangeFiles,
  directionLabel,
  fileFacts,
  fileOrigin,
  isLiveRun,
  orderToKeep,
  splitName,
  startsDescending,
  type FileFact,
  type FileSort,
  type SortKey,
} from './files'

const appStore = useAppStore()
const captureStore = useCaptureStore()
const { removeSource, reorderSources, setSourceDisplay, renameSource, pickAndLoadFiles } =
  useTauri()

// ── Changes ─────────────────────────────────────────────────────────────

const problem = ref<string | null>(null)

function report(e: unknown) {
  problem.value = humanizeError(e instanceof Error ? e.message : String(e))
}

// One change at a time, in the order they were asked for. Each refreshes
// the view when it lands, and two refreshes racing could leave the older
// answer on screen. A change that fails says so and lets the next one run.
let last: Promise<void> = Promise.resolve()

function apply(action: () => Promise<void>): Promise<void> {
  problem.value = null
  last = last.then(action).catch(report)
  return last
}

// What the user just asked of a file shows at once, ahead of the backend's
// answer, so hiding five files in a row is five clicks and no waiting. The
// entry is dropped when the answer is in, whichever way it went: the list is
// the backend's again.
type Asked = Partial<Pick<SourceInfo, 'display' | 'name'>>
const asked = shallowRef(new Map<number, Asked>())

function ask(id: number, change: Asked, action: () => Promise<void>): Promise<void> {
  const entry = { ...asked.value.get(id), ...change }
  asked.value = new Map(asked.value).set(id, entry)
  return apply(action).then(() => {
    // A later change to the same file has put its own entry in.
    if (asked.value.get(id) !== entry) return
    const rest = new Map(asked.value)
    rest.delete(id)
    asked.value = rest
  })
}

const files = computed<SourceInfo[]>(() =>
  appStore.files.map((file) => {
    const change = asked.value.get(file.id)
    return change ? { ...file, ...change } : file
  }),
)

// ── Sorting ─────────────────────────────────────────────────────────────

const sort = ref<FileSort>({ key: 'order', descending: false })

function sortBy(key: SortKey) {
  sort.value = { key, descending: startsDescending(key) }
}

function turnRound() {
  sort.value = { ...sort.value, descending: !sort.value.descending }
}

const sorted = computed(() => arrangeFiles(files.value, sort.value, captureStore.running))

// Files landing change the list under the hand; rearranging waits for them.
const adding = computed(() => appStore.loading)

/** Make the order the list is sorted in the project's own. */
async function keepOrder() {
  const ids = orderToKeep(
    appStore.files,
    sorted.value.map((file) => file.id),
    captureStore.running,
  )
  sort.value = { key: 'order', descending: false }
  await apply(() => reorderSources(ids))
}

// ── Reordering by hand ──────────────────────────────────────────────────

/** Rows held at the top: the capture in progress. */
const pinned = computed(
  () => sorted.value.filter((file) => isLiveRun(file, captureStore.running)).length,
)
const canReorder = computed(
  () => sort.value.key === 'order' && sorted.value.length - pinned.value > 1 && !adding.value,
)

const { listEl, draggingId, draft, start, move, end, nudge } = useReorder({
  ids: () => sorted.value.map((file) => file.id),
  enabled: () => canReorder.value,
  pinned: () => pinned.value,
  commit: (ids) =>
    apply(() => reorderSources(orderToKeep(appStore.files, ids, captureStore.running))),
})

// ── Rows ────────────────────────────────────────────────────────────────

interface Row {
  file: SourceInfo
  name: string
  /** The name in two parts, so a long one is cut in the middle. */
  head: string
  tail: string
  /** The capture in progress. */
  live: boolean
  /** The second line, in the groups that stay together when it breaks. */
  facts: FileFact[][]
  origin: string
}

const rows = computed<Row[]>(() => {
  let list = sorted.value
  if (draft.value) {
    // While a row is being dragged the list follows the hand.
    const byId = new Map(files.value.map((file) => [file.id, file]))
    list = draft.value.flatMap((id) => byId.get(id) ?? [])
  }
  return list.map((file) => {
    const name = sourceName(file)
    const [head, tail] = splitName(name)
    const live = isLiveRun(file, captureStore.running)
    return {
      file,
      name,
      head,
      tail,
      live,
      facts: fileFacts(file, live ? (appStore.liveCounts?.packet_count ?? 0) : null),
      origin: fileOrigin(file),
    }
  })
})

function handleHint(row: Row): string {
  if (row.live) return 'The capture in progress stays at the top'
  if (sort.value.key !== 'order') return 'Go back to your order to rearrange'
  if (adding.value) return 'Wait for the files being added'
  return 'Nothing to rearrange yet'
}

/** Put the keyboard focus on a control of a row, once the row is drawn. */
async function focusIn(id: number, control: string) {
  await nextTick()
  listEl.value
    ?.querySelector<HTMLElement>(`[data-row="${id}"] [data-control="${control}"]`)
    ?.focus()
}

// ── Hiding and greying ──────────────────────────────────────────────────

/** Hide and grey out are two switches over one state: turning one on turns
 *  the other off, and turning it off shows the file as usual. */
function toggle(file: SourceInfo, to: 'dimmed' | 'hidden') {
  const display: Display = file.display === to ? 'shown' : to
  void ask(file.id, { display }, () => setSourceDisplay(file.id, display))
}

// ── Renaming ────────────────────────────────────────────────────────────

const renamingId = ref<number | null>(null)

function startRenaming(file: SourceInfo) {
  confirmingId.value = null
  renamingId.value = file.id
}

function stopRenaming(file: SourceInfo, refocus: boolean) {
  renamingId.value = null
  if (refocus) void focusIn(file.id, 'rename')
}

function rename(file: SourceInfo, typed: string, refocus: boolean) {
  stopRenaming(file, refocus)
  const text = typed.trim()
  // Nothing, or the file's own name typed back, both mean no name of the
  // user's: the file goes by its own again.
  const name = text === '' || text === file.label ? null : text
  if (name === file.name) return
  void ask(file.id, { name }, () => renameSource(file.id, name))
}

// ── Removing ────────────────────────────────────────────────────────────

const confirmingId = ref<number | null>(null)
const removingId = ref<number | null>(null)

// The backend refuses to take a file out while an interface is feeding the
// project or files are landing in it.
const removeBlocked = computed(() =>
  captureStore.running
    ? 'Stop the live capture first'
    : adding.value
      ? 'Wait for the files being added'
      : removingId.value !== null
        ? 'Wait for the file being removed'
        : null,
)

function askRemove(file: SourceInfo) {
  renamingId.value = null
  confirmingId.value = file.id
}

function keep(file: SourceInfo) {
  confirmingId.value = null
  void focusIn(file.id, 'remove')
}

async function remove(file: SourceInfo) {
  confirmingId.value = null
  // A capture may have started while the question stood.
  if (removeBlocked.value !== null) {
    problem.value = `${removeBlocked.value}.`
    return
  }
  removingId.value = file.id
  await apply(() => removeSource(file.id))
  removingId.value = null
}

function addFiles() {
  problem.value = null
  pickAndLoadFiles().catch(report)
}
</script>

<!-- Every file and live run the network was put together from: hide one,
     grey it out, rename it, take it out, drag the list into an order of your
     own or sort it another way. -->
<template>
  <div class="flex min-h-0 flex-1 flex-col text-xs">
    <!-- Sort: the user's own order is one choice away, and so is keeping
         the one the list is sorted in. -->
    <div v-if="appStore.files.length > 1" class="border-b border-border px-3 py-2">
      <div class="flex items-center gap-2">
        <span class="text-text-muted">Sort</span>
        <SelectMenu
          align="left"
          :model-value="sort.key"
          :options="SORT_OPTIONS"
          @update:model-value="sortBy"
        />
        <IconButton
          v-if="sort.key !== 'order'"
          :icon="sort.descending ? 'arrowDown' : 'arrowUp'"
          :label="`${directionLabel(sort)}. Click to turn it round.`"
          @click="turnRound"
        />
      </div>
      <div
        v-if="sort.key !== 'order'"
        class="mt-1.5 flex items-baseline justify-between gap-3 text-text-secondary"
      >
        <span class="min-w-0 truncate">Your own order is unchanged.</span>
        <button
          class="shrink-0 text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-40"
          :disabled="adding"
          :title="
            adding ? 'Wait for the files being added' : 'Make this the order the project keeps'
          "
          @click="keepOrder"
        >
          Keep this order
        </button>
      </div>
    </div>

    <div
      v-if="problem"
      role="alert"
      class="flex items-start gap-2 border-b border-border py-1.5 pl-3 pr-1.5 text-alert"
    >
      <p class="min-w-0 flex-1 py-0.5 leading-relaxed wrap-anywhere">{{ problem }}</p>
      <IconButton icon="close" label="Dismiss" @click="problem = null" />
    </div>

    <div data-scroller class="min-h-0 flex-1 overflow-y-auto">
      <p v-if="rows.length === 0" class="px-4 py-8 text-center leading-relaxed text-text-muted">
        No files yet: drop files or a folder anywhere in this window.
      </p>

      <ul
        ref="listEl"
        :class="draggingId !== null ? 'cursor-grabbing select-none' : ''"
        @pointermove="move"
        @pointerup="end"
        @pointercancel="end"
        @lostpointercapture="end"
      >
        <li
          v-for="row in rows"
          :key="row.file.id"
          :data-row="row.file.id"
          class="group relative flex gap-1.5 border-b border-border/50 py-2 pl-2 pr-3 transition-colors"
          :class="[
            draggingId === row.file.id
              ? 'bg-bg-elevated'
              : 'hover:bg-bg-surface has-[:focus-visible]:bg-bg-surface',
            removingId === row.file.id ? 'opacity-50' : '',
          ]"
        >
          <RowHandle
            class="mt-0.5"
            :label="`Move ${row.name}`"
            :enabled="canReorder && !row.live"
            :hint="handleHint(row)"
            @grab="start($event, row.file.id)"
            @nudge="nudge(row.file.id, $event)"
          />

          <RowConfirm
            v-if="confirmingId === row.file.id"
            action="Remove"
            @confirm="remove(row.file)"
            @cancel="keep(row.file)"
          >
            Take <span class="font-mono text-text-primary wrap-anywhere">{{ row.name }}</span> out?
            What only this file showed goes with it.
          </RowConfirm>

          <div v-else class="min-w-0 flex-1">
            <!-- Line 1: the name, and LIVE beside it while it is being captured.
                 A state the file is in keeps its button in sight at the end of
                 the line, so the name stops short of it. -->
            <div
              class="flex h-5 items-center gap-1.5"
              :class="
                renamingId === row.file.id
                  ? ''
                  : row.file.display === 'hidden'
                    ? 'pr-6'
                    : row.file.display === 'dimmed'
                      ? 'pr-12'
                      : ''
              "
            >
              <InlineEdit
                v-if="renamingId === row.file.id"
                :value="row.name"
                :placeholder="row.file.label"
                label="Name for this file"
                mono
                stem
                @save="rename(row.file, $event, true)"
                @leave="rename(row.file, $event, false)"
                @cancel="stopRenaming(row.file, true)"
              />
              <template v-else>
                <span
                  class="flex min-w-0 font-mono"
                  :class="
                    row.file.display === 'hidden'
                      ? 'text-text-muted line-through opacity-70'
                      : row.file.display === 'dimmed'
                        ? 'text-text-muted'
                        : 'text-text-primary'
                  "
                  :title="row.origin"
                  @dblclick="startRenaming(row.file)"
                >
                  <span class="overflow-hidden text-ellipsis whitespace-pre">{{ row.head }}</span>
                  <span class="shrink-0 whitespace-pre">{{ row.tail }}</span>
                </span>
                <span
                  v-if="row.live"
                  class="flex shrink-0 items-center gap-1 text-[10px] font-semibold tracking-wider text-alert"
                  title="This capture is running"
                >
                  <span
                    class="h-1.5 w-1.5 animate-pulse rounded-full bg-alert motion-reduce:animate-none"
                  />
                  LIVE
                </span>
              </template>
            </div>

            <!-- Line 2: what it is, when it was taken, what it holds, its
                 size. It rarely fits on one line, so it breaks between its
                 two halves before it breaks inside one. Each fact carries
                 the dot before it, and the line is pulled left by a dot's
                 width under a clipping edge: however the facts wrap, no line
                 starts with a dot. -->
            <div
              class="mt-0.5 overflow-hidden leading-5 tabular-nums"
              :class="[
                row.file.display === 'shown' ? 'text-text-secondary' : 'text-text-muted',
                row.file.display === 'hidden' ? 'opacity-70' : '',
              ]"
            >
              <div class="-ml-3.5 flex flex-wrap">
                <span v-for="(group, at) in row.facts" :key="at" class="flex flex-wrap">
                  <span
                    v-for="(fact, index) in group"
                    :key="index"
                    class="whitespace-nowrap before:inline-block before:w-3.5 before:text-center before:text-text-muted before:content-['·']"
                    :class="fact.faint ? 'text-text-muted' : ''"
                    :title="fact.title"
                  >
                    {{ fact.text }}
                  </span>
                </span>
              </div>
            </div>
          </div>

          <!-- Where the row's buttons were, so the row keeps its height. -->
          <span
            v-if="removingId === row.file.id"
            class="absolute right-3 top-2 bg-bg-secondary pl-2 leading-5 text-text-muted group-hover:bg-bg-surface"
          >
            Removing…
          </span>

          <RowActions
            v-if="
              confirmingId !== row.file.id &&
              renamingId !== row.file.id &&
              removingId !== row.file.id &&
              draggingId === null
            "
          >
            <IconButton
              quiet
              danger
              icon="trash"
              data-control="remove"
              :label="
                removeBlocked
                  ? `Take this file out. ${removeBlocked}.`
                  : 'Take this file out of the project'
              "
              :disabled="removeBlocked !== null"
              @click="askRemove(row.file)"
            />
            <IconButton
              quiet
              icon="pencil"
              data-control="rename"
              label="Rename (or double-click the name)"
              @click="startRenaming(row.file)"
            />
            <IconButton
              quiet
              icon="dim"
              :pressed="row.file.display === 'dimmed'"
              :label="
                row.file.display === 'dimmed'
                  ? 'Greyed out. Click to show it as usual again.'
                  : 'Grey out on the canvas, with what only this file knows'
              "
              @click="toggle(row.file, 'dimmed')"
            />
            <IconButton
              quiet
              :icon="row.file.display === 'hidden' ? 'eyeOff' : 'eye'"
              :pressed="row.file.display === 'hidden'"
              :label="
                row.file.display === 'hidden'
                  ? 'Hidden. Click to show it on the canvas again.'
                  : 'Hide on the canvas, with what only this file knows'
              "
              @click="toggle(row.file, 'hidden')"
            />
          </RowActions>
        </li>
      </ul>
    </div>

    <div class="flex items-center gap-2.5 border-t border-border px-3 py-2">
      <button
        class="shrink-0 rounded-md bg-bg-elevated px-2.5 py-1 text-text-primary transition-colors hover:bg-border disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-bg-elevated"
        :disabled="captureStore.running"
        :title="
          captureStore.running
            ? 'Stop the live capture first'
            : 'Add captures, scan results or device tables'
        "
        @click="addFiles"
      >
        Add files…
      </button>
      <span class="min-w-0 truncate text-text-muted">or drop them anywhere</span>
    </div>
  </div>
</template>
