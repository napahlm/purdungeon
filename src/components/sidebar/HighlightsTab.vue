<script setup lang="ts">
import { computed, nextTick, ref, shallowRef } from 'vue'
import { useHighlightsStore } from '@/stores/highlights'
import { useTopologyStore } from '@/stores/topology'
import { humanizeError, useTauri } from '@/composables/useTauri'
import { hostLabel, type Host } from '@/types/network'
import type { Highlight } from '@/types/project'
import { compareAddresses } from '@/utils/search'
import Icon from '@/components/ui/Icon.vue'
import IconButton from '@/components/ui/IconButton.vue'
import InlineEdit from '@/components/ui/InlineEdit.vue'
import RowActions from './RowActions.vue'
import RowConfirm from './RowConfirm.vue'
import RowHandle from './RowHandle.vue'
import { useReorder } from './useReorder'
import { describeMembers, focusHostIds, highlightMembers } from './highlights'

const highlights = useHighlightsStore()
const topology = useTopologyStore()
const { setHostMark } = useTauri()

const problem = ref<string | null>(null)

/** Make a change, and say in words what went wrong if it did not take. */
async function attempt(action: () => Promise<unknown>) {
  problem.value = null
  try {
    await action()
  } catch (e) {
    problem.value = humanizeError(e instanceof Error ? e.message : String(e))
  }
}

// ── The list ────────────────────────────────────────────────────────────

const { listEl, draggingId, draft, start, move, end, nudge } = useReorder({
  ids: () => highlights.list.map((highlight) => highlight.id),
  enabled: () => highlights.list.length > 1,
  commit: (ids) => attempt(() => highlights.reorder(ids)),
})

interface Row {
  highlight: Highlight
  /** "3 devices · 2 connections", counting what is still in the project. */
  summary: string
  showing: boolean
  /** Clicks on the canvas are adding to it. */
  editing: boolean
}

const rows = computed<Row[]>(() => {
  let list = highlights.list
  if (draft.value) {
    // While a row is being dragged the list follows the hand.
    const byId = new Map(list.map((highlight) => [highlight.id, highlight]))
    list = draft.value.flatMap((id) => byId.get(id) ?? [])
  }
  return list.map((highlight) => ({
    highlight,
    summary: describeMembers(highlightMembers(highlight, topology.hostsById)),
    showing: highlights.activeId === highlight.id,
    editing: highlights.editingId === highlight.id,
  }))
})

/** Put the keyboard focus on a control of a row, once the row is drawn. */
async function focusIn(id: number, control: string) {
  await nextTick()
  listEl.value
    ?.querySelector<HTMLElement>(`[data-row="${id}"] [data-control="${control}"]`)
    ?.focus()
}

/** Show a highlight and bring what it picks out into view, or go back to
 *  the plain view if it is the one showing. */
function toggleShown(highlight: Highlight) {
  highlights.show(highlight.id)
  if (highlights.activeId !== highlight.id) return
  const ids = focusHostIds(highlightMembers(highlight, topology.hostsById))
  if (ids.length > 0) topology.focus(ids)
}

function toggleEditing(highlight: Highlight) {
  highlights.edit(highlights.editingId === highlight.id ? null : highlight.id)
}

// ── A new one ───────────────────────────────────────────────────────────

const naming = ref(false)
const newButton = ref<HTMLButtonElement | null>(null)

/** Enter makes it, named or not: the store has a name for one without. */
function create(name: string) {
  naming.value = false
  void attempt(() => highlights.create(name))
}

/** Leaving the field keeps a name that was typed and lets an empty one go. */
function leaveNaming(name: string) {
  if (name.trim() === '') naming.value = false
  else create(name)
}

async function stopNaming() {
  naming.value = false
  await nextTick()
  newButton.value?.focus()
}

// ── Renaming, the note, deleting ────────────────────────────────────────

// At most one row is being renamed, annotated or asked about at a time.
const renamingId = ref<number | null>(null)
const notingId = ref<number | null>(null)
const confirmingId = ref<number | null>(null)

function open(what: 'rename' | 'note' | 'remove', highlight: Highlight) {
  renamingId.value = what === 'rename' ? highlight.id : null
  notingId.value = what === 'note' ? highlight.id : null
  confirmingId.value = what === 'remove' ? highlight.id : null
}

function close(what: 'rename' | 'note' | 'remove', highlight: Highlight, refocus: boolean) {
  renamingId.value = null
  notingId.value = null
  confirmingId.value = null
  if (refocus) void focusIn(highlight.id, what)
}

function rename(highlight: Highlight, typed: string, refocus: boolean) {
  close('rename', highlight, refocus)
  const name = typed.trim()
  // A highlight always has a name: an emptied field leaves it as it was.
  if (name === '' || name === highlight.name) return
  void attempt(() => highlights.rename(highlight.id, name))
}

function saveNote(highlight: Highlight, typed: string, refocus: boolean) {
  close('note', highlight, refocus)
  const note = typed.trim()
  if (note === highlight.note) return
  void attempt(() => highlights.setNote(highlight.id, note))
}

function remove(highlight: Highlight) {
  confirmingId.value = null
  void attempt(() => highlights.remove(highlight.id))
}

function busyWith(id: number): boolean {
  return renamingId.value === id || notingId.value === id || confirmingId.value === id
}

// ── Devices greyed out or hidden ────────────────────────────────────────

// A device clicked leaves the list at once, ahead of the backend's answer.
// When the answer is in, whichever way it went, the list is the canvas's again.
const restoring = shallowRef(new Set<number>())

// Only devices the user marked themselves. One that is greyed or hidden
// because its file is has no mark of its own, and comes back with the file.
const marked = computed<Host[]>(() =>
  [...topology.hostsById.values()]
    .filter((host) => host.mark !== null && !restoring.value.has(host.id))
    .sort((a, b) => compareAddresses(a.ip_address ?? '', b.ip_address ?? '')),
)

// One at a time, in the order they were clicked: each refreshes the canvas
// when it lands, and two refreshes racing could leave the older one on screen.
let lastRestore: Promise<void> = Promise.resolve()

function restore(hosts: Host[]) {
  const ids = hosts.map((host) => host.id)
  restoring.value = new Set([...restoring.value, ...ids])
  lastRestore = lastRestore
    .then(() => attempt(() => setHostMark(ids, null)))
    .then(() => {
      const rest = new Set(restoring.value)
      for (const id of ids) rest.delete(id)
      restoring.value = rest
    })
}
</script>

<!-- Saved highlights: named sets of devices and connections to pull up
     again, one at a time. Below them, the devices the user greyed out or
     hid, each one click from coming back. -->
<template>
  <div class="flex min-h-0 flex-1 flex-col text-xs">
    <div class="border-b border-border px-3 py-2">
      <div class="flex h-6 items-center">
        <InlineEdit
          v-if="naming"
          value=""
          label="Name for the new highlight"
          placeholder="Name it, then press Enter"
          @save="create"
          @leave="leaveNaming"
          @cancel="stopNaming"
        />
        <button
          v-else
          ref="newButton"
          class="rounded-md bg-bg-elevated px-2.5 py-1 text-text-primary transition-colors hover:bg-border"
          title="Name a set of devices and connections, then click them on the canvas to fill it"
          @click="naming = true"
        >
          New highlight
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
      <p v-if="rows.length === 0" class="px-4 py-6 text-center leading-relaxed text-text-muted">
        No highlights yet: make one to pick out the devices and connections you want to show again.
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
          :key="row.highlight.id"
          :data-row="row.highlight.id"
          class="group relative flex gap-1.5 border-b border-border/50 py-2 pl-2 pr-3 transition-colors"
          :class="
            row.showing || draggingId === row.highlight.id
              ? 'bg-bg-elevated'
              : 'hover:bg-bg-surface has-[:focus-visible]:bg-bg-surface'
          "
        >
          <!-- The one showing: a bar down its edge, a filled dot, a raised row. -->
          <span
            v-if="row.showing"
            class="absolute inset-y-0 left-0 w-0.5 bg-accent"
            aria-hidden="true"
          />

          <!-- The whole row shows the highlight or stops showing it. The
               button lies under the row's text rather than around it, so the
               row's own buttons are not buttons inside a button. It is sized
               outright: a button does not stretch between its insets the way
               a block does. It stops short of the row's edges so that its
               focus ring is not cut off by the list's. -->
          <button
            v-if="!busyWith(row.highlight.id)"
            type="button"
            class="absolute left-1 top-1 h-[calc(100%-0.5rem)] w-[calc(100%-0.5rem)]"
            :aria-pressed="row.showing"
            :aria-label="`${row.showing ? 'Stop showing' : 'Show'} ${row.highlight.name}`"
            :title="
              row.showing
                ? `Showing ${row.highlight.name}. Click to go back to the plain view.`
                : `Show ${row.highlight.name} on the canvas`
            "
            @click="toggleShown(row.highlight)"
          />

          <RowHandle
            class="relative mt-0.5"
            :label="`Move ${row.highlight.name}`"
            :enabled="highlights.list.length > 1"
            hint="Nothing to rearrange yet"
            @grab="start($event, row.highlight.id)"
            @nudge="nudge(row.highlight.id, $event)"
          />

          <RowConfirm
            v-if="confirmingId === row.highlight.id"
            action="Delete"
            @confirm="remove(row.highlight)"
            @cancel="close('remove', row.highlight, true)"
          >
            Delete
            <span class="font-medium text-text-primary wrap-anywhere">{{ row.highlight.name }}</span
            >? The devices and connections it picks out stay as they are.
          </RowConfirm>

          <div
            v-else
            class="relative flex min-w-0 flex-1 items-start gap-2"
            :class="busyWith(row.highlight.id) ? '' : 'pointer-events-none'"
          >
            <span
              class="mt-1 flex h-3 w-3 shrink-0 items-center justify-center rounded-full border"
              :class="row.showing ? 'border-accent' : 'border-border-strong'"
              aria-hidden="true"
            >
              <span v-if="row.showing" class="h-1.5 w-1.5 rounded-full bg-accent" />
            </span>
            <div class="min-w-0 flex-1">
              <!-- A highlight being added to keeps that button in sight at the
                   end of the line, so the name stops short of it. -->
              <div
                class="flex h-5 items-center"
                :class="row.editing && !busyWith(row.highlight.id) ? 'pr-6' : ''"
              >
                <InlineEdit
                  v-if="renamingId === row.highlight.id"
                  :value="row.highlight.name"
                  label="Name for this highlight"
                  @save="rename(row.highlight, $event, true)"
                  @leave="rename(row.highlight, $event, false)"
                  @cancel="close('rename', row.highlight, true)"
                />
                <span v-else class="truncate font-medium text-text-primary">
                  {{ row.highlight.name }}
                </span>
              </div>
              <div class="mt-0.5 truncate leading-5 tabular-nums text-text-secondary">
                {{ row.summary }}
              </div>
              <InlineEdit
                v-if="notingId === row.highlight.id"
                class="mt-1"
                multiline
                :value="row.highlight.note"
                label="Note for this highlight"
                placeholder="What it shows and why"
                @save="saveNote(row.highlight, $event, true)"
                @leave="saveNote(row.highlight, $event, false)"
                @cancel="close('note', row.highlight, true)"
              />
              <p
                v-else-if="row.highlight.note"
                class="mt-1 leading-relaxed whitespace-pre-line text-text-secondary wrap-anywhere"
                :class="row.showing ? '' : 'line-clamp-2'"
              >
                {{ row.highlight.note }}
              </p>
            </div>
          </div>

          <RowActions
            v-if="!busyWith(row.highlight.id) && draggingId === null"
            :raised="row.showing"
          >
            <IconButton
              quiet
              danger
              icon="trash"
              data-control="remove"
              label="Delete this highlight"
              @click="open('remove', row.highlight)"
            />
            <IconButton
              quiet
              icon="note"
              data-control="note"
              :label="row.highlight.note ? 'Edit the note' : 'Add a note: what it shows and why'"
              @click="open('note', row.highlight)"
            />
            <IconButton
              quiet
              icon="pencil"
              data-control="rename"
              label="Rename"
              @click="open('rename', row.highlight)"
            />
            <IconButton
              quiet
              icon="pick"
              :pressed="row.editing"
              :label="
                row.editing
                  ? 'Adding to it. Click when you are done.'
                  : 'Add or remove devices and connections by clicking them on the canvas'
              "
              @click="toggleEditing(row.highlight)"
            />
          </RowActions>
        </li>
      </ul>

      <section class="px-3 pb-3 pt-4">
        <div class="flex items-baseline justify-between gap-3">
          <h3 class="font-medium uppercase tracking-wider text-text-muted">
            Greyed out and hidden
          </h3>
          <button
            v-if="marked.length > 0"
            class="shrink-0 text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
            title="Show every device as usual again"
            @click="restore(marked)"
          >
            Show all
          </button>
        </div>
        <p class="mt-1 leading-relaxed text-text-muted">
          {{
            marked.length > 0
              ? 'Click a device to show it as usual again.'
              : 'A device you grey out or hide from its panel is listed here, one click from coming back.'
          }}
        </p>
        <ul v-if="marked.length > 0" class="-mx-1.5 mt-1.5">
          <li v-for="host in marked" :key="host.id">
            <button
              class="flex w-full items-center gap-2 rounded-md px-1.5 py-1 text-left transition-colors hover:bg-bg-surface"
              :title="`Show ${hostLabel(host)} as usual again`"
              @click="restore([host])"
            >
              <Icon :name="host.mark === 'hidden' ? 'eyeOff' : 'dim'" class="text-text-muted" />
              <span class="min-w-0 flex-1 truncate font-mono text-text-secondary">
                {{ hostLabel(host) }}
              </span>
              <span class="shrink-0 text-text-muted">
                {{ host.mark === 'hidden' ? 'hidden' : 'greyed out' }}
              </span>
            </button>
          </li>
        </ul>
      </section>
    </div>
  </div>
</template>
