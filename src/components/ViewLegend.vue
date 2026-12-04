<script setup lang="ts">
import { nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { useTopologyStore } from '@/stores/topology'
import { useBubbleEditStore } from '@/stores/bubbleEdit'
import type { LegendGroup } from '@/types/canvas'
import type { ViewMode } from '@/types/network'
import { swatchCss } from '@/ui/swatches'
import { LEGEND_WIDTH } from '@/ui/layout'
import BubbleEditor from './BubbleEditor.vue'
import IconButton from './ui/IconButton.vue'

const topology = useTopologyStore()
const bubbleEdit = useBubbleEditStore()

// Network first: what is there comes before how it maps onto the Purdue model.
const VIEWS: { id: ViewMode; label: string; title: string }[] = [
  { id: 'network', label: 'Network', title: 'Group devices by the network they sit in' },
  { id: 'purdue', label: 'Purdue levels', title: 'Group devices by their Purdue level' },
]

/** What clicking a line does, and for a network with more than one range
 *  (IPv4 and IPv6 on the same link) the ranges its label leaves out. */
function rowTitle(group: LegendGroup): string {
  const action = `${topology.hiddenBands.has(group.key) ? 'Show' : 'Hide'} ${group.label}`
  return group.also.length > 0 ? `${action}\nAlso ${group.also.join(', ')}` : action
}

/** The colour of a line's dot: the one a network's bubble was given, or is
 *  being tried in, else the view's own for the group. */
function dotColor(group: LegendGroup): string {
  const swatch = bubbleEdit.colorOf({ key: group.key, color: group.swatch })
  return swatch ? swatchCss(swatch) : group.color
}

// ── Naming and colouring a network from its line ─────────────────────────

/** Whether a line's editor is open under it. The line stays lit for as
 *  long as it is, to say whose editor that is. */
function editing(group: LegendGroup): boolean {
  return bubbleEdit.open?.place === 'legend' && bubbleEdit.open.key === group.key
}

// The editor opens under the line it was asked for from, as wide as the
// line. The list scrolls and, during a live capture, grows: the editor
// keeps to its line, and to the list's edge when the line is scrolled away.
const card = ref<HTMLElement | null>(null)
const list = ref<HTMLElement | null>(null)
const editorTop = ref(0)
const EDITOR_GAP = 2

function lineOf(key: string): HTMLElement | null {
  const lines = list.value?.querySelectorAll<HTMLElement>('[data-line]') ?? []
  return [...lines].find((line) => line.dataset.line === key) ?? null
}

function placeEditor() {
  const edit = bubbleEdit.open
  const box = card.value
  const scroller = list.value
  if (!edit || edit.place !== 'legend' || !box || !scroller) return
  const line = lineOf(edit.key)
  if (!line) return
  const within = scroller.getBoundingClientRect()
  const bottom = Math.max(within.top, Math.min(within.bottom, line.getBoundingClientRect().bottom))
  // Measured from inside the card's border, where it is positioned from.
  editorTop.value = Math.round(
    bottom - box.getBoundingClientRect().top - box.clientTop + EDITOR_GAP,
  )
}

watch(
  () => [bubbleEdit.open, topology.legend],
  async () => {
    // Where its line is now, and again once the lines have been redrawn.
    placeEditor()
    await nextTick()
    placeEditor()
  },
)

onMounted(() => window.addEventListener('resize', placeEditor))
onUnmounted(() => window.removeEventListener('resize', placeEditor))
</script>

<template>
  <div
    ref="card"
    class="relative flex flex-col gap-1.5 rounded-lg border border-border bg-bg-secondary/90 p-1.5 backdrop-blur"
    :style="{ width: `${LEGEND_WIDTH}px` }"
  >
    <!-- View switch: the same devices grouped by network, or by Purdue level -->
    <div class="flex items-center gap-0.5 rounded-lg border border-border bg-bg-primary/60 p-0.5">
      <button
        v-for="view in VIEWS"
        :key="view.id"
        class="flex-1 rounded-md px-2.5 py-0.5 text-xs whitespace-nowrap transition-colors"
        :class="
          topology.viewMode === view.id
            ? 'bg-bg-elevated text-text-primary'
            : 'text-text-muted hover:text-text-secondary'
        "
        :title="view.title"
        @click="topology.setViewMode(view.id)"
      >
        {{ view.label }}
      </button>
    </div>

    <!-- What the active view groups the devices into: the network view's
         bubbles, the Purdue view's bands. Click one to hide it. A long list
         of networks scrolls inside the card instead of running off the
         window. The padding, taken back by the negative margin, keeps a
         row's focus ring from being clipped by the scroll box. -->
    <div
      v-if="topology.legend.length"
      ref="list"
      class="-m-1 flex max-h-[40vh] flex-col gap-0.5 overflow-y-auto p-1"
      @scroll="placeEditor"
    >
      <div
        v-for="group in topology.legend"
        :key="group.key"
        :data-line="group.key"
        class="group relative flex shrink-0 items-center gap-2 rounded-md px-2 py-1 text-xs transition-colors hover:bg-bg-elevated has-[:focus-visible]:bg-bg-elevated"
        :class="[
          topology.hiddenBands.has(group.key) ? 'text-text-muted' : 'text-text-secondary',
          editing(group) ? 'bg-bg-elevated' : '',
        ]"
      >
        <!-- The whole line hides its group or shows it again. The button
             lies under the line's text rather than around it, so the switch
             the outside's line carries is not a button inside a button. -->
        <button
          type="button"
          class="absolute inset-0 h-full w-full rounded-md"
          :aria-pressed="!topology.hiddenBands.has(group.key)"
          :aria-label="`Show ${group.label}`"
          :title="rowTitle(group)"
          @click="topology.toggleBand(group.key)"
        />
        <span
          class="pointer-events-none relative inline-block h-2 w-2 shrink-0 rounded-full transition-opacity"
          :data-swatch="bubbleEdit.colorOf({ key: group.key, color: group.swatch }) ?? undefined"
          :style="{
            backgroundColor: dotColor(group),
            opacity: topology.hiddenBands.has(group.key) ? 0.25 : 1,
          }"
        />
        <div class="pointer-events-none relative flex min-w-0 flex-1 items-center">
          <span
            class="min-w-0 flex-1 truncate"
            :class="{ 'line-through opacity-60': topology.hiddenBands.has(group.key) }"
          >
            {{ group.label }}
          </span>
          <!-- A network can be named and coloured from its line, as from
               its title on the canvas. Out of sight until the line is under
               the pointer or has the keyboard in it, and then over the end
               of the name, not beside it: a long name keeps the whole width
               of the line for as long as nobody is pointing at it. It lies
               on the line's own lit background, which fades in ahead of it
               over the name. -->
          <IconButton
            v-if="group.network"
            class="pointer-events-auto absolute top-1/2 right-0 -translate-y-1/2 bg-bg-elevated before:pointer-events-none before:absolute before:inset-y-0 before:right-full before:w-3 before:bg-linear-to-r before:from-transparent before:to-bg-elevated before:content-['']"
            icon="pencil"
            quiet
            data-edit
            aria-haspopup="dialog"
            :label="`Name and colour ${group.label}`"
            @click="bubbleEdit.begin(group.key, 'legend')"
          />
        </div>
        <!-- The outside is one node or a bubble of every address: the
             switch between the two. -->
        <IconButton
          v-if="group.fold"
          data-fold
          class="relative -my-1"
          :icon="group.fold === 'folded' ? 'expand' : 'collapse'"
          :label="
            group.fold === 'folded'
              ? 'Show every outside address, in a bubble of their own'
              : 'Collapse the outside addresses into one node'
          "
          @click="topology.setCollapseExternal(group.fold === 'open')"
        />
        <!-- How many devices a bubble has in view. The bands say so on the
             canvas, beside their names. -->
        <span
          v-if="group.count !== null"
          class="pointer-events-none relative shrink-0 text-text-muted tabular-nums"
        >
          {{ group.count }}
        </span>
      </div>
    </div>

    <!-- Outside the list, which would cut it off where it scrolls. -->
    <BubbleEditor
      v-if="bubbleEdit.open?.place === 'legend'"
      class="absolute left-1.5 z-10"
      :style="{ top: `${editorTop}px` }"
    />
  </div>
</template>
