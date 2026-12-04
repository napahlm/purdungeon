<script setup lang="ts">
import { useTopologyStore } from '@/stores/topology'
import type { LegendGroup } from '@/types/canvas'
import type { ViewMode } from '@/types/network'
import IconButton from './ui/IconButton.vue'

const topology = useTopologyStore()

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
</script>

<template>
  <div
    class="flex w-60 flex-col gap-1.5 rounded-lg border border-border bg-bg-secondary/90 p-1.5 backdrop-blur"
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
      class="-m-1 flex max-h-[40vh] flex-col gap-0.5 overflow-y-auto p-1"
    >
      <div
        v-for="group in topology.legend"
        :key="group.key"
        class="group relative flex shrink-0 items-center gap-2 rounded-md px-2 py-1 text-xs transition-colors hover:bg-bg-elevated has-[:focus-visible]:bg-bg-elevated"
        :class="topology.hiddenBands.has(group.key) ? 'text-text-muted' : 'text-text-secondary'"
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
          :style="{
            backgroundColor: group.color,
            opacity: topology.hiddenBands.has(group.key) ? 0.25 : 1,
          }"
        />
        <span
          class="pointer-events-none relative min-w-0 flex-1 truncate"
          :class="{ 'line-through opacity-60': topology.hiddenBands.has(group.key) }"
        >
          {{ group.label }}
        </span>
        <!-- The outside is one node or a bubble of every address: the
             switch between the two. -->
        <IconButton
          v-if="group.fold"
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
  </div>
</template>
