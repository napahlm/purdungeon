<script setup lang="ts">
import { useTopologyStore } from '@/stores/topology'
import type { ViewMode } from '@/types/network'

const topology = useTopologyStore()

// Network first: what is there comes before how it maps onto the Purdue model.
const VIEWS: { id: ViewMode; label: string; title: string }[] = [
  { id: 'network', label: 'Network', title: 'Group devices by the network they sit in' },
  { id: 'purdue', label: 'Purdue levels', title: 'Group devices by their Purdue level' },
]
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
      <button
        v-for="group in topology.legend"
        :key="group.key"
        class="flex shrink-0 items-center gap-2 rounded-md px-2 py-1 text-left text-xs transition-colors hover:bg-bg-elevated"
        :class="topology.hiddenBands.has(group.key) ? 'text-text-muted' : 'text-text-secondary'"
        :title="`${topology.hiddenBands.has(group.key) ? 'Show' : 'Hide'} ${group.label}`"
        @click="topology.toggleBand(group.key)"
      >
        <span
          class="inline-block h-2 w-2 shrink-0 rounded-full transition-opacity"
          :style="{
            backgroundColor: group.color,
            opacity: topology.hiddenBands.has(group.key) ? 0.25 : 1,
          }"
        />
        <span
          class="min-w-0 flex-1 truncate"
          :class="{ 'line-through opacity-60': topology.hiddenBands.has(group.key) }"
        >
          {{ group.label }}
        </span>
        <!-- How many devices a bubble has in view. The bands say so on the
             canvas, beside their names. -->
        <span v-if="group.count !== null" class="shrink-0 text-text-muted tabular-nums">
          {{ group.count }}
        </span>
      </button>
    </div>
  </div>
</template>
