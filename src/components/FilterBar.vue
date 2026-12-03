<script setup lang="ts">
import { computed } from 'vue'
import { useTopologyStore } from '@/stores/topology'
import { PROTO_COLORS, PROTO_FAMILY_LABELS } from '@/canvas/palette'
import { UI } from '@/ui/tokens'

const topology = useTopologyStore()

// A session of scan results alone has no traffic to filter and may have no
// routes either: then there is nothing to offer and no bar to draw.
const hasAnything = computed(
  () =>
    topology.presentFamilies.length > 0 ||
    topology.crossZoneCount > 0 ||
    topology.routeLinks.length > 0,
)
</script>

<template>
  <div
    v-if="hasAnything"
    class="flex items-center gap-1.5 rounded-lg border border-border bg-bg-secondary/90 px-2 py-1.5 backdrop-blur"
  >
    <!-- Protocol families -->
    <button
      v-for="family in topology.presentFamilies"
      :key="family"
      class="flex items-center gap-1.5 rounded-md px-2 py-1 text-xs transition-colors"
      :class="
        topology.hiddenFamilies.has(family)
          ? 'text-text-muted hover:text-text-secondary'
          : 'bg-bg-elevated text-text-primary'
      "
      :title="
        topology.hiddenFamilies.has(family)
          ? `Show ${PROTO_FAMILY_LABELS[family]} traffic`
          : `Hide ${PROTO_FAMILY_LABELS[family]} traffic`
      "
      @click="topology.toggleFamily(family)"
    >
      <span
        class="inline-block h-2 w-2 rounded-full transition-opacity"
        :style="{
          backgroundColor: PROTO_COLORS[family],
          opacity: topology.hiddenFamilies.has(family) ? 0.3 : 1,
        }"
      />
      {{ PROTO_FAMILY_LABELS[family] }}
    </button>

    <div v-if="topology.crossZoneCount > 0" class="mx-1 h-4 w-px bg-border" />

    <!-- Cross-zone toggle -->
    <button
      v-if="topology.crossZoneCount > 0"
      class="flex items-center gap-1.5 rounded-md px-2 py-1 text-xs transition-colors"
      :class="
        topology.crossZoneOnly
          ? 'bg-bg-elevated text-text-primary'
          : 'text-text-secondary hover:text-text-primary'
      "
      title="Show only conversations that cross a Purdue boundary"
      @click="topology.crossZoneOnly = !topology.crossZoneOnly"
    >
      <span class="inline-block h-2 w-2 rounded-full" :style="{ backgroundColor: UI.alert }" />
      Cross-zone · {{ topology.crossZoneCount }}
    </button>

    <div
      v-if="
        topology.routeLinks.length > 0 &&
        (topology.presentFamilies.length > 0 || topology.crossZoneCount > 0)
      "
      class="mx-1 h-4 w-px bg-border"
    />

    <!-- Traced routes: topology from scans, never traffic -->
    <button
      v-if="topology.routeLinks.length > 0"
      class="flex items-center gap-1.5 rounded-md px-2 py-1 text-xs transition-colors"
      :class="
        topology.showRoutes
          ? 'bg-bg-elevated text-text-primary'
          : 'text-text-muted hover:text-text-secondary'
      "
      :title="
        topology.showRoutes
          ? 'Hide the routes scans traced between devices'
          : 'Show the routes scans traced between devices (not traffic)'
      "
      @click="topology.showRoutes = !topology.showRoutes"
    >
      <svg viewBox="0 0 14 4" class="h-1 w-3.5" aria-hidden="true">
        <path
          d="M1 2h12"
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
          stroke-linecap="round"
          stroke-dasharray="0.1 3.9"
          :opacity="topology.showRoutes ? 1 : 0.4"
        />
      </svg>
      Routes · {{ topology.routeLinks.length }}
    </button>
  </div>
</template>
