<script setup lang="ts">
import { computed } from 'vue'
import { findingKey, useTopologyStore } from '@/stores/topology'
import { SEVERITY_COLOR, severitySummary } from './findings'

const topology = useTopologyStore()

const summary = computed(() => severitySummary(topology.shownFindings))
</script>

<!-- What to look at first: the findings, most of which point at a device or
     a conversation to open. -->
<template>
  <div class="flex min-h-0 flex-1 flex-col">
    <div class="border-b border-border px-4 py-3">
      <h2 class="text-sm font-semibold text-text-primary">What to look at</h2>
      <p class="mt-0.5 text-xs text-text-muted">
        {{ topology.shownFindings.length ? summary : 'Nothing flagged in this network' }}
      </p>
    </div>

    <div class="flex-1 overflow-y-auto">
      <button
        v-for="finding in topology.shownFindings"
        :key="findingKey(finding)"
        class="block w-full border-b border-border/50 px-4 py-3 text-left transition-colors"
        :class="
          topology.activeFindingKey === findingKey(finding)
            ? 'bg-bg-elevated'
            : 'hover:bg-bg-surface'
        "
        @click="topology.toggleFinding(finding)"
      >
        <div class="flex items-start gap-2.5">
          <span
            class="mt-1.25 inline-block h-2 w-2 shrink-0 rounded-full"
            :class="SEVERITY_COLOR[finding.severity]"
          />
          <div class="min-w-0">
            <div class="text-sm leading-snug text-text-primary">
              {{ finding.title }}
            </div>
            <div class="mt-1 text-xs leading-relaxed text-text-secondary">
              {{ finding.detail }}
            </div>
          </div>
        </div>
      </button>
      <!-- What the Purdue mapping adds is kept for the view that shows it. -->
      <button
        v-if="topology.levelFindingCount > 0"
        class="block w-full px-4 py-3 text-left text-xs leading-relaxed text-text-muted transition-colors hover:text-text-primary"
        @click="topology.setViewMode('purdue')"
      >
        {{ topology.levelFindingCount }}
        {{ topology.levelFindingCount === 1 ? 'more is' : 'more are' }} about Purdue levels.
        <span class="text-accent underline decoration-accent/40 underline-offset-2">
          Show the Purdue levels view
        </span>
      </button>
    </div>
  </div>
</template>
