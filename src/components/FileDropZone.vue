<script setup lang="ts">
import { computed } from 'vue'
import { useTauri } from '@/composables/useTauri'
import { useAppStore } from '@/stores/app'

const appStore = useAppStore()
const { pickAndLoadFiles, loadSampleCaptures } = useTauri()

// Drag-drop events are handled at the app root; this only mirrors the hover.
// Loading and error feedback live in LoadingOverlay.
const hovering = computed(() => appStore.dragHovering)
</script>

<template>
  <div
    class="flex h-full w-full flex-col items-center justify-center transition-colors duration-200"
    :class="hovering ? 'bg-bg-secondary' : ''"
  >
    <div class="flex flex-col items-center gap-8">
      <!-- Hook for artwork above the title on the start screen. -->
      <slot name="art" />
      <div class="flex flex-col items-center gap-2 text-center">
        <h1 class="text-2xl font-semibold tracking-tight text-text-primary">purdungeon</h1>
        <p class="text-sm text-text-secondary">
          See the OT network inside the files you already have.
        </p>
      </div>

      <div
        class="flex w-[28rem] flex-col items-center gap-4 rounded-2xl border border-dashed px-10 py-12 transition-colors duration-200"
        :class="hovering ? 'border-accent bg-bg-secondary' : 'border-border-strong'"
      >
        <svg
          viewBox="0 0 24 24"
          class="h-10 w-10"
          :class="hovering ? 'text-accent' : 'text-text-muted'"
          fill="none"
          stroke="currentColor"
          stroke-width="1.5"
        >
          <path
            stroke-linecap="round"
            stroke-linejoin="round"
            d="M12 16V4m0 0L8 8m4-4 4 4M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"
          />
        </svg>
        <p class="text-sm text-text-secondary">Drop files or a folder, in any mix</p>
        <p class="text-center text-xs leading-relaxed text-text-muted">
          Captures · nmap, Nessus and masscan results · ARP tables · CSV inventories<br />
          Everything stitches into one network
        </p>
        <button
          class="mt-2 rounded-lg bg-bg-elevated px-4 py-1.5 text-sm text-text-primary transition-colors hover:bg-border"
          @click="pickAndLoadFiles"
        >
          Choose files
        </button>
      </div>

      <p class="text-xs text-text-muted">
        Nothing at hand?
        <button
          class="text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
          @click="loadSampleCaptures"
        >
          Open the sample captures
        </button>
        <span class="mx-1.5 text-border-strong">·</span>
        <button
          class="text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
          @click="appStore.activeView = 'capture'"
        >
          Capture live traffic
        </button>
      </p>
    </div>
  </div>
</template>
