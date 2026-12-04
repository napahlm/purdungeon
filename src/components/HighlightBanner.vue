<script setup lang="ts">
import { useHighlightsStore } from '@/stores/highlights'

const highlights = useHighlightsStore()
</script>

<!-- While a highlight is being added to, clicks on the canvas mean something
     else than usual. This bar says so for as long as they do, and ends it. -->
<template>
  <Transition name="overlay">
    <div
      v-if="highlights.editing"
      role="status"
      class="pointer-events-auto flex max-w-full min-w-64 items-center gap-3 rounded-lg border border-accent/60 bg-bg-secondary/90 py-1.5 pl-3 pr-1.5 text-xs text-text-secondary shadow-lg backdrop-blur"
    >
      <p class="min-w-0 leading-relaxed">
        Adding to
        <span
          class="inline-block max-w-56 truncate align-bottom font-medium text-text-primary"
          :title="highlights.editing.name"
          >{{ highlights.editing.name }}</span
        >: click devices and connections to add or remove them
      </p>
      <button
        class="shrink-0 rounded-md bg-accent px-2.5 py-1 font-medium text-bg-primary transition-colors hover:bg-accent-dim"
        title="Finish adding (Esc)"
        @click="highlights.edit(null)"
      >
        Done
      </button>
    </div>
  </Transition>
</template>
