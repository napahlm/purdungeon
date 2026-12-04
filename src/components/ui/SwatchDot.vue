<script setup lang="ts">
import { swatchCss, type Swatch } from '@/ui/swatches'

defineProps<{ swatch: Swatch }>()
</script>

<!-- One of the colours a bubble can be given, as a dot. No colour is an
     empty ring struck through, in the neutral a bubble without one is drawn
     in: a choice like the others, not a gap in the row. Decoration only:
     whatever carries the dot says which colour it is. -->
<template>
  <span
    v-if="swatch"
    class="block h-3 w-3 shrink-0 rounded-full"
    :style="{ backgroundColor: swatchCss(swatch) }"
  />
  <svg
    v-else
    viewBox="0 0 12 12"
    class="block h-3 w-3 shrink-0 rounded-full text-text-secondary"
    fill="none"
    stroke="currentColor"
    stroke-width="1.5"
    stroke-linecap="round"
    aria-hidden="true"
  >
    <circle cx="6" cy="6" r="5.25" />
    <path d="M2.3 9.7l7.4-7.4" />
  </svg>
</template>
