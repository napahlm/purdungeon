<script setup lang="ts">
import { iconShapes, type IconName } from './icons'

withDefaults(defineProps<{ name: IconName; size?: 'sm' | 'md' }>(), { size: 'sm' })
</script>

<!-- Decoration only: whatever carries the icon says what it means. -->
<template>
  <svg
    viewBox="0 0 16 16"
    class="shrink-0"
    :class="size === 'md' ? 'h-4 w-4' : 'h-3.5 w-3.5'"
    fill="none"
    stroke="currentColor"
    stroke-width="1.5"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <path
      v-for="(shape, index) in iconShapes(name)"
      :key="index"
      :d="shape.d"
      :fill="shape.solid ? 'currentColor' : 'none'"
      :stroke="shape.solid ? 'none' : 'currentColor'"
    />
  </svg>
</template>
