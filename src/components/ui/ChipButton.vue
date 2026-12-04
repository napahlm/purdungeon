<script setup lang="ts">
withDefaults(
  defineProps<{
    /** For a toggle, whether it is on. Leave out for a plain button. */
    pressed?: boolean
  }>(),
  // Absent must stay absent: a button that is no toggle has no pressed state.
  { pressed: undefined },
)
</script>

<!-- A small outlined button with a label, for an action that sits in a row
     of its kind. Its label is the same on and off, so nothing beside it moves
     when it is toggled. -->
<template>
  <button
    type="button"
    class="flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-1 text-xs whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-50"
    :class="
      pressed
        ? 'border-border-strong bg-bg-elevated text-text-primary'
        : 'border-border text-text-secondary hover:border-border-strong hover:text-text-primary'
    "
    :aria-pressed="pressed"
  >
    <slot />
  </button>
</template>
