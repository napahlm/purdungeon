<script setup lang="ts">
import Icon from '@/components/ui/Icon.vue'

defineProps<{
  /** What moving it moves, for a screen reader: "Move plant.pcapng". */
  label: string
  enabled: boolean
  /** Why the row cannot be moved, when it cannot. */
  hint: string
}>()

defineEmits<{ grab: [event: PointerEvent]; nudge: [step: -1 | 1] }>()
</script>

<!-- A row's handle: drag it, or press the arrow keys on it, to move the row.
     It keeps its place in the tab order when the row cannot move, so its
     tooltip can still say why. -->
<template>
  <button
    type="button"
    data-handle
    class="flex h-4 w-4 shrink-0 items-center justify-center rounded text-text-muted transition-colors"
    :class="
      enabled
        ? 'cursor-grab touch-none hover:text-text-primary active:cursor-grabbing'
        : 'cursor-default opacity-30'
    "
    :title="enabled ? 'Drag to move, or use the arrow keys' : hint"
    :aria-label="label"
    :aria-disabled="!enabled"
    @pointerdown="$emit('grab', $event)"
    @keydown.up.prevent="$emit('nudge', -1)"
    @keydown.down.prevent="$emit('nudge', 1)"
  >
    <Icon name="grip" />
  </button>
</template>
