<script setup lang="ts">
import Icon from './Icon.vue'
import type { IconName } from './icons'

withDefaults(
  defineProps<{
    icon: IconName
    /** What the button does: its tooltip, and its name for a screen reader. */
    label: string
    /** For a toggle, whether it is on. Leave out for a plain button. */
    pressed?: boolean
    /** Hovering warns: the button takes something away. */
    danger?: boolean
    /** Out of sight until the row it sits in (a `group`) is under the pointer
     *  or has the keyboard in it. A toggle that is on stays in sight: it is
     *  how the row says what state it is in. Keyboard focus, not any focus: a
     *  button keeps the focus after a click, and the row would never let go. */
    quiet?: boolean
    disabled?: boolean
  }>(),
  // Absent must stay absent: a button that is no toggle has no pressed state.
  { pressed: undefined },
)
</script>

<!-- A disabled button fades by its colour, not its opacity, which `quiet`
     uses to bring the button in and out. -->
<template>
  <button
    type="button"
    class="flex h-6 w-6 shrink-0 items-center justify-center rounded transition disabled:cursor-not-allowed"
    :class="[
      pressed
        ? 'text-accent disabled:text-accent/40'
        : 'text-text-muted disabled:text-text-muted/40',
      disabled ? '' : danger ? 'hover:text-alert' : 'hover:text-text-primary',
      quiet && !pressed
        ? 'opacity-0 focus-visible:opacity-100 group-hover:opacity-100 group-has-[:focus-visible]:opacity-100'
        : '',
    ]"
    :title="label"
    :aria-label="label"
    :aria-pressed="pressed"
    :disabled="disabled"
  >
    <Icon :name="icon" />
  </button>
</template>
