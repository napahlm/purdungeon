<script setup lang="ts">
defineProps<{
  /** The row is drawn raised (it is the one showing), so the backing under
   *  the buttons has to match it. */
  raised?: boolean
}>()
</script>

<!-- A row's buttons, laid over the end of its first line. They come in with
     the pointer or the keyboard, on a backing the colour of the row that
     fades the text beneath them out, so nothing in the row moves to make
     room. The buttons are `quiet` icon buttons; the row is a `group`. -->
<template>
  <div
    class="absolute right-2 top-1.5 flex items-center rounded-md transition"
    :class="
      raised
        ? 'group-has-[:focus-visible]:bg-bg-elevated group-has-[:focus-visible]:shadow-[-8px_0_6px_var(--color-bg-elevated)] group-hover:bg-bg-elevated group-hover:shadow-[-8px_0_6px_var(--color-bg-elevated)]'
        : 'group-has-[:focus-visible]:bg-bg-surface group-has-[:focus-visible]:shadow-[-8px_0_6px_var(--color-bg-surface)] group-hover:bg-bg-surface group-hover:shadow-[-8px_0_6px_var(--color-bg-surface)]'
    "
  >
    <slot />
  </div>
</template>
