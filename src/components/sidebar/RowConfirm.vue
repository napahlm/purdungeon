<script setup lang="ts">
import { onMounted, ref } from 'vue'

defineProps<{
  /** The word on the button that goes through with it: "Remove". */
  action: string
}>()

const emit = defineEmits<{ confirm: []; cancel: [] }>()

const keep = ref<HTMLButtonElement | null>(null)

// The question takes the place of the button that asked it, which had the
// focus. It goes to the answer that changes nothing.
onMounted(() => keep.value?.focus())
</script>

<!-- A question asked in the row itself, in place of the row's content,
     before something is taken away. Escape is "Keep". -->
<template>
  <div class="min-w-0 flex-1" @keydown.esc.stop="emit('cancel')">
    <p class="leading-relaxed text-text-secondary"><slot /></p>
    <div class="mt-1.5 flex items-center gap-3">
      <button
        type="button"
        class="text-alert underline decoration-alert/40 underline-offset-2 transition-colors hover:text-text-primary"
        @click="emit('confirm')"
      >
        {{ action }}
      </button>
      <button
        ref="keep"
        type="button"
        class="text-text-secondary transition-colors hover:text-text-primary"
        @click="emit('cancel')"
      >
        Keep
      </button>
    </div>
  </div>
</template>
