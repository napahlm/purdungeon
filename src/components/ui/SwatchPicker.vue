<script setup lang="ts">
import { ref, watch } from 'vue'
import { swatchLabel, type Swatch } from '@/ui/swatches'
import SwatchDot from './SwatchDot.vue'
import SwatchRow from './SwatchRow.vue'

const props = defineProps<{
  modelValue: Swatch
  /** Whether the swatches are showing. The owner holds it, so that its own
   *  Escape can close them and nothing else. */
  open: boolean
  /** What is being coloured, for a screen reader. */
  label: string
}>()

const emit = defineEmits<{
  'update:modelValue': [swatch: Swatch]
  'update:open': [open: boolean]
}>()

const button = ref<HTMLButtonElement | null>(null)
const menu = ref<HTMLElement | null>(null)
const row = ref<InstanceType<typeof SwatchRow> | null>(null)
const at = ref({ left: 0, top: 0 })

// The swatches as they are laid out: eight 24 px targets and the gaps
// between them, in a card with its padding and border.
const MENU_WIDTH = 234
const MENU_HEIGHT = 38
const MENU_GAP = 4

/** Under the button and in line with its right edge, or above it where the
 *  window ends too soon below. In the window's own pixels: the list this
 *  sits in scrolls, and would cut the swatches off at its edge. */
function place() {
  const box = button.value?.getBoundingClientRect()
  if (!box) return
  const below = box.bottom + MENU_GAP
  const fits = below + MENU_HEIGHT <= window.innerHeight
  at.value = {
    left: Math.round(Math.max(MENU_GAP, box.right - MENU_WIDTH)),
    top: Math.round(fits ? below : box.top - MENU_GAP - MENU_HEIGHT),
  }
}

// Once the swatches are there, or gone: they are placed by where the button
// turned out to be, and the keyboard goes to the one that is picked.
watch(
  () => props.open,
  (open) => {
    if (open) {
      place()
      row.value?.focus()
      return
    }
    // The swatches took the focus away with them: back to the button.
    const focused = document.activeElement
    if (!focused?.isConnected || focused === document.body) button.value?.focus()
  },
  { flush: 'post' },
)

function close() {
  emit('update:open', false)
}

/** The keyboard moving on to something else leaves the swatches behind. */
function onFocusOut(event: FocusEvent) {
  const to = event.relatedTarget as Node | null
  if (to && !menu.value?.contains(to)) close()
}
</script>

<!-- A network's colour in a form: a button that shows it, and the swatches
     under it to pick another from. -->
<template>
  <div class="relative">
    <button
      ref="button"
      type="button"
      class="flex h-[34px] w-[34px] items-center justify-center rounded-md border border-border bg-bg-primary transition-colors hover:border-border-strong"
      aria-haspopup="true"
      :aria-expanded="open"
      :aria-label="`${label}: ${swatchLabel(modelValue)}`"
      :title="`Colour: ${swatchLabel(modelValue)}`"
      @click="emit('update:open', !open)"
    >
      <SwatchDot :swatch="modelValue" />
    </button>

    <template v-if="open">
      <div class="fixed inset-0 z-30" @click="close" />
      <div
        ref="menu"
        class="fixed z-40 rounded-lg border border-border bg-bg-elevated p-1.5 shadow-lg"
        :style="{ left: `${at.left}px`, top: `${at.top}px` }"
        @focusout="onFocusOut"
      >
        <SwatchRow
          ref="row"
          :model-value="modelValue"
          @update:model-value="emit('update:modelValue', $event)"
          @chosen="close"
        />
      </div>
    </template>
  </div>
</template>
