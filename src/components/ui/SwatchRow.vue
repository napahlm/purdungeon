<script setup lang="ts">
import { nextTick, ref } from 'vue'
import { SWATCH_CHOICES, swatchLabel, type Swatch } from '@/ui/swatches'
import SwatchDot from './SwatchDot.vue'

const props = defineProps<{ modelValue: Swatch }>()

// `chosen` is a swatch clicked, or picked with Space or Enter: an answer,
// where an arrow key only moves along the row.
const emit = defineEmits<{ 'update:modelValue': [swatch: Swatch]; chosen: [swatch: Swatch] }>()

const row = ref<HTMLElement | null>(null)

/** Put the keyboard on the swatch that is picked. */
function focus() {
  row.value?.querySelector<HTMLElement>('[aria-checked="true"]')?.focus()
}

defineExpose({ focus })

function choose(swatch: Swatch) {
  emit('update:modelValue', swatch)
  emit('chosen', swatch)
}

/** The arrow keys move the choice along the row and around its ends, and
 *  the focus goes with it, as in any group of radio buttons. */
async function onKeydown(event: KeyboardEvent) {
  const forward = event.key === 'ArrowRight' || event.key === 'ArrowDown'
  const back = event.key === 'ArrowLeft' || event.key === 'ArrowUp'
  if (!forward && !back) return
  event.preventDefault()
  const count = SWATCH_CHOICES.length
  const at = SWATCH_CHOICES.indexOf(props.modelValue)
  emit('update:modelValue', SWATCH_CHOICES[(at + (forward ? 1 : -1) + count) % count])
  await nextTick()
  focus()
}
</script>

<!-- The colours a bubble can be given, no colour first: one of them is
     always picked. Each swatch is a 24 px target around a 12 px dot, so the
     row's first and last dots sit 6 px inside its edges, and whoever lays
     the row out may take those 6 px back to line the dots up with something.
     For that the keyboard's focus is shown around the dot, not around the
     target, where it would run over whatever the row was lined up with. -->
<template>
  <div ref="row" role="radiogroup" aria-label="Colour" class="flex gap-1" @keydown="onKeydown">
    <button
      v-for="swatch in SWATCH_CHOICES"
      :key="swatch ?? 'none'"
      type="button"
      role="radio"
      class="group/swatch flex h-6 w-6 shrink-0 items-center justify-center rounded focus-visible:outline-none!"
      :data-swatch="swatch ?? 'none'"
      :aria-checked="swatch === modelValue"
      :aria-label="swatchLabel(swatch)"
      :title="swatchLabel(swatch)"
      :tabindex="swatch === modelValue ? 0 : -1"
      @click="choose(swatch)"
    >
      <!-- The ring is the brightest neutral, as the selection is on the
           canvas: it reads around any of the colours and is none of them.
           With the keyboard on the swatch it is the accent, as every focus
           ring in the app is. -->
      <SwatchDot
        :swatch="swatch"
        class="outline-[1.5px] outline-offset-2 transition-colors group-focus-visible/swatch:outline-2 group-focus-visible/swatch:outline-accent"
        :class="
          swatch === modelValue
            ? 'outline-text-primary'
            : 'outline-transparent group-hover/swatch:outline-text-muted'
        "
      />
    </button>
  </div>
</template>
