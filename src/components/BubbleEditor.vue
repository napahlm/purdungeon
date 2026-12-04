<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { useBubbleEditStore } from '@/stores/bubbleEdit'
import SwatchRow from './ui/SwatchRow.vue'

const edit = useBubbleEditStore()

const root = ref<HTMLElement | null>(null)
const field = ref<HTMLInputElement | null>(null)
// What had the focus when the editor opened: the button in the legend, when
// it was opened from the keyboard there.
let opener: HTMLElement | null = null

/** Closed from the keyboard, the editor gives the focus back to where it
 *  came from, if that is still there. */
function handBack() {
  if (opener?.isConnected) opener.focus()
}

/** Enter saves, unless it is the Enter that ends a composed character. The
 *  editor stays when the project refuses the change. */
async function submit(event: KeyboardEvent) {
  if (event.isComposing) return
  event.preventDefault()
  if (await edit.commit()) handBack()
}

/** Anything done outside the editor keeps what is in it, as leaving a
 *  field does everywhere else in the app. */
function leave() {
  void edit.commit()
}

function onPointerDown(event: PointerEvent) {
  if (!root.value?.contains(event.target as Node | null)) leave()
}

function onFocusOut(event: FocusEvent) {
  // The focus going nowhere is the window losing it, or a press on
  // something that takes none; only its going elsewhere is leaving.
  const to = event.relatedTarget as Node | null
  if (to && !root.value?.contains(to)) leave()
}

/** Escape cancels, wherever the focus is while the editor is open, and is
 *  the editor's alone: the window's own would go on to clear the selection
 *  on the canvas. One that only drops a character being composed is not. */
function onKeydown(event: KeyboardEvent) {
  if (event.key !== 'Escape' || event.isComposing) return
  event.preventDefault()
  event.stopPropagation()
  edit.cancel()
  handBack()
}

/** A press on a swatch or beside one leaves the keyboard in the name: pick
 *  a colour, go on typing, press Enter. */
function keepFocus(event: MouseEvent) {
  if (event.target !== field.value) event.preventDefault()
}

onMounted(() => {
  const focused = document.activeElement
  opener = focused instanceof HTMLElement && focused !== document.body ? focused : null
  field.value?.focus()
  field.value?.select()
  document.addEventListener('pointerdown', onPointerDown, true)
  window.addEventListener('keydown', onKeydown, true)
})

onUnmounted(() => {
  document.removeEventListener('pointerdown', onPointerDown, true)
  window.removeEventListener('keydown', onKeydown, true)
})
</script>

<!-- The name and the colour of a network's bubble, edited where the bubble
     is: a field that stands where its name does, and the swatches under it.
     Nothing else, and no button to save with: Enter or a click anywhere
     else keeps what is here, Escape drops it. It is as wide as a line of
     the legend, which it also opens under. -->
<template>
  <div
    v-if="edit.open"
    ref="root"
    role="dialog"
    class="w-[226px] rounded-lg border border-border bg-bg-elevated p-2 shadow-lg"
    :aria-label="`Name and colour of ${edit.open.cidr}`"
    :aria-busy="edit.saving"
    @keydown.enter="submit"
    @mousedown="keepFocus"
    @focusout="onFocusOut"
  >
    <!-- The focus ring every field in the app gets is its outline, and its
         corners are that ring's: the field has the focus for as long as it
         is there. -->
    <input
      ref="field"
      v-model="edit.name"
      type="text"
      class="block h-7 w-full min-w-0 rounded border border-border-strong bg-bg-primary px-2 text-xs text-text-primary placeholder:text-text-muted"
      maxlength="80"
      spellcheck="false"
      autocomplete="off"
      aria-label="Name"
      :placeholder="edit.open.cidr"
    />
    <!-- The margins take back what a swatch's target adds around its dot,
         so the dots line up with the field and sit 8 px from it and from
         the card's edge, as the field does. -->
    <SwatchRow v-model="edit.color" class="-mx-1.5 mt-0.5 -mb-1.5" />
    <p v-if="edit.problem" role="alert" class="mt-2 text-xs leading-relaxed text-alert">
      {{ edit.problem }}
    </p>
  </div>
</template>
