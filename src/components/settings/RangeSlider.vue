<script setup lang="ts">
import { computed, nextTick } from 'vue'

const props = defineProps<{
  modelValue: number
  min: number
  max: number
  step: number
  /** Marked on the track, so the way back is always in sight. */
  defaultValue: number
  /** What the slider sets, for a screen reader. */
  label: string
  /** The value as it reads, where the bare number does not say it: "1.5×". */
  valueText?: string
}>()

const emit = defineEmits<{ 'update:modelValue': [value: number] }>()

/** The thumb's width in pixels, as the classes below draw it. In pixels,
 *  not in steps of the spacing scale: the mark has to sit exactly where the
 *  thumb's centre comes to rest. */
const THUMB = 14

/** Where the default lies along the track. The thumb's centre travels from
 *  half a thumb inside one end to half a thumb inside the other. */
const markAt = computed(() => {
  const share = (props.defaultValue - props.min) / (props.max - props.min)
  return `calc(${share * 100}% + ${(0.5 - share) * THUMB}px)`
})

function onInput(event: Event) {
  const input = event.target as HTMLInputElement
  emit('update:modelValue', Number(input.value))
  // Whoever holds the value may not take it as given: it can have limits
  // the track knows nothing of. The thumb then goes back to where the
  // value is, not left where it was dragged.
  void nextTick(() => {
    if (Number(input.value) !== props.modelValue) input.value = String(props.modelValue)
  })
}
</script>

<!-- A slider drawn the same in every webview, from the app's own colours.
     The tick on the track is the built-in value. Both engines the app runs
     in style a range by these pseudo-elements. -->
<template>
  <div class="relative flex h-5 items-center">
    <span
      class="pointer-events-none absolute top-1/2 h-[10px] w-px -translate-y-1/2 bg-text-muted"
      :style="{ left: markAt }"
      aria-hidden="true"
    />
    <input
      type="range"
      class="relative h-5 w-full cursor-pointer appearance-none bg-transparent [&::-webkit-slider-runnable-track]:h-[4px] [&::-webkit-slider-runnable-track]:rounded-full [&::-webkit-slider-runnable-track]:bg-border-strong [&::-webkit-slider-thumb]:-mt-[5px] [&::-webkit-slider-thumb]:h-[14px] [&::-webkit-slider-thumb]:w-[14px] [&::-webkit-slider-thumb]:appearance-none [&::-webkit-slider-thumb]:rounded-full [&::-webkit-slider-thumb]:bg-text-secondary [&::-webkit-slider-thumb]:transition-colors hover:[&::-webkit-slider-thumb]:bg-text-primary focus-visible:[&::-webkit-slider-thumb]:bg-text-primary"
      :min="min"
      :max="max"
      :step="step"
      :value="modelValue"
      :aria-label="label"
      :aria-valuetext="valueText"
      @input="onInput"
    />
  </div>
</template>
