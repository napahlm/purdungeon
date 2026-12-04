<script setup lang="ts">
import { onMounted, ref } from 'vue'

const props = defineProps<{
  /** The text to start from. */
  value: string
  /** What is being typed, for a screen reader. */
  label: string
  placeholder?: string
  mono?: boolean
  /** Several lines: Enter starts a new one, and Cmd or Ctrl with Enter saves. */
  multiline?: boolean
  /** Start with the name selected up to its extension, as a file manager does. */
  stem?: boolean
}>()

// `save` and `cancel` are answers given from the keyboard; `leave` is the
// field losing the focus with whatever was typed, for the owner to decide.
const emit = defineEmits<{ save: [text: string]; leave: [text: string]; cancel: [] }>()

const text = ref(props.value)
const field = ref<HTMLInputElement | HTMLTextAreaElement | null>(null)
// An answer takes the field away, and a field taken away may lose the focus
// on its way out. Only the first of the two counts.
let answered = false

onMounted(() => {
  const el = field.value
  if (!el) return
  el.focus()
  const dot = props.stem ? text.value.lastIndexOf('.') : -1
  el.setSelectionRange(0, dot > 0 ? dot : text.value.length)
})

function answer(send: () => void) {
  if (answered) return
  answered = true
  send()
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    // This Escape belongs to the field: the window's own would go on to
    // clear the selection on the canvas.
    event.stopPropagation()
    answer(() => emit('cancel'))
  } else if (event.key === 'Enter' && (!props.multiline || event.metaKey || event.ctrlKey)) {
    event.preventDefault()
    answer(() => emit('save', text.value))
  }
}

function onBlur() {
  answer(() => emit('leave', text.value))
}

// The focus ring every field in the app gets is its outline.
const FIELD =
  'w-full min-w-0 rounded border border-border-strong bg-bg-primary px-1.5 text-xs ' +
  'text-text-primary placeholder:text-text-muted'
</script>

<!-- A field that stands in for the text it edits, right where the text was. -->
<template>
  <textarea
    v-if="multiline"
    ref="field"
    v-model="text"
    rows="3"
    :class="FIELD"
    class="resize-y py-1 leading-relaxed"
    :placeholder="placeholder"
    :aria-label="label"
    @keydown="onKeydown"
    @blur="onBlur"
  />
  <input
    v-else
    ref="field"
    v-model="text"
    type="text"
    :class="[FIELD, mono ? 'font-mono' : '']"
    class="h-5"
    maxlength="120"
    spellcheck="false"
    :placeholder="placeholder"
    :aria-label="label"
    @keydown="onKeydown"
    @blur="onBlur"
  />
</template>
