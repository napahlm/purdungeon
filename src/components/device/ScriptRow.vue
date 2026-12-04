<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ScriptOutput } from '@/types/network'
import { formatBytes } from '@/utils/format'
import { OUTPUT_CAP, wasCut } from './scan'

const props = defineProps<{ script: ScriptOutput }>()

/** What fits on the row: the first line that says something. */
const firstLine = computed(
  () =>
    props.script.output
      .split('\n')
      .map((line) => line.trim())
      .find((line) => line.length > 0) ?? '',
)
/** The scan printed more than was kept. */
const cut = computed(() => wasCut(props.script.bytes))
/** Whether there is more than the row shows: further lines, a line too
 *  long for the row, or the word that the output was cut. */
const more = computed(
  () => cut.value || props.script.output.trim() !== firstLine.value || firstLine.value.length > 60,
)

const open = ref(false)
</script>

<!-- What one script printed: its name and first line, and the whole of it
     on request. Output is kept short on the row because some scripts print
     pages. -->
<template>
  <div class="text-xs">
    <component
      :is="more ? 'button' : 'div'"
      class="flex w-full items-baseline gap-1.5 text-left"
      :class="more ? 'transition-colors hover:text-text-primary' : ''"
      :aria-expanded="more ? open : undefined"
      :title="`from ${script.sources.join(', ')}`"
      @click="more && (open = !open)"
    >
      <span class="w-2 shrink-0 text-text-muted">{{ more ? (open ? '▾' : '▸') : '' }}</span>
      <span class="shrink-0 font-mono text-text-secondary">{{ script.id }}</span>
      <span v-if="!open" class="min-w-0 flex-1 truncate text-text-muted">{{ firstLine }}</span>
    </component>
    <div v-if="open" class="mt-1 ml-3.5">
      <pre
        class="max-h-64 overflow-auto rounded-md bg-bg-primary px-2 py-1.5 font-mono text-[11px] leading-relaxed whitespace-pre-wrap text-text-secondary"
        >{{ script.output }}</pre
      >
      <p v-if="cut" class="mt-1 text-[11px] text-text-muted">
        The first {{ formatBytes(OUTPUT_CAP) }} of {{ formatBytes(script.bytes) }}. The rest is in
        {{ script.sources.join(', ') }}.
      </p>
    </div>
  </div>
</template>
