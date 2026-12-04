<script setup lang="ts">
import { computed, onUnmounted, watch } from 'vue'
import { useAppStore } from '@/stores/app'
import ImportJobList from './ImportJobList.vue'

const appStore = useAppStore()

/** How long the finished rows stay on screen before the card closes itself:
 *  a moment for plain outcomes, longer when a file has something to say. */
const CLOSE_AFTER_MS = 1500
const CLOSE_AFTER_NOTES_MS = 7000
let closeTimer: ReturnType<typeof setTimeout> | null = null

const title = computed(() => {
  const n = appStore.jobs.length
  if (appStore.loading) return n === 1 ? 'Adding a file' : `Adding ${n} files`
  // Finished, and still up because there is something to read.
  const failed = appStore.jobs.filter((j) => j.status === 'failed').length
  if (failed === 0) return n === 1 ? 'File added' : `${n} files added`
  if (failed === n) return n === 1 ? 'Couldn’t read that file' : 'Couldn’t read these files'
  return `${failed} of ${n} files could not be read`
})

// Leave the completed rows up long enough to be read, then close, unless one
// of them failed. A new drop restarts the batch and cancels the close.
watch(
  () => appStore.loading,
  (loading) => {
    if (closeTimer !== null) {
      clearTimeout(closeTimer)
      closeTimer = null
    }
    if (loading || appStore.jobs.length === 0) return
    // A failure is there to be read and stays until dismissed. A note about
    // a file that did load gets time to be read, without asking for a click.
    if (appStore.jobs.some((j) => j.status === 'failed')) return
    const delay = appStore.jobs.some((j) => j.notes.length > 0)
      ? CLOSE_AFTER_NOTES_MS
      : CLOSE_AFTER_MS
    closeTimer = setTimeout(() => appStore.clearFinishedJobs(), delay)
  },
  { immediate: true },
)

onUnmounted(() => {
  if (closeTimer !== null) clearTimeout(closeTimer)
})
</script>

<!-- Files being added to an open session. Blocks the canvas until the
     batch is done; the graph rebuilds once at the end. -->
<template>
  <div
    class="fixed inset-0 z-50 flex items-center justify-center bg-bg-primary/40 backdrop-blur-sm"
  >
    <div
      class="flex w-[28rem] flex-col gap-4 rounded-2xl border border-border bg-bg-secondary px-6 py-5 shadow-2xl"
    >
      <div class="flex items-baseline justify-between gap-3">
        <h2 class="text-sm font-semibold text-text-primary">{{ title }}</h2>
        <span v-if="appStore.loading" class="text-xs text-text-muted">Drop more to add them</span>
      </div>
      <ImportJobList />
      <button
        v-if="!appStore.loading"
        class="self-end rounded-lg bg-bg-elevated px-4 py-1.5 text-sm text-text-primary transition-colors hover:bg-border"
        @click="appStore.clearFinishedJobs()"
      >
        Done
      </button>
    </div>
  </div>
</template>
