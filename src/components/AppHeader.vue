<script setup lang="ts">
import { ref, computed } from 'vue'
import { useAppStore, type AppView } from '@/stores/app'
import { useTopologyStore } from '@/stores/topology'
import { useTimelineStore } from '@/stores/timeline'
import { useCaptureStore } from '@/stores/capture'
import { useTauri } from '@/composables/useTauri'
import { modKeyLabel } from '@/ui/platform'
import { formatRate } from '@/utils/format'
import { describeLinkLayer, describeSkipped, linkLayerTotal, totalSkipped } from '@/utils/skipped'
import QuestionsPanel from './QuestionsPanel.vue'

const appStore = useAppStore()
const topologyStore = useTopologyStore()
const timelineStore = useTimelineStore()
const captureStore = useCaptureStore()
const { pickAndLoadFiles, closeSession } = useTauri()

const showSources = ref(false)

const VIEWS: { id: AppView; label: string }[] = [
  { id: 'topology', label: 'Topology' },
  { id: 'capture', label: 'Capture' },
]

// What the parser read but could not decode, by reason, so "why is my
// network so small?" has an answer right in the header.
const skippedTotal = computed(() => totalSkipped(appStore.totalSkipped))
const skippedTitle = computed(
  () => `Read but not decoded:\n${describeSkipped(appStore.totalSkipped).join('\n')}`,
)

// Link-layer announcements are decoded but draw no links; say so plainly.
const linkLayerCount = computed(() => linkLayerTotal(appStore.totalDecoded))
const linkLayerTitle = computed(
  () =>
    `${describeLinkLayer(appStore.totalDecoded)}. ARP announcements add devices to the asset list; ` +
    'LLDP and CDP are counted now and will drive switch discovery in a later release. ' +
    'These frames carry no IP conversation, so they draw no links.',
)

function fileName(path: string): string {
  const sep = path.includes('\\') ? '\\' : '/'
  return path.split(sep).pop() ?? path
}

function sourceLabel(source: { label: string; kind: 'file' | 'live' }): string {
  return source.kind === 'live' ? `live: ${source.label}` : fileName(source.label)
}

/** The session's name in the header: its first file, or its interface. */
const sessionLabel = computed(() => {
  if (appStore.sessionName === null) return ''
  return appStore.sessionKind === 'live'
    ? `live: ${appStore.sessionName}`
    : fileName(appStore.sessionName)
})

const liveRate = computed(() => captureStore.status?.pps ?? 0)

async function addFiles() {
  await pickAndLoadFiles()
}

async function closeCapture() {
  showSources.value = false
  // The backend stops any capture and removes its spool and database;
  // the stores forget the view either way.
  try {
    await closeSession()
  } catch (e) {
    console.warn('close_session failed', e)
  }
  topologyStore.reset()
  timelineStore.reset()
  captureStore.reset()
  appStore.reset()
}
</script>

<template>
  <header
    class="relative flex h-11 shrink-0 items-center justify-between border-b border-border bg-bg-secondary px-4"
  >
    <div class="flex items-center gap-4">
      <span class="text-sm font-semibold tracking-tight text-text-primary">purdungeon</span>

      <!-- View switcher: the Purdue topology, or the live packet list -->
      <div class="flex items-center gap-0.5 rounded-lg border border-border bg-bg-primary/60 p-0.5">
        <button
          v-for="view in VIEWS"
          :key="view.id"
          class="flex items-center gap-1.5 rounded-md px-2.5 py-0.5 text-xs transition-colors"
          :class="
            appStore.activeView === view.id
              ? 'bg-bg-elevated text-text-primary'
              : 'text-text-muted hover:text-text-secondary'
          "
          @click="appStore.activeView = view.id"
        >
          {{ view.label }}
          <span
            v-if="view.id === 'capture' && captureStore.running"
            class="inline-block h-1.5 w-1.5 rounded-full bg-alert"
            title="Capturing"
          />
        </button>
      </div>

      <span
        v-if="appStore.sessionName !== null"
        class="flex items-baseline gap-1.5 text-xs text-text-muted"
      >
        <!-- Single source: just its name. Several: a count that opens the list. -->
        <span v-if="appStore.sources.length <= 1" class="font-mono">{{ sessionLabel }}</span>
        <button
          v-else
          class="text-text-secondary transition-colors hover:text-text-primary"
          @click="showSources = !showSources"
        >
          {{ appStore.sources.length }} sources ▾
        </button>
        <template v-if="captureStore.running">
          <span class="mx-1.5 text-border-strong">·</span>
          <span class="tabular-nums text-text-secondary">{{ formatRate(liveRate) }}</span>
        </template>
        <span class="mx-1.5 text-border-strong">·</span>
        {{ topologyStore.nodes.length }} devices
        <span class="mx-1.5 text-border-strong">·</span>
        {{ topologyStore.edges.length }} conversations
        <template v-if="linkLayerCount > 0">
          <span class="mx-1.5 text-border-strong">·</span>
          <span :title="linkLayerTitle" class="cursor-help">
            {{ linkLayerCount.toLocaleString() }} link-layer frames
          </span>
        </template>
        <template v-if="skippedTotal > 0">
          <span class="mx-1.5 text-border-strong">·</span>
          <span :title="skippedTitle" class="cursor-help underline decoration-dotted">
            {{ skippedTotal.toLocaleString() }} frames not decoded
          </span>
        </template>
      </span>
    </div>
    <div class="flex items-center gap-1">
      <QuestionsPanel />
      <span
        v-if="appStore.activeView === 'topology'"
        class="mr-2 hidden text-xs text-text-muted sm:inline"
        >{{ modKeyLabel }} K to search</span
      >
      <button
        class="rounded-md px-2.5 py-1 text-xs text-text-secondary transition-colors hover:bg-bg-elevated hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent"
        :disabled="captureStore.running"
        :title="
          captureStore.running
            ? 'Stop the capture before adding files'
            : 'Add captures, scan results or device tables'
        "
        @click="addFiles"
      >
        Add…
      </button>
      <button
        v-if="appStore.sessionName !== null"
        class="rounded-md px-2.5 py-1 text-xs text-text-secondary transition-colors hover:bg-bg-elevated hover:text-text-primary"
        @click="closeCapture"
      >
        Close
      </button>
    </div>

    <!-- Sources list -->
    <template v-if="showSources">
      <div class="fixed inset-0 z-30" @click="showSources = false" />
      <div
        class="absolute left-4 top-11 z-40 mt-1 w-96 rounded-lg border border-border bg-bg-elevated p-1 shadow-lg"
      >
        <div class="px-2 py-1.5 text-xs font-medium uppercase tracking-wider text-text-muted">
          Stitched sources
        </div>
        <div
          v-for="(src, i) in appStore.sources"
          :key="i"
          class="flex items-baseline justify-between gap-3 rounded-md px-2 py-1.5 text-sm"
        >
          <span class="flex min-w-0 items-baseline gap-2">
            <span class="truncate font-mono text-xs text-text-primary">{{ sourceLabel(src) }}</span>
            <span v-if="src.format" class="shrink-0 text-xs text-text-muted">{{ src.format }}</span>
          </span>
          <span class="shrink-0 text-xs tabular-nums text-text-muted">{{ src.summary }}</span>
        </div>
      </div>
    </template>
  </header>
</template>
