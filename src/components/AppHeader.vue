<script setup lang="ts">
import { ref, computed } from 'vue'
import { useAppStore, type AppView } from '@/stores/app'
import { useTopologyStore } from '@/stores/topology'
import { useCaptureStore } from '@/stores/capture'
import { usePreferencesStore } from '@/stores/preferences'
import { useTauri } from '@/composables/useTauri'
import { modKeyLabel } from '@/ui/platform'
import { formatRate } from '@/utils/format'
import { describeLinkLayer, describeSkipped, linkLayerTotal, totalSkipped } from '@/utils/skipped'
import QuestionsPanel from './QuestionsPanel.vue'

const appStore = useAppStore()
const topologyStore = useTopologyStore()
const captureStore = useCaptureStore()
const preferences = usePreferencesStore()
const { pickAndLoadFiles, pickAndSaveProjectAs, closeProject } = useTauri()

const showMenu = ref(false)
// What a project action could not do, shown in the menu until the next one.
const problem = ref<string | null>(null)
// The last changes could not be written when closing: ask before losing them.
const closeBlocked = ref(false)

const VIEWS: { id: AppView; label: string }[] = [
  { id: 'topology', label: 'Topology' },
  { id: 'capture', label: 'Capture' },
]

const project = computed(() => appStore.project)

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

const liveRate = computed(() => captureStore.status?.pps ?? 0)

const fileCount = computed(() => {
  const n = appStore.files.length
  return n === 0 ? 'No files' : `${n} ${n === 1 ? 'file' : 'files'}`
})

/** Where the project stands, for the line at the top of its menu. */
const kept = computed(() => {
  if (!project.value) return ''
  if (project.value.unsaved) {
    return 'Not saved as a project yet. It is kept on this computer for now; save it to keep it for good and to send it to someone.'
  }
  if (appStore.saveState.error) return `Could not be saved: ${appStore.saveState.error}`
  return 'Every change is saved as you make it.'
})

/** The files are a tab of the sidebar, which sits beside the topology. */
function showFiles() {
  appStore.activeView = 'topology'
  appStore.openSidebar('files')
}

function toggleMenu() {
  showMenu.value = !showMenu.value
  problem.value = null
  closeBlocked.value = false
}

async function saveAs() {
  problem.value = await pickAndSaveProjectAs()
  if (problem.value === null) showMenu.value = false
}

function openSettings() {
  showMenu.value = false
  appStore.showSettings = true
}

/** The settings of the app itself, which are not the project's. */
function openAppSettings() {
  showMenu.value = false
  preferences.settingsOpen = true
}

async function close(discard = false) {
  problem.value = await closeProject(discard)
  closeBlocked.value = problem.value !== null
  if (problem.value === null) showMenu.value = false
}
</script>

<template>
  <header
    class="relative flex h-11 shrink-0 items-center justify-between border-b border-border bg-bg-secondary px-4"
  >
    <div class="flex items-center gap-4">
      <span class="text-sm font-semibold tracking-tight text-text-primary">purdungeon</span>

      <!-- View switcher: the topology, or the live packet list -->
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
          <!-- Always there, so the tab keeps its width when a capture
               starts and stops; only its colour comes and goes. -->
          <span
            v-if="view.id === 'capture'"
            class="inline-block h-1.5 w-1.5 rounded-full bg-alert"
            :class="captureStore.running ? '' : 'invisible'"
            :title="captureStore.running ? 'Capturing' : undefined"
          />
        </button>
      </div>

      <span v-if="project" class="flex min-w-0 items-baseline gap-1.5 text-xs text-text-muted">
        <!-- The project: its name opens what can be done with it -->
        <button
          class="max-w-56 truncate font-medium text-text-primary transition-colors hover:text-accent"
          :title="project.path ?? 'Not saved as a project yet'"
          @click="toggleMenu"
        >
          {{ project.name }} ▾
        </button>
        <button
          v-if="project.unsaved"
          class="shrink-0 text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
          title="Keep this session as a project file you can reopen and send"
          @click="saveAs"
        >
          Save as project…
        </button>
        <span
          v-else-if="appStore.saveState.error"
          class="shrink-0 cursor-help text-alert"
          :title="appStore.saveState.error"
        >
          Not saved
        </span>
        <span class="mx-1.5 text-border-strong">·</span>
        <button
          class="shrink-0 text-text-secondary transition-colors hover:text-text-primary"
          title="Show the files this network was put together from"
          @click="showFiles"
        >
          {{ fileCount }}
        </button>
        <!-- The numbers below change while a capture runs. Each sits in a
             box of fixed width with tabular figures, so a count going from
             99 to 100 moves nothing beside it; the rate comes last, so its
             coming and going with the capture shifts nothing either. -->
        <span class="mx-1.5 text-border-strong">·</span>
        <span class="whitespace-nowrap tabular-nums">
          <span class="inline-block min-w-[3ch] text-right">{{ topologyStore.nodes.length }}</span>
          devices
        </span>
        <span class="mx-1.5 text-border-strong">·</span>
        <span class="whitespace-nowrap tabular-nums">
          <span class="inline-block min-w-[3ch] text-right">{{
            topologyStore.conversationCount
          }}</span>
          conversations
        </span>
        <template v-if="linkLayerCount > 0">
          <span class="mx-1.5 text-border-strong">·</span>
          <span :title="linkLayerTitle" class="cursor-help whitespace-nowrap tabular-nums">
            <span class="inline-block min-w-[3ch] text-right">{{
              linkLayerCount.toLocaleString()
            }}</span>
            link-layer frames
          </span>
        </template>
        <template v-if="skippedTotal > 0">
          <span class="mx-1.5 text-border-strong">·</span>
          <span
            :title="skippedTitle"
            class="cursor-help whitespace-nowrap tabular-nums underline decoration-dotted"
          >
            {{ skippedTotal.toLocaleString() }} frames not decoded
          </span>
        </template>
        <template v-if="captureStore.running">
          <span class="mx-1.5 text-border-strong">·</span>
          <span
            class="inline-block min-w-[11ch] whitespace-nowrap tabular-nums text-text-secondary"
          >
            {{ formatRate(liveRate) }}
          </span>
        </template>
      </span>
    </div>
    <div class="flex items-center gap-1">
      <QuestionsPanel />
      <span
        v-if="appStore.activeView === 'topology'"
        class="mr-2 hidden whitespace-nowrap text-xs text-text-muted lg:inline"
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
        @click="pickAndLoadFiles"
      >
        Add…
      </button>
    </div>

    <!-- What can be done with the project -->
    <template v-if="showMenu && project">
      <div class="fixed inset-0 z-30" @click="showMenu = false" />
      <div
        class="absolute left-4 top-11 z-40 mt-1 w-80 rounded-lg border border-border bg-bg-elevated p-1 shadow-lg"
      >
        <div class="px-3 py-2">
          <div class="truncate text-sm font-medium text-text-primary">{{ project.name }}</div>
          <div
            v-if="project.path"
            class="mt-0.5 truncate font-mono text-xs text-text-muted"
            :title="project.path"
          >
            {{ project.path }}
          </div>
          <p
            class="mt-1.5 text-xs leading-relaxed"
            :class="appStore.saveState.error && !project.unsaved ? 'text-alert' : 'text-text-muted'"
          >
            {{ kept }}
          </p>
        </div>
        <div class="my-1 h-px bg-border" />
        <button
          class="block w-full rounded-md px-3 py-1.5 text-left text-xs text-text-secondary transition-colors hover:bg-bg-secondary hover:text-text-primary"
          @click="saveAs"
        >
          {{ project.unsaved ? 'Save as project…' : 'Save a copy as…' }}
        </button>
        <button
          class="block w-full rounded-md px-3 py-1.5 text-left text-xs text-text-secondary transition-colors hover:bg-bg-secondary hover:text-text-primary"
          @click="openSettings"
        >
          Project settings…
        </button>
        <button
          class="block w-full rounded-md px-3 py-1.5 text-left text-xs text-text-secondary transition-colors hover:bg-bg-secondary hover:text-text-primary"
          @click="close()"
        >
          Close project
        </button>
        <!-- Not the project's: the app's own settings, on this computer.
             Apart from the rest, and with the shortcut every app opens its
             settings by. -->
        <div class="my-1 h-px bg-border" />
        <button
          class="flex w-full items-center justify-between gap-3 rounded-md px-3 py-1.5 text-left text-xs text-text-secondary transition-colors hover:bg-bg-secondary hover:text-text-primary"
          @click="openAppSettings"
        >
          App settings…
          <span class="text-text-muted">{{ modKeyLabel }} ,</span>
        </button>
        <div v-if="problem" class="mt-1 border-t border-border px-3 py-2">
          <p class="text-xs leading-relaxed text-alert">{{ problem }}</p>
          <button
            v-if="closeBlocked"
            class="mt-1.5 text-xs text-alert underline decoration-alert/40 underline-offset-2 transition-colors hover:text-text-primary"
            @click="close(true)"
          >
            Close without those changes
          </button>
        </div>
      </div>
    </template>
  </header>
</template>
