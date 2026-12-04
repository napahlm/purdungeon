<script setup lang="ts">
import { computed, onMounted, onUnmounted, watch } from 'vue'
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow'
import { listen } from '@tauri-apps/api/event'
import { useAppStore } from '@/stores/app'
import { useTopologyStore } from '@/stores/topology'
import { useCaptureStore } from '@/stores/capture'
import { useTimelineStore } from '@/stores/timeline'
import { useTauri } from '@/composables/useTauri'
import { useLiveCapture } from '@/composables/useLiveCapture'
import FileDropZone from '@/components/FileDropZone.vue'
import AppHeader from '@/components/AppHeader.vue'
import TopologyCanvas from '@/components/TopologyCanvas.vue'
import TimelineBar from '@/components/TimelineBar.vue'
import NodeDetailPanel from '@/components/NodeDetailPanel.vue'
import EdgeDetailPanel from '@/components/EdgeDetailPanel.vue'
import LinkDetailPanel from '@/components/LinkDetailPanel.vue'
import OutsideDetailPanel from '@/components/OutsideDetailPanel.vue'
import SearchBar from '@/components/SearchBar.vue'
import FilterBar from '@/components/FilterBar.vue'
import Sidebar from '@/components/sidebar/Sidebar.vue'
import HighlightBanner from '@/components/HighlightBanner.vue'
import SelectionBar from '@/components/SelectionBar.vue'
import ViewLegend from '@/components/ViewLegend.vue'
import LoadingOverlay from '@/components/LoadingOverlay.vue'
import ImportCard from '@/components/ImportCard.vue'
import CaptureView from '@/components/capture/CaptureView.vue'
import ProjectSettings from '@/components/ProjectSettings.vue'
import {
  FINDINGS_PANEL_WIDTH,
  FINDINGS_RAIL_WIDTH,
  DETAIL_PANEL_WIDTH,
  LEGEND_WIDTH,
} from '@/ui/layout'
import { pressEscape } from '@/ui/escape'

const appStore = useAppStore()
const topology = useTopologyStore()
const captureStore = useCaptureStore()
const timeline = useTimelineStore()
const { loadFiles, initialCaptures, updateSettings, refreshProject, refreshView, adoptSettings } =
  useTauri()
useLiveCapture()

const hasSession = computed(() => appStore.hasProject)
// A project with nothing in it yet shows where to drop files, under its own
// header, rather than an empty canvas.
const emptyProject = computed(
  () =>
    hasSession.value &&
    appStore.files.length === 0 &&
    topology.nodes.length === 0 &&
    !captureStore.running,
)
const onTopology = computed(() => appStore.activeView === 'topology')
// The timeline is traffic over time. A session of scans and tables alone has
// none, and an empty track would only suggest something is missing.
const hasTraffic = computed(() => timeline.fullRange.end > timeline.fullRange.start)

// A detail panel sits on the right; the legend tucks in beside it when open.
// Several things selected have no panel: the selection bar stands in for it.
const panelOpen = computed(
  () =>
    topology.selectedNodeId !== null ||
    topology.selectedEdgeId !== null ||
    topology.selectedLinkKey !== null ||
    topology.selectedOutside !== null,
)
// The Outside node's panel lists addresses and opens theirs over itself:
// closing that one comes back to the list.
const outsidePanelOpen = computed(
  () =>
    topology.selectedOutside !== null &&
    topology.selectedNodeId === null &&
    topology.selectedEdgeId === null,
)

// Floating controls sit beside the overlaying panels - one shared set of
// widths (ui/layout.ts) keeps them aligned as panels open and collapse.
const filterBarLeft = computed(
  () => (appStore.findingsCollapsed ? FINDINGS_RAIL_WIDTH : FINDINGS_PANEL_WIDTH) + 12 + 'px',
)
const legendRight = computed(() => (panelOpen.value ? DETAIL_PANEL_WIDTH + 12 : 12) + 'px')
// The bar that says a highlight is being added to, and the one for a
// selection of several, sit at the top of the canvas, centred in the strip
// the sidebar and the legend leave free: clear of the filter bar below.
// They lie above the sidebar, so that a click there closes the menu the
// selection bar opens, as a click anywhere else does.
const bannerRight = computed(
  () => (panelOpen.value ? DETAIL_PANEL_WIDTH + 12 : 12) + LEGEND_WIDTH + 12 + 'px',
)

// The full-screen overlay belongs to a window with nothing loaded yet: it
// stays up for the whole first batch, and afterwards only to show a batch
// that produced nothing. Once a session is open, imports run in the card.
const showOverlay = computed(
  () =>
    appStore.freshBatch ||
    // A drop with nothing readable in it says so whatever is open.
    appStore.error !== null ||
    (!hasSession.value && appStore.jobs.length > 0),
)
const showImportCard = computed(
  () => !appStore.freshBatch && hasSession.value && appStore.jobs.length > 0,
)

function onKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape') pressEscape()
}

// Dropping files or folders works anywhere, anytime: on an empty window the
// first one starts the session, over a loaded view they stitch in, and during
// a batch they join the queue. While an interface feeds the session the backend
// refuses the file, and the drop hint says so first.
let unlistenDrop: (() => void) | null = null
let unlistenOpen: (() => void) | null = null
let unlistenSaved: (() => void) | null = null

// The view the canvas is in, whether routes are drawn and whether the
// outside is one node belong to the project: changing any of them is
// remembered, so it opens the way it was left.
watch(
  () => [topology.viewMode, topology.showRoutes, topology.collapseExternal] as const,
  ([view, showRoutes, collapseExternal]) => {
    const settings = appStore.project?.settings
    if (
      !settings ||
      (settings.view === view &&
        settings.show_routes === showRoutes &&
        settings.collapse_external === collapseExternal)
    ) {
      return
    }
    updateSettings({
      ...settings,
      view,
      show_routes: showRoutes,
      collapse_external: collapseExternal,
    }).catch((e) => console.warn('could not store the view', e))
  },
)

onMounted(async () => {
  window.addEventListener('keydown', onKeydown)
  const appWindow = getCurrentWebviewWindow()
  unlistenDrop = await appWindow.onDragDropEvent((event) => {
    if (event.payload.type === 'over') {
      appStore.dragHovering = true
    } else if (event.payload.type === 'drop') {
      appStore.dragHovering = false
      if (event.payload.paths.length > 0) loadFiles(event.payload.paths)
    } else {
      appStore.dragHovering = false
    }
  })

  // Files also arrive from the command line and from the OS (a double-
  // clicked file, "Open with"). Listen first, then drain what queued up before
  // the window was ready, so nothing falls in the gap between the two.
  unlistenOpen = await listen<string[]>('open-captures', (event) => loadFiles(event.payload))
  // The backend writes the project after every change and says how it went.
  unlistenSaved = await listen<{ ok: boolean; message: string | null }>('project-saved', (event) =>
    appStore.noteSaved(event.payload.ok, event.payload.message),
  )
  // A project may already be open (the window reloaded in dev): show it.
  try {
    await refreshProject()
    if (appStore.project) {
      adoptSettings(appStore.project.settings)
      await refreshView(true)
    }
  } catch (e) {
    console.warn('could not restore the open project', e)
  }
  const initial = await initialCaptures()
  if (initial.length > 0) loadFiles(initial)
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown)
  unlistenDrop?.()
  unlistenOpen?.()
  unlistenSaved?.()
})
</script>

<template>
  <div class="relative flex h-screen w-screen flex-col bg-bg-primary">
    <AppHeader v-if="hasSession || !onTopology" />

    <!-- The topology stays mounted behind the capture tab: its Konva stage,
         pan and zoom would otherwise be rebuilt on every switch. -->
    <div v-show="onTopology" class="relative flex min-h-0 flex-1 flex-col">
      <FileDropZone v-if="emptyProject" in-project />
      <template v-else-if="hasSession">
        <div class="relative flex flex-1 overflow-hidden">
          <Sidebar />
          <TopologyCanvas />
          <Transition name="panel">
            <NodeDetailPanel v-if="topology.selectedNodeId !== null" />
          </Transition>
          <Transition name="panel">
            <EdgeDetailPanel v-if="topology.selectedEdgeId !== null" />
          </Transition>
          <Transition name="panel">
            <LinkDetailPanel
              v-if="topology.selectedEdgeId === null && topology.selectedLinkKey !== null"
            />
          </Transition>
          <Transition name="panel">
            <OutsideDetailPanel v-if="outsidePanelOpen" />
          </Transition>
          <div class="absolute bottom-3 z-10" :style="{ left: filterBarLeft }">
            <FilterBar />
          </div>
          <div class="absolute top-3 z-10" :style="{ right: legendRight }">
            <ViewLegend />
          </div>
          <div
            class="pointer-events-none absolute top-3 z-30 flex flex-col items-center gap-2"
            :style="{ left: filterBarLeft, right: bannerRight }"
          >
            <HighlightBanner />
            <SelectionBar />
          </div>
        </div>
        <TimelineBar v-if="hasTraffic" />
        <SearchBar />
      </template>
      <FileDropZone v-else />
    </div>

    <CaptureView v-show="!onTopology" />

    <!-- Drop target feedback -->
    <Transition name="overlay">
      <div
        v-if="appStore.dragHovering && (hasSession || !onTopology)"
        class="pointer-events-none absolute inset-0 z-50 flex items-center justify-center bg-bg-primary/70 backdrop-blur-sm"
      >
        <div
          class="rounded-2xl border border-dashed border-accent bg-bg-secondary px-10 py-6 text-sm text-text-primary"
        >
          {{
            captureStore.running
              ? 'Stop the capture before adding files'
              : hasSession
                ? 'Drop to add to this network'
                : 'Drop to open'
          }}
        </div>
      </div>
    </Transition>

    <ProjectSettings v-if="appStore.showSettings && hasSession" />
    <LoadingOverlay v-if="showOverlay" />
    <Transition name="overlay">
      <ImportCard v-if="showImportCard" />
    </Transition>
  </div>
</template>
