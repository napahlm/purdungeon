<script setup lang="ts">
import { computed, nextTick, onMounted, watch } from 'vue'
import { storeToRefs } from 'pinia'
import { useAppStore, type SidebarTab } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import { useHighlightsStore } from '@/stores/highlights'
import { useTopologyStore } from '@/stores/topology'
import { FINDINGS_PANEL_WIDTH, FINDINGS_RAIL_WIDTH } from '@/ui/layout'
import Icon from '@/components/ui/Icon.vue'
import type { IconName } from '@/components/ui/icons'
import FilesTab from './FilesTab.vue'
import FindingsTab from './FindingsTab.vue'
import HighlightsTab from './HighlightsTab.vue'
import { SEVERITY_COLOR, topSeverity } from './findings'

const appStore = useAppStore()
const topology = useTopologyStore()
const captureStore = useCaptureStore()
const highlights = useHighlightsStore()

// Open by default, since it is the first thing to read, but it folds down to
// a rail so it is not permanently in the way. Both live in the app store:
// the canvas frames its content into the space that is actually visible,
// and the header and the device panel open tabs from outside.
const { findingsCollapsed: collapsed, sidebarTab: tab } = storeToRefs(appStore)

interface Tab {
  id: SidebarTab
  label: string
  icon: IconName
  count: number
}

const tabs = computed<Tab[]>(() => [
  { id: 'files', label: 'Files', icon: 'file', count: appStore.files.length },
  { id: 'findings', label: 'Findings', icon: 'alert', count: topology.shownFindings.length },
  { id: 'highlights', label: 'Highlights', icon: 'star', count: highlights.list.length },
])

// One dot stands for all the findings: the colour of the most severe.
const findingsColor = computed(() => SEVERITY_COLOR[topSeverity(topology.shownFindings)])

/**
 * The tab the sidebar opens on is chosen once per project, when its view has
 * loaded: the findings if there are any to read, else the files. From then
 * on the tab is the user's. Findings that arrive later, from a live capture
 * or another file, show in the count and move nothing.
 */
function settle() {
  if (tab.value === null) tab.value = topology.shownFindings.length > 0 ? 'findings' : 'files'
}

// A new layout is a view that has loaded, and its findings are set with it.
watch(() => topology.layoutVersion, settle)
// A capture into an empty project has nothing to lay out until a device is
// heard from, and its row in the files is what there is to see meanwhile.
watch(
  () => captureStore.running,
  (running) => {
    if (running) settle()
  },
  { immediate: true },
)
// The view may have loaded before the sidebar was there to notice.
onMounted(() => {
  if (topology.nodes.length > 0) settle()
})

function tabId(id: SidebarTab): string {
  return `sidebar-tab-${id}`
}

/** Left and right walk the tabs, as they do in any tab bar. */
async function onTabKey(event: KeyboardEvent, index: number) {
  const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0
  if (step === 0) return
  event.preventDefault()
  const all = tabs.value
  const next = all[(index + step + all.length) % all.length]
  tab.value = next.id
  await nextTick()
  document.getElementById(tabId(next.id))?.focus()
}
</script>

<template>
  <!-- Folded: a thin rail, one icon per tab with its count -->
  <aside
    v-if="collapsed"
    class="absolute inset-y-0 left-0 z-20 flex flex-col items-center gap-1 border-r border-border bg-bg-secondary py-2"
    :style="{ width: FINDINGS_RAIL_WIDTH + 'px' }"
  >
    <button
      class="flex h-7 w-7 items-center justify-center rounded text-text-muted transition-colors hover:text-text-primary"
      title="Open the sidebar"
      aria-label="Open the sidebar"
      @click="collapsed = false"
    >
      <Icon name="chevronRight" size="md" />
    </button>
    <button
      v-for="item in tabs"
      :key="item.id"
      class="flex w-full flex-col items-center gap-1 py-2 text-text-muted transition-colors hover:text-text-primary"
      :title="`${item.label} (${item.count})`"
      :aria-label="`${item.label}, ${item.count}`"
      @click="appStore.openSidebar(item.id)"
    >
      <span class="relative">
        <Icon :name="item.icon" size="md" />
        <span
          v-if="item.id === 'files' && captureStore.running"
          class="absolute -right-1 -top-1 h-1.5 w-1.5 animate-pulse rounded-full bg-alert motion-reduce:animate-none"
        />
      </span>
      <span
        v-if="item.id === 'findings' && item.count > 0"
        class="inline-flex h-5 min-w-5 items-center justify-center rounded-full px-1 text-xs font-medium text-bg-primary"
        :class="findingsColor"
        >{{ item.count }}</span
      >
      <span v-else class="flex h-5 items-center text-[10px] tabular-nums">{{ item.count }}</span>
    </button>
  </aside>

  <!-- Open. Kept in the page while folded, so a sort chosen or a name half
       typed is still there when it opens again. -->
  <aside
    v-show="!collapsed"
    class="absolute inset-y-0 left-0 z-20 flex flex-col border-r border-border bg-bg-secondary shadow-xl shadow-black/20"
    :style="{ width: FINDINGS_PANEL_WIDTH + 'px' }"
  >
    <div class="flex items-center gap-1.5 border-b border-border py-2 pl-2 pr-1.5">
      <div
        role="tablist"
        aria-label="Sidebar"
        class="flex min-w-0 flex-1 items-center gap-0.5 rounded-lg border border-border bg-bg-primary/60 p-0.5"
      >
        <button
          v-for="(item, index) in tabs"
          :id="tabId(item.id)"
          :key="item.id"
          role="tab"
          :aria-selected="tab === item.id"
          :aria-controls="`sidebar-panel-${item.id}`"
          :tabindex="tab === item.id || (tab === null && index === 0) ? 0 : -1"
          class="flex min-w-0 flex-auto items-center justify-center gap-1.5 overflow-hidden rounded-md px-2 py-1 text-xs whitespace-nowrap transition-colors"
          :class="
            tab === item.id
              ? 'bg-bg-elevated text-text-primary'
              : 'text-text-muted hover:text-text-secondary'
          "
          @click="tab = item.id"
          @keydown="onTabKey($event, index)"
        >
          {{ item.label }}
          <span
            class="flex items-center gap-1 tabular-nums"
            :class="tab === item.id ? 'text-text-secondary' : ''"
          >
            <span
              v-if="item.id === 'files' && captureStore.running"
              class="h-1.5 w-1.5 animate-pulse rounded-full bg-alert motion-reduce:animate-none"
              title="A capture is running"
            />
            <span
              v-if="item.id === 'findings' && item.count > 0"
              class="h-1.5 w-1.5 rounded-full"
              :class="findingsColor"
            />
            {{ item.count }}
          </span>
        </button>
      </div>
      <button
        class="flex h-6 w-6 shrink-0 items-center justify-center rounded text-text-muted transition-colors hover:text-text-primary"
        title="Fold the sidebar away"
        aria-label="Fold the sidebar away"
        @click="collapsed = true"
      >
        <Icon name="chevronLeft" size="md" />
      </button>
    </div>

    <FilesTab
      v-show="tab === 'files'"
      id="sidebar-panel-files"
      role="tabpanel"
      :aria-labelledby="tabId('files')"
    />
    <FindingsTab
      v-show="tab === 'findings'"
      id="sidebar-panel-findings"
      role="tabpanel"
      :aria-labelledby="tabId('findings')"
    />
    <HighlightsTab
      v-show="tab === 'highlights'"
      id="sidebar-panel-highlights"
      role="tabpanel"
      :aria-labelledby="tabId('highlights')"
    />
  </aside>
</template>
