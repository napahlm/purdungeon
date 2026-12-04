<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { humanizeError, useTauri } from '@/composables/useTauri'
import { useAppStore } from '@/stores/app'
import { usePreferencesStore } from '@/stores/preferences'
import type { RecentProject } from '@/types/project'

/** `inProject`: an open project with nothing in it yet, rather than the
 *  start screen. The drop target is the same; the rest steps back. */
const props = defineProps<{ inProject?: boolean }>()

const appStore = useAppStore()
const preferences = usePreferencesStore()
const {
  pickAndLoadFiles,
  loadSampleCaptures,
  pickAndOpenProject,
  pickAndCreateProject,
  openProject,
  recentProjects,
  forgetProject,
} = useTauri()

// Drag-drop events are handled at the app root; this only mirrors the hover.
// Loading and error feedback live in LoadingOverlay.
const hovering = computed(() => appStore.dragHovering)

const recent = ref<RecentProject[]>([])
const problem = ref<string | null>(null)
// The project being opened, so its row says so and a second click waits.
const opening = ref<string | null>(null)

async function loadRecent() {
  try {
    recent.value = await recentProjects()
  } catch (e) {
    // The list is a convenience; the start screen works without it.
    console.warn('recent projects unavailable', e)
  }
}

onMounted(() => {
  if (!props.inProject) void loadRecent()
})

async function run(action: () => Promise<string | null>) {
  problem.value = null
  problem.value = await action()
}

async function openRecent(project: RecentProject) {
  if (opening.value !== null || project.missing) return
  opening.value = project.path
  problem.value = null
  try {
    await openProject(project.path)
  } catch (e) {
    problem.value = humanizeError(e instanceof Error ? e.message : String(e))
    await loadRecent()
  } finally {
    opening.value = null
  }
}

async function forget(project: RecentProject) {
  try {
    await forgetProject(project.path)
  } catch (e) {
    problem.value = humanizeError(e instanceof Error ? e.message : String(e))
  }
  await loadRecent()
}

function folder(path: string): string {
  const cut = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'))
  return cut > 0 ? path.slice(0, cut) : path
}

/** "today 14:32", "yesterday", "12 Mar 2026": how long ago, roughly. */
function when(ts: number | null): string {
  if (ts === null) return ''
  const then = new Date(ts * 1000)
  const startOfToday = new Date()
  startOfToday.setHours(0, 0, 0, 0)
  const days = Math.ceil((startOfToday.getTime() - then.getTime()) / 86_400_000)
  if (days <= 0) {
    return `today ${then.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
  }
  if (days === 1) return 'yesterday'
  if (days < 7) return `${days} days ago`
  return then.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
}

function contents(project: RecentProject): string {
  const files = `${project.files} ${project.files === 1 ? 'file' : 'files'}`
  const devices = `${project.devices} ${project.devices === 1 ? 'device' : 'devices'}`
  return `${files} · ${devices}`
}

/** The muted line under a project's name: where it is, or what is in it. */
function detail(project: RecentProject): string {
  if (project.missing) return `${folder(project.path)} · not found`
  if (project.unsaved) {
    return project.first_file ? `Not saved · starts with ${project.first_file}` : 'Not saved'
  }
  return folder(project.path)
}

const LINK =
  'text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary'
</script>

<template>
  <div
    class="flex h-full w-full flex-col items-center justify-center overflow-y-auto py-8 transition-colors duration-200"
    :class="hovering ? 'bg-bg-secondary' : ''"
  >
    <div class="flex flex-col items-center gap-8">
      <template v-if="!inProject">
        <!-- Hook for artwork above the title on the start screen. -->
        <slot name="art" />
        <div class="flex flex-col items-center gap-2 text-center">
          <h1 class="text-2xl font-semibold tracking-tight text-text-primary">purdungeon</h1>
          <p class="text-sm text-text-secondary">
            See the OT network inside the files you already have.
          </p>
        </div>
      </template>
      <div v-else class="flex flex-col items-center gap-2 text-center">
        <h1 class="text-lg font-semibold tracking-tight text-text-primary">
          Nothing in this project yet
        </h1>
        <p class="text-sm text-text-secondary">Add the files you have; they become one network.</p>
      </div>

      <div
        class="flex w-[28rem] flex-col items-center gap-4 rounded-2xl border border-dashed px-10 py-12 transition-colors duration-200"
        :class="hovering ? 'border-accent bg-bg-secondary' : 'border-border-strong'"
      >
        <svg
          viewBox="0 0 24 24"
          class="h-10 w-10"
          :class="hovering ? 'text-accent' : 'text-text-muted'"
          fill="none"
          stroke="currentColor"
          stroke-width="1.5"
        >
          <path
            stroke-linecap="round"
            stroke-linejoin="round"
            d="M12 16V4m0 0L8 8m4-4 4 4M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"
          />
        </svg>
        <p class="text-sm text-text-secondary">Drop files or a folder, in any mix</p>
        <p class="text-center text-xs leading-relaxed text-text-muted">
          Captures · nmap, Nessus and masscan results · ARP tables · CSV inventories<br />
          Everything stitches into one network
        </p>
        <button
          class="mt-2 rounded-lg bg-bg-elevated px-4 py-1.5 text-sm text-text-primary transition-colors hover:bg-border"
          @click="pickAndLoadFiles"
        >
          Choose files
        </button>
      </div>

      <template v-if="!inProject">
        <p class="text-xs text-text-muted">
          <button :class="LINK" @click="run(pickAndOpenProject)">Open a project</button>
          <span class="mx-1.5 text-border-strong">·</span>
          <button :class="LINK" @click="run(pickAndCreateProject)">New project</button>
          <span class="mx-1.5 text-border-strong">·</span>
          <button :class="LINK" @click="loadSampleCaptures">Open the sample captures</button>
          <span class="mx-1.5 text-border-strong">·</span>
          <button :class="LINK" @click="appStore.activeView = 'capture'">
            Capture live traffic
          </button>
          <span class="mx-1.5 text-border-strong">·</span>
          <button :class="LINK" @click="preferences.settingsOpen = true">App settings</button>
        </p>

        <p
          v-if="problem"
          class="-mt-4 max-w-[28rem] text-center text-xs leading-relaxed text-alert"
        >
          {{ problem }}
        </p>

        <!-- Where you left off: projects opened lately, then sessions that
             were never saved as one. -->
        <div v-if="recent.length > 0" class="flex w-[28rem] flex-col gap-1">
          <div class="px-2 text-xs font-medium uppercase tracking-wider text-text-muted">
            Recent
          </div>
          <div class="-mx-1 flex max-h-56 flex-col overflow-y-auto px-1">
            <div
              v-for="project in recent"
              :key="project.path"
              class="group relative flex items-center rounded-md px-2 py-1.5 transition-colors"
              :class="project.missing ? '' : 'hover:bg-bg-secondary'"
            >
              <button
                class="flex min-w-0 flex-1 flex-col text-left disabled:cursor-default"
                :disabled="project.missing || opening !== null"
                :title="project.unsaved ? 'Open this session' : project.path"
                @click="openRecent(project)"
              >
                <span class="flex items-baseline justify-between gap-3">
                  <span
                    class="truncate text-sm"
                    :class="project.missing ? 'text-text-muted' : 'text-text-primary'"
                  >
                    {{ project.name }}
                  </span>
                  <!-- Gives way to the row's own action while it is pointed at -->
                  <span
                    class="shrink-0 text-xs tabular-nums text-text-muted group-focus-within:invisible group-hover:invisible"
                  >
                    {{ opening === project.path ? 'Opening…' : when(project.modified) }}
                  </span>
                </span>
                <span class="flex items-baseline justify-between gap-3 text-xs text-text-muted">
                  <span class="truncate">{{ detail(project) }}</span>
                  <span class="shrink-0 tabular-nums">{{ contents(project) }}</span>
                </span>
              </button>
              <button
                class="absolute right-2 top-1.5 text-xs text-text-muted opacity-0 transition-opacity hover:text-alert focus-visible:opacity-100 group-hover:opacity-100"
                :title="
                  project.unsaved
                    ? 'Delete this unsaved session'
                    : 'Take it off this list. The project file is not touched.'
                "
                @click="forget(project)"
              >
                {{ project.unsaved ? 'Delete' : 'Forget' }}
              </button>
            </div>
          </div>
        </div>
      </template>
    </div>
  </div>
</template>
