import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import type {
  ImportResult,
  InputFile,
  LinkLayerCounts,
  SkippedPackets,
  SourceKind,
} from '@/types/network'
import type { ProjectInfo, SourceInfo } from '@/types/project'
import { addDecoded, addSkipped, emptyDecoded, emptySkipped } from '@/utils/skipped'

/** Backend stages arrive over the `import-stage` event; `building-view`
 *  is the frontend's own final stage while the graph is assembled. */
export type ImportStage =
  | 'reading-packets'
  | 'identifying-devices'
  | 'mapping-conversations'
  | 'inferring-roles'
  | 'surfacing-findings'
  | 'building-view'

/** `reading-packets` is the backend's name for reading the file, whatever
 *  it holds; the row says what is being read (see `jobStatusText`). */
export const IMPORT_STAGES: { id: ImportStage; label: string }[] = [
  { id: 'reading-packets', label: 'Reading packets' },
  { id: 'identifying-devices', label: 'Identifying devices' },
  { id: 'mapping-conversations', label: 'Mapping conversations' },
  { id: 'inferring-roles', label: 'Inferring roles' },
  { id: 'surfacing-findings', label: 'Looking for findings' },
  { id: 'building-view', label: 'Building the view' },
]

export type ImportJobStatus = 'queued' | 'running' | 'done' | 'failed'

/** One file in the import queue: a row with its own progress bar. */
export interface ImportJob {
  id: number
  path: string
  /** What the file is, as the backend identified it by content. */
  formatLabel: string | null
  kind: SourceKind | null
  status: ImportJobStatus
  /** Backend stage while running. */
  stage: ImportStage | null
  /** 0-1 through the file while it is being read. */
  progress: number
  /** What it added, once done: "1,204 packets", "12 devices · 31 open ports". */
  outcome: string | null
  /** Why it failed. */
  message: string | null
  /** Things worth knowing about a file that did load. */
  notes: string[]
}

/** Share of a job's bar given to reading the file; the analysis stages split
 *  the rest evenly, so the bar keeps moving through a big capture's analysis. */
const READ_SHARE = 0.7

export function jobBarWidth(job: ImportJob): number {
  switch (job.status) {
    case 'queued':
      return 0
    case 'done':
    case 'failed':
      return 100
    case 'running': {
      const index = job.stage ? IMPORT_STAGES.findIndex((s) => s.id === job.stage) : 0
      if (index <= 0) return job.progress * READ_SHARE * 100
      const analysisSteps = IMPORT_STAGES.length - 1
      return (READ_SHARE + (1 - READ_SHARE) * (index / analysisSteps)) * 100
    }
  }
}

/** The short text beside a job's bar: stage while running, outcome after. */
export function jobStatusText(job: ImportJob): string {
  switch (job.status) {
    case 'queued':
      return 'Waiting'
    case 'failed':
      return job.message ?? 'Failed'
    case 'done':
      return job.outcome ?? 'Done'
    case 'running': {
      const reading = job.stage === null || job.stage === 'reading-packets'
      if (reading) {
        // A scan or a table holds devices, not packets.
        const what = job.kind === null || job.kind === 'capture' ? 'packets' : 'devices'
        return `Reading ${what} · ${Math.round(job.progress * 100)}%`
      }
      return IMPORT_STAGES.find((s) => s.id === job.stage)?.label ?? 'Starting'
    }
  }
}

export type AppView = 'topology' | 'capture'

/** The tabs of the sidebar beside the canvas. */
export type SidebarTab = 'files' | 'findings' | 'highlights'

/** How the last save of the project went. Saving is the app's job, not the
 *  user's: this only exists so a save that fails is not silent. */
export interface SaveState {
  /** When the project was last written (ms), or null if not yet. */
  at: number | null
  /** Why the last save failed; null when it worked. */
  error: string | null
}

export const useAppStore = defineStore('app', () => {
  // The open project: where it is kept, what it is called, its settings.
  // Null on the start screen. Every session is one, saved somewhere or not.
  const project = ref<ProjectInfo | null>(null)
  // Every file and finished live run in the project, in the user's order.
  // The backend's list is the truth; this is refreshed after every change.
  const files = ref<SourceInfo[]>([])
  const saveState = ref<SaveState>({ at: null, error: null })
  // Which tab is showing: the topology, or the live packet list.
  const activeView = ref<AppView>('topology')
  // Bumped after every live refresh so open panels re-fetch their detail.
  const liveTick = ref(0)
  // The running capture's cumulative counts, until it stops and its row in
  // `files` carries them.
  const liveCounts = ref<ImportResult | null>(null)
  // A batch-level problem that produced no jobs (nothing droppable, say).
  const error = ref<string | null>(null)
  const dragHovering = ref(false)
  // Whether the sidebar is folded down to its rail. It lives here (not in the
  // sidebar) so the canvas can frame content into the actually-visible area,
  // and keeps the name it had when the sidebar held the findings alone.
  const findingsCollapsed = ref(false)
  // How tall the legend over the canvas's top right corner is, as measured:
  // it grows with the networks it lists, and the canvas frames its content
  // clear of it. Zero until it has been measured.
  const legendHeight = ref(0)
  // The sidebar's tab. Null until the project's view has loaded: the sidebar
  // then opens on what there is to read, and after that only the user moves it.
  const sidebarTab = ref<SidebarTab | null>(null)
  // Dialogs opened from more than one place.
  const showSettings = ref(false)

  // The import queue. Each dropped file is a job with its own bar; one worker
  // (useTauri.loadFiles) drains the queue in order, so at most one job runs.
  const jobs = ref<ImportJob[]>([])
  let nextJobId = 1
  // True while a batch that started on an empty window is still running, so
  // the full-screen overlay stays up until the whole batch has landed.
  const freshBatch = ref(false)

  const loading = computed(() =>
    jobs.value.some((j) => j.status === 'queued' || j.status === 'running'),
  )

  const hasProject = computed(() => project.value !== null)

  // Frame accounting summed across every capture in the project: what could
  // not be decoded (by reason) and what was decoded at the link layer only.
  // It surfaces why a view looks thin, and comes from the files themselves
  // so a reopened project can still say.
  const skipped = computed(() =>
    files.value.reduce(
      (sum, file) => (file.frames ? addSkipped(sum, file.frames.skipped) : sum),
      emptySkipped(),
    ),
  )
  const decoded = computed(() =>
    files.value.reduce(
      (sum, file) => (file.frames ? addDecoded(sum, file.frames.decoded) : sum),
      emptyDecoded(),
    ),
  )
  const framesRead = computed(() =>
    files.value.reduce((sum, file) => sum + (file.frames?.frames_read ?? 0), 0),
  )

  // Project totals as the header shows them: every finished source plus the
  // capture still running.
  const totalSkipped = computed<SkippedPackets>(() =>
    liveCounts.value ? addSkipped(skipped.value, liveCounts.value.skipped) : skipped.value,
  )
  const totalDecoded = computed<LinkLayerCounts>(() =>
    liveCounts.value ? addDecoded(decoded.value, liveCounts.value.decoded) : decoded.value,
  )
  const totalFramesRead = computed(() => framesRead.value + (liveCounts.value?.frames_read ?? 0))

  /** Queue the files the backend identified. One it could not make sense
   *  of still gets its row, already failed, saying what it is instead. */
  function enqueue(inputs: InputFile[]): ImportJob[] {
    const created: ImportJob[] = inputs.map((file) => ({
      id: nextJobId++,
      path: file.path,
      formatLabel: file.format_label,
      kind: file.kind === 'project' ? null : file.kind,
      status: file.problem === null ? 'queued' : 'failed',
      stage: null,
      progress: 0,
      outcome: null,
      message: file.problem,
      notes: [],
    }))
    jobs.value = [...jobs.value, ...created]
    error.value = null
    return created
  }

  function updateJob(id: number, patch: Partial<ImportJob>) {
    jobs.value = jobs.value.map((j) => (j.id === id ? { ...j, ...patch } : j))
  }

  function startJob(id: number) {
    updateJob(id, { status: 'running', stage: 'reading-packets', progress: 0 })
  }

  function setJobProgress(id: number, fraction: number) {
    updateJob(id, { progress: Math.max(0, Math.min(1, fraction)) })
  }

  function setJobStage(id: number, stage: ImportStage) {
    // Past the reading stage the file has been read in full.
    const patch: Partial<ImportJob> = { status: 'running', stage }
    if (stage !== 'reading-packets') patch.progress = 1
    updateJob(id, patch)
  }

  function finishJob(id: number, outcome: string, notes: string[] = []) {
    updateJob(id, { status: 'done', stage: null, progress: 1, outcome, notes })
  }

  function failJob(id: number, message: string) {
    updateJob(id, { status: 'failed', stage: null, message })
  }

  /** Drop finished rows; anything still queued or running stays. */
  function clearFinishedJobs() {
    jobs.value = jobs.value.filter((j) => j.status === 'queued' || j.status === 'running')
  }

  /** What the backend says is open, after anything that may have changed it. */
  function setProject(info: ProjectInfo | null, list: SourceInfo[] = []) {
    project.value = info
    files.value = info === null ? [] : list
    if (info !== null) error.value = null
  }

  /** The backend wrote the project, or could not. */
  function noteSaved(ok: boolean, message: string | null) {
    saveState.value = ok ? { at: Date.now(), error: null } : { ...saveState.value, error: message }
  }

  /** Bring a tab of the sidebar up, unfolding the sidebar if it is a rail. */
  function openSidebar(tab: SidebarTab) {
    sidebarTab.value = tab
    findingsCollapsed.value = false
  }

  function setError(message: string) {
    error.value = message
  }

  function clearError() {
    error.value = null
  }

  function reset() {
    project.value = null
    files.value = []
    saveState.value = { at: null, error: null }
    liveCounts.value = null
    liveTick.value = 0
    findingsCollapsed.value = false
    sidebarTab.value = null
    showSettings.value = false
    error.value = null
    jobs.value = []
    freshBatch.value = false
  }

  return {
    loading,
    project,
    hasProject,
    files,
    saveState,
    activeView,
    liveTick,
    liveCounts,
    totalSkipped,
    totalDecoded,
    totalFramesRead,
    error,
    dragHovering,
    findingsCollapsed,
    legendHeight,
    sidebarTab,
    showSettings,
    jobs,
    freshBatch,
    enqueue,
    startJob,
    setJobProgress,
    setJobStage,
    finishJob,
    failJob,
    clearFinishedJobs,
    setProject,
    noteSaved,
    openSidebar,
    setError,
    clearError,
    reset,
  }
})
