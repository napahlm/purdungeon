import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import type {
  ImportResult,
  InputFile,
  LinkLayerCounts,
  SkippedPackets,
  SourceKind,
} from '@/types/network'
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

/** One source that has been stitched into the current session: a file of
 *  any kind, or a finished live run on an interface. */
export interface CaptureSource {
  label: string
  kind: 'file' | 'live'
  /** What it is ("pcap capture", "nmap XML"); null for a live run. */
  format: string | null
  /** What it added, in a few words. */
  summary: string
}

export type SessionKind = 'file' | 'live'
export type AppView = 'topology' | 'capture'

/** The per-file frame accounting an import returns. */
export interface ImportCounts {
  frames_read: number
  decoded: LinkLayerCounts
  skipped: SkippedPackets
}

export const useAppStore = defineStore('app', () => {
  // What the session is named after: the first file's path, or the interface
  // a live capture started on. Null until something is loaded.
  const sessionName = ref<string | null>(null)
  const sessionKind = ref<SessionKind | null>(null)
  // Every capture merged into the session, in load order. The first is the
  // one `sessionName` names; the rest were appended.
  const sources = ref<CaptureSource[]>([])
  // Which tab is showing: the topology, or the live packet list.
  const activeView = ref<AppView>('topology')
  // Bumped after every live refresh so open panels re-fetch their detail.
  const liveTick = ref(0)
  // The running capture's cumulative counts, until it stops and becomes a
  // source like any file.
  const liveCounts = ref<ImportResult | null>(null)
  // A batch-level problem that produced no jobs (nothing droppable, say).
  const error = ref<string | null>(null)
  const dragHovering = ref(false)
  // The findings panel's collapsed state lives here (not in the panel) so the
  // canvas can frame content into the actually-visible area.
  const findingsCollapsed = ref(false)
  // Frame accounting summed across every capture stitched into the session:
  // what could not be decoded (by reason) and what was decoded at the link
  // layer only. Surfaces why a view looks thin.
  const skipped = ref<SkippedPackets>(emptySkipped())
  const decoded = ref<LinkLayerCounts>(emptyDecoded())
  const framesRead = ref(0)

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

  // Session totals as the header shows them: every finished source plus the
  // capture still running.
  const totalSkipped = computed(() =>
    liveCounts.value ? addSkipped(skipped.value, liveCounts.value.skipped) : skipped.value,
  )
  const totalDecoded = computed(() =>
    liveCounts.value ? addDecoded(decoded.value, liveCounts.value.decoded) : decoded.value,
  )
  const totalFramesRead = computed(() => framesRead.value + (liveCounts.value?.frames_read ?? 0))

  /** Queue the files the backend identified. One it could not make sense
   *  of still gets its row, already failed, saying what it is instead. */
  function enqueue(files: InputFile[]): ImportJob[] {
    const created: ImportJob[] = files.map((file) => ({
      id: nextJobId++,
      path: file.path,
      formatLabel: file.format_label,
      kind: file.kind,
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

  /** The first file opens the session: it becomes the first source. */
  function setLoadedFile(path: string, format: string, summary: string, counts?: ImportCounts) {
    sessionName.value = path
    sessionKind.value = 'file'
    sources.value = [{ label: path, kind: 'file', format, summary }]
    skipped.value = counts?.skipped ?? emptySkipped()
    decoded.value = counts?.decoded ?? emptyDecoded()
    framesRead.value = counts?.frames_read ?? 0
    liveCounts.value = null
    error.value = null
  }

  /** A stitched file joins the existing source list. */
  function addSource(path: string, format: string, summary: string, counts?: ImportCounts) {
    sources.value = [...sources.value, { label: path, kind: 'file', format, summary }]
    if (counts) {
      skipped.value = addSkipped(skipped.value, counts.skipped)
      decoded.value = addDecoded(decoded.value, counts.decoded)
      framesRead.value += counts.frames_read
    }
  }

  /** A capture started on an interface. With nothing loaded it opens the
   *  session; over a loaded one it stitches in, like a dropped file. */
  function startLiveSession(iface: string) {
    if (sessionName.value === null) {
      sessionName.value = iface
      sessionKind.value = 'live'
      sources.value = []
      skipped.value = emptySkipped()
      decoded.value = emptyDecoded()
      framesRead.value = 0
    }
    liveCounts.value = null
    error.value = null
  }

  /** The capture stopped: its counts become a source of their own. */
  function finishLiveSource(iface: string, counts: ImportResult) {
    sources.value = [
      ...sources.value,
      {
        label: iface,
        kind: 'live',
        format: null,
        summary: `${counts.packet_count.toLocaleString()} pkts`,
      },
    ]
    skipped.value = addSkipped(skipped.value, counts.skipped)
    decoded.value = addDecoded(decoded.value, counts.decoded)
    framesRead.value += counts.frames_read
    liveCounts.value = null
  }

  function setError(message: string) {
    error.value = message
  }

  function clearError() {
    error.value = null
  }

  function reset() {
    sessionName.value = null
    sessionKind.value = null
    sources.value = []
    liveCounts.value = null
    liveTick.value = 0
    skipped.value = emptySkipped()
    decoded.value = emptyDecoded()
    framesRead.value = 0
    findingsCollapsed.value = false
    error.value = null
    jobs.value = []
    freshBatch.value = false
  }

  return {
    loading,
    sessionName,
    sessionKind,
    activeView,
    liveTick,
    liveCounts,
    totalSkipped,
    totalDecoded,
    totalFramesRead,
    sources,
    error,
    dragHovering,
    findingsCollapsed,
    skipped,
    decoded,
    framesRead,
    jobs,
    freshBatch,
    enqueue,
    startJob,
    setJobProgress,
    setJobStage,
    finishJob,
    failJob,
    clearFinishedJobs,
    setLoadedFile,
    addSource,
    startLiveSession,
    finishLiveSource,
    setError,
    clearError,
    reset,
  }
})
