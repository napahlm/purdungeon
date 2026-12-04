import { onMounted, onUnmounted, watch } from 'vue'
import { listen } from '@tauri-apps/api/event'
import type { CaptureStatus } from '@/types/capture'
import { useCaptureStore } from '@/stores/capture'
import { useAppStore } from '@/stores/app'
import { useTauri } from '@/composables/useTauri'

/** The topology refreshes at most this often while a capture runs, counted
 *  from the end of one refresh to the start of the next. */
export const REFRESH_INTERVAL_MS = 1000
/** While the ticks report nothing new it refreshes this often, in case the
 *  session changed without a number moving. */
export const QUIET_INTERVAL_MS = 5000
/** The histogram scans every packet row; refresh it every Nth time. */
const HISTOGRAM_EVERY = 5

/** Why a refresh is wanted: the ticks say nothing changed, the session
 *  changed, or the capture is over. */
export type RefreshReason = 'quiet' | 'live' | 'final'

const URGENCY: Record<RefreshReason, number> = { quiet: 0, live: 1, final: 2 }

/**
 * Decides when the topology's refresh runs.
 *
 * Never two at once: whatever is asked for while one is out is folded into
 * a single refresh after it, so a backend slower than the ticks makes the
 * topology later, not busier. `live` waits out the interval since the last
 * refresh ended and `quiet` a longer one. `final` runs as soon as it may,
 * ahead of anything scheduled, and is never dropped: it is the one that
 * leaves the view matching the finished capture.
 */
export function createRefreshScheduler(
  run: (final: boolean) => Promise<void>,
  liveMs = REFRESH_INTERVAL_MS,
  quietMs = QUIET_INTERVAL_MS,
) {
  let timer: ReturnType<typeof setTimeout> | null = null
  let dueAt = 0
  let inFlight = false
  let waiting: RefreshReason | null = null
  let lastEnded = Number.NEGATIVE_INFINITY

  function disarm() {
    if (timer === null) return
    clearTimeout(timer)
    timer = null
  }

  async function start(final: boolean) {
    inFlight = true
    try {
      await run(final)
    } catch (e) {
      console.warn('live refresh failed', e)
    } finally {
      inFlight = false
      lastEnded = Date.now()
      const next = waiting
      waiting = null
      if (next !== null) request(next)
    }
  }

  function request(reason: RefreshReason) {
    if (inFlight) {
      if (waiting === null || URGENCY[reason] > URGENCY[waiting]) waiting = reason
      return
    }
    if (reason === 'final') {
      disarm()
      void start(true)
      return
    }
    const at = lastEnded + (reason === 'live' ? liveMs : quietMs)
    // One already set to run sooner covers this request too.
    if (timer !== null && dueAt <= at) return
    disarm()
    dueAt = at
    timer = setTimeout(
      () => {
        timer = null
        void start(false)
      },
      Math.max(0, at - Date.now()),
    )
  }

  return { request, cancel: disarm }
}

/**
 * Listens for the capture's ticks and keeps the capture tab, the topology,
 * the timeline and the header in step with them, whichever tab is showing.
 *
 * A tick itself only replaces the status. The topology is refreshed from it
 * at most once a second, less often while the wire is quiet, and one last
 * time (histogram included) when the capture stops.
 */
export function useLiveCapture() {
  const captureStore = useCaptureStore()
  const appStore = useAppStore()
  const { refreshLive, refreshProject, captureStatus } = useTauri()

  let unlisten: (() => void) | null = null
  let refreshes = 0
  const scheduler = createRefreshScheduler(async (final) => {
    refreshes += 1
    await refreshLive(final || refreshes % HISTOGRAM_EVERY === 1)
  })

  // What the last tick said the session holds. The capture ticks twice a
  // second whether or not anything arrived, and a tick that says the same
  // again has nothing for the topology.
  let lastMark = ''

  function onTick(status: CaptureStatus) {
    // Start speaks for the capture itself until it is done, and a tick for a
    // capture this window does not hold is the last word of one whose
    // project was just closed.
    if (captureStore.starting || captureStore.status === null) return
    if (!captureStore.applyStatus(status) || status.state !== 'running') return
    const counts = status.counts
    // The header's totals read these; only frames change them.
    if (appStore.liveCounts?.frames_read !== counts.frames_read) appStore.liveCounts = counts
    const mark = [
      counts.frames_read,
      counts.host_count,
      counts.connection_count,
      status.last_analysis_ms,
    ].join(':')
    scheduler.request(mark === lastMark ? 'quiet' : 'live')
    lastMark = mark
  }

  // The run is over, however the word came: the answer to Stop, or the
  // capture's own last tick when it failed. It is a file of the project like
  // any other now, and its row carries its counts. Then everything is
  // refreshed one last time.
  watch(
    () => captureStore.running,
    (running, was) => {
      // The store being emptied (the project closed) ends nothing here.
      if (running || !was || captureStore.status === null) return
      void refreshProject()
        .catch((e) => console.warn('project refresh failed', e))
        .finally(() => {
          if (!captureStore.running) appStore.liveCounts = null
        })
      scheduler.request('final')
    },
  )

  onMounted(async () => {
    unlisten = await listen<CaptureStatus>('capture-tick', (event) => onTick(event.payload))
    // A capture may already be running (the window reloaded in dev).
    try {
      const status = await captureStatus()
      if (status) captureStore.applyStatus(status)
    } catch {
      // No backend status is not an error worth surfacing.
    }
  })

  onUnmounted(() => {
    unlisten?.()
    scheduler.cancel()
  })
}
