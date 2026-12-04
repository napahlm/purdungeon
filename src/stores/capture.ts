import { computed, ref, shallowRef } from 'vue'
import { defineStore } from 'pinia'
import type { CaptureFailure, CaptureStatus, InterfaceInfo } from '@/types/capture'

/** The capture tab's state: what the backend reports and what the user set. */
export const useCaptureStore = defineStore('capture', () => {
  const interfaces = ref<InterfaceInfo[]>([])
  const selectedInterface = ref<string | null>(null)
  const filter = ref('')
  const promiscuous = ref(true)
  /** The latest status the backend published; null before any capture. */
  const status = shallowRef<CaptureStatus | null>(null)
  /** Why the last start (or the capture itself) failed. */
  const error = ref<CaptureFailure | null>(null)
  /** True from the moment Start is pressed until the backend has opened the interface. */
  const starting = ref(false)
  const stopping = ref(false)

  // The packet list: a quick text filter, the selected row, and whether the
  // list follows the newest frame.
  const query = ref('')
  const selectedNo = ref<number | null>(null)
  const follow = ref(true)
  /** Rows in the list as it is drawn: every frame the ring holds, or the
   *  ones `shownQuery` matches. */
  const total = ref(0)
  /** The filter the rows on screen answer. It trails `query` by a round
   *  trip: the old rows stay up until the new ones are here. */
  const shownQuery = ref('')
  /** Goes up when the packet list becomes another list altogether: a new
   *  run, or none. Rows fetched for the one before are of no use then. */
  const run = ref(0)

  const running = computed(() => status.value?.state === 'running')
  /** A capture exists (running or stopped) whose packets can be listed and saved. */
  const hasCapture = computed(() => status.value !== null)
  // Which frames the ring holds, as the last status said. Plain numbers, so
  // a tick on a quiet wire, which moves neither, wakes nothing that reads them.
  const ringFirstNo = computed(() => status.value?.ring_first_no ?? 1)
  const ringTotal = computed(() => status.value?.ring_total ?? 0)

  function startList() {
    run.value += 1
    selectedNo.value = null
    follow.value = true
    total.value = 0
    shownQuery.value = ''
  }

  /**
   * Take a status from the backend, whichever way it came: a tick, or the
   * answer to start, stop or a status request. Two rules keep the screen
   * from stepping backwards. A status no newer than the one in hand is
   * dropped, because the answer to Stop can overtake the capture's last
   * ticks. And a status from another run starts the packet list afresh,
   * because frame numbers begin at one again.
   *
   * Says whether the status was taken.
   */
  function applyStatus(next: CaptureStatus): boolean {
    const current = status.value
    if (current !== null && current.started_at === next.started_at) {
      if (next.seq <= current.seq) return false
    } else {
      startList()
    }
    status.value = next
    if (next.state === 'failed' && next.error) {
      error.value = { code: 'capture', message: next.error }
    }
    return true
  }

  function reset() {
    status.value = null
    error.value = null
    starting.value = false
    stopping.value = false
    query.value = ''
    startList()
  }

  return {
    interfaces,
    selectedInterface,
    filter,
    promiscuous,
    status,
    error,
    starting,
    stopping,
    query,
    selectedNo,
    follow,
    total,
    shownQuery,
    run,
    running,
    hasCapture,
    ringFirstNo,
    ringTotal,
    applyStatus,
    reset,
  }
})
