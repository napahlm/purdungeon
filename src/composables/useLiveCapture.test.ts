import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'

const spies = vi.hoisted(() => ({
  refreshLive: vi.fn<(withHistogram: boolean) => Promise<void>>(async () => {}),
  refreshProject: vi.fn<() => Promise<void>>(async () => {}),
}))

vi.mock('@tauri-apps/api/core', async () => ({
  invoke: (await import('@/components/capture/testing')).invoke,
}))
vi.mock('@tauri-apps/api/event', async () => ({
  listen: (await import('@/components/capture/testing')).listen,
}))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }))
// What a refresh fetches belongs to the topology; here it is only counted.
vi.mock('@/composables/useTauri', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/composables/useTauri')>()
  return { ...actual, useTauri: () => ({ ...actual.useTauri(), ...spies }) }
})

import {
  createRefreshScheduler,
  QUIET_INTERVAL_MS,
  REFRESH_INTERVAL_MS,
  useLiveCapture,
} from './useLiveCapture'
import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import { backend, capture, finish, resetBackend, status, tick } from '@/components/capture/testing'

/** Let timers that are due fire, and the promises behind them settle. */
const pass = (ms = 0) => vi.advanceTimersByTimeAsync(ms)

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('the refresh scheduler', () => {
  /** Refreshes that end when the test says so, and a count of how many
   *  were ever out at once. */
  function refreshes() {
    const runs: { final: boolean; end: () => void; fail: () => void }[] = []
    const out = { now: 0, most: 0 }
    const run = (final: boolean) =>
      new Promise<void>((resolve, reject) => {
        out.most = Math.max(out.most, ++out.now)
        const leave = (settle: () => void) => () => {
          out.now -= 1
          settle()
        }
        runs.push({
          final,
          end: leave(resolve),
          fail: leave(() => reject(new Error('database is locked'))),
        })
      })
    return { run, runs, out }
  }

  it('runs the first at once, and the next a second after that one ended', async () => {
    const { run, runs } = refreshes()
    const scheduler = createRefreshScheduler(run)
    scheduler.request('live')
    await pass()
    expect(runs).toHaveLength(1)

    await pass(400)
    runs[0].end()
    await pass()
    for (let i = 0; i < 3; i++) scheduler.request('live')
    await pass(REFRESH_INTERVAL_MS - 1)
    expect(runs).toHaveLength(1)
    await pass(1)
    expect(runs).toHaveLength(2)
    expect(runs.map((r) => r.final)).toEqual([false, false])
  })

  it('never runs two at once, and folds what is asked meanwhile into one', async () => {
    const { run, runs, out } = refreshes()
    const scheduler = createRefreshScheduler(run)
    scheduler.request('live')
    await pass()
    // The backend is slow: ten seconds of ticks arrive before it answers.
    for (let i = 0; i < 20; i++) {
      scheduler.request('live')
      await pass(500)
    }
    expect(runs).toHaveLength(1)

    runs[0].end()
    await pass(REFRESH_INTERVAL_MS)
    expect(runs).toHaveLength(2)
    runs[1].end()
    await pass(60_000)
    expect(runs).toHaveLength(2)
    expect(out.most).toBe(1)
  })

  it('runs the last one at once when nothing is out', async () => {
    const { run, runs } = refreshes()
    const scheduler = createRefreshScheduler(run)
    scheduler.request('live')
    await pass()
    runs[0].end()
    await pass()
    // One is scheduled for a second from now; the final one does not wait
    // for it, and takes its place.
    scheduler.request('live')
    scheduler.request('final')
    expect(runs.map((r) => r.final)).toEqual([false, true])
    runs[1].end()
    await pass(60_000)
    expect(runs).toHaveLength(2)
  })

  it('runs the last one as soon as the one that is out comes back', async () => {
    const { run, runs, out } = refreshes()
    const scheduler = createRefreshScheduler(run)
    scheduler.request('live')
    await pass()
    scheduler.request('final')
    // Later requests do not water it down.
    scheduler.request('live')
    scheduler.request('quiet')
    await pass(5000)
    expect(runs).toHaveLength(1)

    runs[0].end()
    await pass()
    expect(runs.map((r) => r.final)).toEqual([false, true])
    expect(out.most).toBe(1)
  })

  it('waits longer while nothing is new, and news brings it forward', async () => {
    const { run, runs } = refreshes()
    const scheduler = createRefreshScheduler(run)
    scheduler.request('live')
    await pass()
    runs[0].end()
    await pass()

    scheduler.request('quiet')
    await pass(QUIET_INTERVAL_MS - 1)
    expect(runs).toHaveLength(1)
    await pass(1)
    expect(runs).toHaveLength(2)
    runs[1].end()
    await pass()

    scheduler.request('quiet')
    await pass(REFRESH_INTERVAL_MS + 200)
    expect(runs).toHaveLength(2)
    scheduler.request('live')
    await pass()
    expect(runs).toHaveLength(3)
  })

  it('carries on after a refresh that failed', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const { run, runs } = refreshes()
    const scheduler = createRefreshScheduler(run)
    scheduler.request('live')
    await pass()
    runs[0].fail()
    await pass()
    expect(warn).toHaveBeenCalledOnce()

    scheduler.request('live')
    await pass(REFRESH_INTERVAL_MS)
    expect(runs).toHaveLength(2)
  })

  it('forgets what was scheduled when cancelled', async () => {
    const { run, runs } = refreshes()
    const scheduler = createRefreshScheduler(run)
    scheduler.request('live')
    scheduler.cancel()
    await pass(60_000)
    expect(runs).toHaveLength(0)
  })
})

describe('the tick listener', () => {
  const Listener = defineComponent({
    setup() {
      useLiveCapture()
      return () => h('div')
    },
  })

  let wrapper: VueWrapper

  /** A capture that is running, as Start leaves it. */
  async function running() {
    const store = useCaptureStore()
    wrapper = mount(Listener)
    await pass()
    store.applyStatus(status())
    return { store, app: useAppStore() }
  }

  beforeEach(() => {
    setActivePinia(createPinia())
    resetBackend()
    spies.refreshLive.mockClear()
    spies.refreshProject.mockClear()
  })

  afterEach(() => wrapper.unmount())

  it('refreshes the topology once a second while frames arrive', async () => {
    await running()
    // Just under ten seconds of traffic, a tick about every half second.
    for (let i = 0; i < 20; i++) {
      capture(30)
      tick()
      await pass(495)
    }
    expect(spies.refreshLive).toHaveBeenCalledTimes(10)
    // The histogram is fetched with the first, and with every fifth after.
    const withHistogram = spies.refreshLive.mock.calls.map(([histogram]) => histogram)
    expect(withHistogram).toEqual([
      true,
      false,
      false,
      false,
      false,
      true,
      false,
      false,
      false,
      false,
    ])
  })

  it('leaves the topology alone while the wire is quiet', async () => {
    await running()
    capture(30)
    tick()
    await pass()
    expect(spies.refreshLive).toHaveBeenCalledTimes(1)
    // Four seconds of ticks that say the same again.
    for (let i = 0; i < 8; i++) {
      tick()
      await pass(500)
    }
    expect(spies.refreshLive).toHaveBeenCalledTimes(1)
    for (let i = 0; i < 3; i++) {
      tick()
      await pass(500)
    }
    expect(spies.refreshLive).toHaveBeenCalledTimes(2)
  })

  it('finishes a run once, when the answer to Stop gets here before the last ticks', async () => {
    const { store, app } = await running()
    capture(30)
    tick()
    await pass()
    spies.refreshLive.mockClear()
    const lastBatch = { ...status(), seq: backend.seq + 1 }

    // What `stop()` does with the backend's answer.
    backend.state = 'stopped'
    backend.seq += 2
    store.applyStatus(status())
    await pass()
    expect(spies.refreshProject).toHaveBeenCalledTimes(1)
    expect(spies.refreshLive.mock.calls).toEqual([[true]])
    expect(app.liveCounts).toBeNull()

    // The capture's own last words arrive afterwards. They are old news:
    // the capture does not come back to life, and nothing is refreshed twice.
    backend.listeners.get('capture-tick')?.({ payload: lastBatch })
    backend.listeners.get('capture-tick')?.({ payload: status() })
    await pass(10_000)
    expect(store.running).toBe(false)
    expect(spies.refreshProject).toHaveBeenCalledTimes(1)
    expect(spies.refreshLive.mock.calls).toEqual([[true]])
  })

  it('finishes a run that ended by itself', async () => {
    const { store } = await running()
    capture(30)
    tick()
    await pass()
    spies.refreshLive.mockClear()

    finish('failed')
    await pass()
    expect(store.running).toBe(false)
    expect(spies.refreshProject).toHaveBeenCalledTimes(1)
    expect(spies.refreshLive.mock.calls).toEqual([[true]])
  })

  it('runs the last refresh after one that was out when the capture stopped', async () => {
    const { store } = await running()
    let land = () => {}
    spies.refreshLive.mockImplementationOnce(() => new Promise<void>((resolve) => (land = resolve)))
    capture(30)
    tick()
    await pass()
    expect(spies.refreshLive).toHaveBeenCalledTimes(1)

    backend.state = 'stopped'
    backend.seq += 2
    store.applyStatus(status())
    await pass(5000)
    expect(spies.refreshLive).toHaveBeenCalledTimes(1)
    land()
    await pass()
    expect(spies.refreshLive.mock.calls).toEqual([[true], [true]])
  })

  it('takes no tick for a capture whose project was closed', async () => {
    const { store } = await running()
    capture(30)
    tick()
    await pass()
    spies.refreshLive.mockClear()

    store.reset()
    await pass()
    finish()
    await pass(10_000)
    expect(store.status).toBeNull()
    expect(spies.refreshProject).not.toHaveBeenCalled()
    expect(spies.refreshLive).not.toHaveBeenCalled()
  })

  it('lets Start speak for a capture until it has', async () => {
    wrapper = mount(Listener)
    await pass()
    const store = useCaptureStore()
    store.starting = true
    capture(30)
    tick()
    await pass(2000)
    expect(store.status).toBeNull()
    expect(spies.refreshLive).not.toHaveBeenCalled()
  })

  it('hands the header new counts only when frames arrived', async () => {
    const { app } = await running()
    capture(30)
    tick()
    await pass()
    const counts = app.liveCounts
    expect(counts?.frames_read).toBe(30)
    tick()
    await pass()
    expect(app.liveCounts).toBe(counts)
    capture(1)
    tick()
    await pass()
    expect(app.liveCounts?.frames_read).toBe(31)
  })
})
