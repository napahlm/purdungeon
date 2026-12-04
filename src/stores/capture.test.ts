import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useCaptureStore } from './capture'
import { backend, capture, resetBackend, restart, status } from '@/components/capture/testing'

describe('the capture store', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    resetBackend()
  })

  it('takes each newer status of a run and keeps the list', () => {
    const store = useCaptureStore()
    expect(store.applyStatus(status())).toBe(true)
    const run = store.run
    store.selectedNo = 7
    store.follow = false
    store.total = 120

    capture(40)
    backend.seq += 1
    expect(store.applyStatus(status())).toBe(true)
    expect(store.ringTotal).toBe(40)
    expect(store.run).toBe(run)
    expect([store.selectedNo, store.follow, store.total]).toEqual([7, false, 120])
  })

  it('drops a status no newer than the one in hand', () => {
    const store = useCaptureStore()
    store.applyStatus(status())
    capture(40)
    const lastBatch = { ...status(), seq: 1 }
    // The answer to Stop arrives first, then the tick it overtook.
    backend.state = 'stopped'
    backend.seq = 2
    const stopped = status()
    expect(store.applyStatus(stopped)).toBe(true)
    expect(store.applyStatus(lastBatch)).toBe(false)
    expect(store.applyStatus({ ...stopped })).toBe(false)
    expect(store.status).toBe(stopped)
    expect(store.running).toBe(false)
  })

  it('starts the packet list afresh for another run', () => {
    const store = useCaptureStore()
    store.applyStatus(status())
    const run = store.run
    store.query = 'modbus'
    store.shownQuery = 'modbus'
    store.selectedNo = 7
    store.follow = false
    store.total = 120

    store.applyStatus(restart())
    expect(store.run).toBe(run + 1)
    expect([store.selectedNo, store.follow, store.total]).toEqual([null, true, 0])
    // The filter is the user's and stays; the rows that answered it are gone.
    expect([store.query, store.shownQuery]).toEqual(['modbus', ''])
  })

  it('reports a capture that failed', () => {
    const store = useCaptureStore()
    store.applyStatus(status())
    backend.seq += 1
    store.applyStatus({ ...status(), state: 'failed', error: 'the interface went away' })
    expect(store.running).toBe(false)
    expect(store.error).toEqual({ code: 'capture', message: 'the interface went away' })
  })

  it('forgets the capture when the project closes', () => {
    const store = useCaptureStore()
    store.applyStatus(status())
    const run = store.run
    store.total = 120
    store.reset()
    expect(store.status).toBeNull()
    expect(store.hasCapture).toBe(false)
    expect(store.total).toBe(0)
    expect(store.run).toBe(run + 1)
  })
})
