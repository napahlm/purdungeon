import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import CaptureCounters from './CaptureCounters.vue'
import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import type { CaptureStatus } from '@/types/capture'
import { backend, capture, resetBackend, status } from './testing'

let wrapper: VueWrapper

/** The next status of the run, with whatever a test wants different. */
function next(change: Partial<CaptureStatus> = {}): CaptureStatus {
  backend.seq += 1
  return { ...status(), ...change }
}

/** Every piece of text in the bar, by the element that holds it. */
function texts(): Map<Element, string> {
  const found = new Map<Element, string>()
  const walker = document.createTreeWalker(wrapper.element, NodeFilter.SHOW_TEXT)
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const holder = node.parentElement
    if (holder && node.textContent?.trim()) found.set(holder, node.textContent.trim())
  }
  return found
}

/** Count what is done to the bar's page from here on. */
function watchBar() {
  const records: MutationRecord[] = []
  const observer = new MutationObserver((list) => records.push(...list))
  observer.observe(wrapper.element, {
    subtree: true,
    childList: true,
    characterData: true,
    attributes: true,
  })
  return () => {
    records.push(...observer.takeRecords())
    observer.disconnect()
    return records.length
  }
}

beforeEach(() => {
  setActivePinia(createPinia())
  resetBackend()
  useAppStore().activeView = 'capture'
})

afterEach(() => {
  wrapper.unmount()
  vi.useRealTimers()
})

describe('the capture counters', () => {
  it('redraw nothing for a tick that changes no number', async () => {
    const store = useCaptureStore()
    capture(1234)
    store.applyStatus(status())
    wrapper = mount(CaptureCounters, { attachTo: document.body })
    await nextTick()
    expect(wrapper.text()).toContain((1234).toLocaleString())

    const changes = watchBar()
    // A quiet wire: the capture ticks on, and says the same again.
    for (let i = 0; i < 4; i++) {
      store.applyStatus(next())
      await nextTick()
    }
    expect(changes()).toBe(0)
  })

  it('give every number that moves equal-width figures and a width of its own', async () => {
    const store = useCaptureStore()
    capture(9)
    store.applyStatus(
      next({ pps: 9.5, protocol_counts: [['TCP', 9]], kernel_dropped: 0, bytes: 900 }),
    )
    wrapper = mount(CaptureCounters, { attachTo: document.body })
    await nextTick()
    const before = texts()

    capture(123_456)
    const busy = next({
      pps: 12_345,
      bytes: 98_765_432,
      kernel_dropped: 1234,
      protocol_counts: [['TCP', 123_465]],
    })
    busy.counts.host_count = 140
    busy.counts.connection_count = 2300
    store.applyStatus(busy)
    await nextTick()

    const moved = [...texts()].filter(([holder, text]) => before.get(holder) !== text)
    // Frames, rate, bytes, dropped, devices, conversations and a protocol chip.
    expect(moved.length).toBeGreaterThanOrEqual(7)
    for (const [holder, text] of moved) {
      const classes = [...holder.classList]
      expect(classes, `"${text}" is in equal-width figures`).toContain('tabular-nums')
      expect(
        classes.some((name) => name.startsWith('min-w-[')),
        `"${text}" has a width kept for it`,
      ).toBe(true)
      expect(classes, `"${text}" grows to the left`).toContain('text-right')
    }
  })

  it('step the elapsed time once a second, on the second', async () => {
    vi.useFakeTimers()
    const store = useCaptureStore()
    vi.setSystemTime((backend.startedAt + 10.4) * 1000)
    store.applyStatus(status())
    wrapper = mount(CaptureCounters, { attachTo: document.body })
    await nextTick()
    expect(wrapper.text()).toContain('0:10')

    // The capture keeps ticking twice a second, on a beat of its own.
    await vi.advanceTimersByTimeAsync(500)
    store.applyStatus(next())
    await nextTick()
    expect(wrapper.text()).toContain('0:10')
    await vi.advanceTimersByTimeAsync(110)
    expect(wrapper.text()).toContain('0:11')
    for (let second = 12; second < 20; second++) {
      await vi.advanceTimersByTimeAsync(1000)
      expect(wrapper.text()).toContain(`0:${second}`)
    }
  })

  it('stand still while the tab is not showing, and catch up when it is', async () => {
    vi.useFakeTimers()
    const store = useCaptureStore()
    const app = useAppStore()
    vi.setSystemTime((backend.startedAt + 3) * 1000)
    capture(100)
    store.applyStatus(status())
    wrapper = mount(CaptureCounters, { attachTo: document.body })
    await nextTick()

    app.activeView = 'topology'
    await nextTick()
    const changes = watchBar()
    for (let i = 0; i < 6; i++) {
      capture(50)
      store.applyStatus(next())
      await vi.advanceTimersByTimeAsync(500)
    }
    expect(changes()).toBe(0)

    app.activeView = 'capture'
    await nextTick()
    expect(wrapper.text()).toContain('400')
    expect(wrapper.text()).toContain('0:06')
  })
})
