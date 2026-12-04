import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { Display } from '@/types/network'
import type { SourceInfo } from '@/types/project'
import { liveRun, PROJECT, runningCapture, source } from './fixtures'

// The tab changes files through `invoke`; a small in-memory stand-in for the
// backend answers, keeps a record of what it was asked, and can be told to
// refuse a command.
const backend = vi.hoisted(() => ({
  sources: [] as SourceInfo[],
  calls: [] as [string, Record<string, unknown>][],
  refuse: null as { command: string; message: string } | null,
}))

// What crosses the IPC boundary is JSON.
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    backend.calls.push([command, args])
    if (backend.refuse?.command === command) throw backend.refuse.message
    const one = (id: unknown) => backend.sources.find((file) => file.id === id)
    switch (command) {
      case 'get_project':
        return copy(PROJECT)
      case 'get_sources':
        return copy(backend.sources)
      case 'set_source_display':
        one(args.id)!.display = args.display as Display
        return null
      case 'rename_source':
        one(args.id)!.name = args.name as string | null
        return null
      case 'remove_source':
        backend.sources = backend.sources.filter((file) => file.id !== args.id)
        return null
      case 'reorder_sources':
        backend.sources = (args.ids as number[]).map((id) => one(id)!)
        return null
      case 'get_time_range':
        return [0, 0]
      // Everything a refresh of the view reads: an empty network.
      case 'get_hosts':
      case 'get_connections':
      case 'get_networks':
      case 'get_findings':
      case 'get_traffic_histogram':
      case 'get_node_positions':
      case 'get_route_links':
      case 'get_questions':
      case 'get_highlights':
        return []
      case 'save_bubble_positions':
      case 'save_node_positions':
        return null
      default:
        throw new Error(`unexpected command ${command}`)
    }
  },
}))

import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import FilesTab from './FilesTab.vue'

/** The canvas writes its arrangement down a moment after it comes to rest.
 *  When that lands depends on how fast the machine is, and it is not what
 *  these tests are about. */
const ARRANGEMENT = ['save_bubble_positions', 'save_node_positions']

/** What the backend was asked to change, leaving out what was only read and
 *  the canvas's own saves. */
function changes(): [string, Record<string, unknown>][] {
  return backend.calls.filter(
    ([command]) => !command.startsWith('get_') && !ARRANGEMENT.includes(command),
  )
}

describe('the Files tab', () => {
  let wrapper: VueWrapper

  function open(sources: SourceInfo[]) {
    backend.sources = sources
    useAppStore().setProject(copy(PROJECT), copy(sources))
    wrapper = mount(FilesTab, { attachTo: document.body })
  }

  const row = (id: number) => wrapper.get(`[data-row="${id}"]`)
  const action = (id: number, title: string) => row(id).get(`button[title^="${title}"]`)
  const shownIds = () =>
    wrapper.findAll('[data-row]').map((el) => Number(el.attributes('data-row')))
  const name = (id: number) => row(id).get('span.font-mono')

  beforeEach(() => {
    setActivePinia(createPinia())
    backend.calls = []
    backend.refuse = null
  })

  afterEach(() => wrapper.unmount())

  it('lists every file in the user’s order, with its name and what it is', () => {
    open([source(2, { label: 'floor.pcapng', format_label: 'pcapng capture' }), source(1)])
    expect(shownIds()).toEqual([2, 1])
    expect(name(2).text()).toBe('floor.pcapng')
    expect(row(2).text()).toContain('pcapng capture')
    expect(row(2).text()).toContain('100 packets')
  })

  it('hides a file and shows it again', async () => {
    open([source(1), source(2)])
    await action(1, 'Hide').trigger('click')
    // The row says so at once, ahead of the backend.
    expect(action(1, 'Hidden').attributes('aria-pressed')).toBe('true')
    expect(name(1).classes()).toContain('line-through')
    await flushPromises()
    expect(changes()).toEqual([['set_source_display', { id: 1, display: 'hidden' }]])
    expect(useAppStore().files[0].display).toBe('hidden')
    expect(action(1, 'Hidden').attributes('aria-pressed')).toBe('true')

    await action(1, 'Hidden').trigger('click')
    await flushPromises()
    expect(changes()[1]).toEqual(['set_source_display', { id: 1, display: 'shown' }])
    expect(name(1).classes()).not.toContain('line-through')
  })

  it('greys a file out, and hiding a greyed file hides it instead', async () => {
    open([source(1)])
    await action(1, 'Grey out').trigger('click')
    await flushPromises()
    expect(changes()).toEqual([['set_source_display', { id: 1, display: 'dimmed' }]])
    expect(action(1, 'Greyed out').attributes('aria-pressed')).toBe('true')
    expect(action(1, 'Hide').attributes('aria-pressed')).toBe('false')

    await action(1, 'Hide').trigger('click')
    await flushPromises()
    expect(changes()[1]).toEqual(['set_source_display', { id: 1, display: 'hidden' }])
    expect(action(1, 'Grey out').attributes('aria-pressed')).toBe('false')
  })

  it('renames a file in place: Enter saves, Escape cancels, empty goes back to its own name', async () => {
    open([source(1, { label: 'plant.pcap' })])
    const reachedWindow = vi.fn()
    window.addEventListener('keydown', reachedWindow)

    await name(1).trigger('dblclick')
    const field = () => row(1).get('input')
    expect((field().element as HTMLInputElement).value).toBe('plant.pcap')
    await field().setValue('  Plant A, night shift ')
    await field().trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(changes()).toEqual([['rename_source', { id: 1, name: 'Plant A, night shift' }]])
    expect(name(1).text()).toBe('Plant A, night shift')
    // The name it came with is still to be found, with where it came from.
    expect(name(1).attributes('title')).toContain('File: plant.pcap')

    // Escape leaves the name alone, and stays in the field: the window's own
    // Escape (which clears the selection on the canvas) never hears of it.
    await action(1, 'Rename').trigger('click')
    await field().setValue('something else')
    await field().trigger('keydown', { key: 'Escape' })
    await flushPromises()
    expect(changes()).toHaveLength(1)
    expect(name(1).text()).toBe('Plant A, night shift')
    expect(reachedWindow.mock.calls.filter(([event]) => event.key === 'Escape')).toEqual([])

    await action(1, 'Rename').trigger('click')
    await field().setValue('')
    await field().trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(changes()[1]).toEqual(['rename_source', { id: 1, name: null }])
    expect(name(1).text()).toBe('plant.pcap')

    window.removeEventListener('keydown', reachedWindow)
  })

  it('asks in the row before taking a file out', async () => {
    open([source(1), source(2)])
    await action(1, 'Take this file out').trigger('click')
    expect(row(1).text()).toContain('What only this file showed goes with it.')
    // "Keep" changes nothing.
    await row(1)
      .findAll('button')
      .find((button) => button.text() === 'Keep')!
      .trigger('click')
    expect(changes()).toEqual([])

    await action(1, 'Take this file out').trigger('click')
    await row(1)
      .findAll('button')
      .find((button) => button.text() === 'Remove')!
      .trigger('click')
    await flushPromises()
    expect(changes()).toEqual([['remove_source', { id: 1 }]])
    expect(shownIds()).toEqual([2])
  })

  it('says what went wrong in words, and leaves the row as it was and usable', async () => {
    open([source(1)])
    backend.refuse = {
      command: 'set_source_display',
      message: 'Stop the live capture before hiding files.',
    }
    await action(1, 'Hide').trigger('click')
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toContain(
      'Stop the live capture before hiding files.',
    )
    // Not hidden after all, and nothing about the row is stuck.
    expect(action(1, 'Hide').attributes('aria-pressed')).toBe('false')
    expect(name(1).classes()).not.toContain('line-through')
    for (const button of row(1).findAll('button')) {
      expect(button.attributes('disabled')).toBeUndefined()
    }

    // The next try goes through, and the complaint goes away.
    backend.refuse = null
    await action(1, 'Hide').trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    expect(action(1, 'Hidden').attributes('aria-pressed')).toBe('true')
  })

  it('recovers the same way from a failed rename and a failed removal', async () => {
    open([source(1, { label: 'plant.pcap' })])
    backend.refuse = { command: 'rename_source', message: 'database error: disk full' }
    await name(1).trigger('dblclick')
    await row(1).get('input').setValue('Plant A')
    await row(1).get('input').trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toContain('disk full')
    expect(name(1).text()).toBe('plant.pcap')

    backend.refuse = { command: 'remove_source', message: 'database error: disk full' }
    await action(1, 'Take this file out').trigger('click')
    await row(1)
      .findAll('button')
      .find((button) => button.text() === 'Remove')!
      .trigger('click')
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toContain('disk full')
    // Still there, no longer "Removing…", and its buttons work.
    expect(row(1).text()).not.toContain('Removing')
    expect(row(1).classes()).not.toContain('opacity-50')
    expect(action(1, 'Take this file out').attributes('disabled')).toBeUndefined()
  })

  it('moves a row with the arrow keys on its handle', async () => {
    open([source(1), source(2), source(3)])
    await row(2).get('[data-handle]').trigger('keydown', { key: 'ArrowUp' })
    await flushPromises()
    expect(changes()).toEqual([['reorder_sources', { ids: [2, 1, 3] }]])
    expect(shownIds()).toEqual([2, 1, 3])
    // The top row has nowhere further up to go.
    await row(2).get('[data-handle]').trigger('keydown', { key: 'ArrowUp' })
    await flushPromises()
    expect(changes()).toHaveLength(1)
  })

  it('sorts without touching the user’s order, until that order is kept', async () => {
    open([
      source(1, { label: 'b.pcap' }),
      source(2, { label: 'c.pcap' }),
      source(3, { label: 'a.pcap' }),
    ])
    await wrapper.get('button[aria-haspopup="listbox"]').trigger('click')
    await wrapper
      .findAll('[role="option"]')
      .find((option) => option.text() === 'Name')!
      .trigger('click')
    expect(shownIds()).toEqual([3, 1, 2])
    expect(changes()).toEqual([])
    // Sorted, the rows cannot be dragged: there is no order of the user's to change.
    expect(row(1).get('[data-handle]').attributes('aria-disabled')).toBe('true')

    await wrapper
      .findAll('button')
      .find((button) => button.text() === 'Keep this order')!
      .trigger('click')
    await flushPromises()
    expect(changes()).toEqual([['reorder_sources', { ids: [3, 1, 2] }]])
    expect(useAppStore().files.map((file) => file.id)).toEqual([3, 1, 2])
    expect(row(1).get('[data-handle]').attributes('aria-disabled')).toBe('false')
  })

  it('keeps the capture in progress at the top, marked LIVE, counting, and in place', async () => {
    const capture = useCaptureStore()
    capture.applyStatus(runningCapture(42))
    useAppStore().liveCounts = runningCapture(42).counts
    open([source(1), source(2), liveRun(3)])

    expect(shownIds()).toEqual([3, 1, 2])
    expect(row(3).text()).toContain('LIVE')
    expect(row(3).text()).toContain('42 packets')
    expect(row(1).text()).not.toContain('LIVE')
    // It cannot be moved, and nothing can be taken out while it runs.
    expect(row(3).get('[data-handle]').attributes('aria-disabled')).toBe('true')
    for (const id of [3, 1]) {
      expect(action(id, 'Take this file out').attributes('disabled')).toBeDefined()
      expect(action(id, 'Take this file out').attributes('title')).toContain(
        'Stop the live capture first.',
      )
    }

    // The count follows the capture.
    useAppStore().liveCounts = runningCapture(57).counts
    await flushPromises()
    expect(row(3).text()).toContain('57 packets')

    // The other rows still move, around it: its own place is not theirs to take.
    await row(3).get('[data-handle]').trigger('keydown', { key: 'ArrowDown' })
    await row(1).get('[data-handle]').trigger('keydown', { key: 'ArrowUp' })
    await flushPromises()
    expect(changes()).toEqual([])
    await row(1).get('[data-handle]').trigger('keydown', { key: 'ArrowDown' })
    await flushPromises()
    expect(changes()).toEqual([['reorder_sources', { ids: [2, 1, 3] }]])
    expect(shownIds()).toEqual([3, 2, 1])
  })
})
