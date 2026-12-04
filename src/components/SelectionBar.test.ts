import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { Host, Mark } from '@/types/network'
import type { Highlight, HighlightDraft } from '@/types/project'
import { host } from './sidebar/fixtures'

// An in-memory stand-in for the backend's devices and highlights: it keeps
// what it was told, and can be told to refuse.
const backend = vi.hoisted(() => ({
  hosts: [] as Host[],
  highlights: [] as Highlight[],
  nextId: 10,
  saved: [] as HighlightDraft[],
  marks: [] as Record<string, unknown>[],
  refuse: false,
}))

// What crosses the IPC boundary is JSON.
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    switch (command) {
      case 'get_highlights':
        return copy(backend.highlights)
      case 'save_highlight': {
        const draft = copy(args.highlight as HighlightDraft)
        backend.saved.push(draft)
        const saved: Highlight = { ...draft, id: draft.id ?? backend.nextId++ }
        backend.highlights = [...backend.highlights.filter((h) => h.id !== saved.id), saved]
        return copy(saved)
      }
      case 'set_host_mark':
        if (backend.refuse) throw 'database error: disk full'
        backend.marks.push(copy(args))
        for (const device of backend.hosts) {
          if ((args.hostIds as number[]).includes(device.id)) {
            device.mark = args.mark as Mark | null
            device.display = device.mark ?? 'shown'
          }
        }
        return null
      case 'get_hosts':
        return copy(backend.hosts)
      case 'get_time_range':
        return [0, 0]
      case 'get_connections':
      case 'get_networks':
      case 'get_findings':
      case 'get_route_links':
      case 'get_questions':
        return []
      // The canvas's own delayed save of where things sit.
      case 'save_bubble_positions':
      case 'save_node_positions':
        return null
      default:
        throw new Error(`unexpected command ${command}`)
    }
  },
}))

import { useHighlightsStore } from '@/stores/highlights'
import { pairKey, useTopologyStore } from '@/stores/topology'
import SelectionBar from './SelectionBar.vue'

describe('the selection bar', () => {
  let wrapper: VueWrapper

  /** Open the session and select these devices and links, as modifier
   *  clicks on the canvas would. */
  async function select(hostIds: number[], links: [number, number][] = []) {
    const topology = useTopologyStore()
    topology.buildGraph(copy(backend.hosts), [], [])
    for (const id of hostIds) topology.toggleNode(id)
    for (const [a, b] of links) topology.toggleLink(pairKey(a, b))
    await useHighlightsStore().load()
    wrapper = mount(SelectionBar, { attachTo: document.body })
    await flushPromises()
    return topology
  }

  const button = (label: string) => wrapper.findAll('button').find((el) => el.text() === label)!
  const item = (name: string) =>
    wrapper.findAll('[role="menuitemcheckbox"]').find((el) => el.text() === name)!

  async function openMenu() {
    await wrapper.get('button[aria-haspopup="menu"]').trigger('click')
    await flushPromises()
  }

  beforeEach(() => {
    setActivePinia(createPinia())
    backend.hosts = [host(1), host(2), host(3), host(4)]
    backend.highlights = [
      { id: 1, name: 'Holds them all', note: '', host_ids: [1, 2, 9], links: [[2, 3]] },
      { id: 2, name: 'Holds some', note: '', host_ids: [2], links: [[5, 6]] },
      { id: 3, name: 'Holds none', note: '', host_ids: [], links: [] },
    ]
    backend.nextId = 10
    backend.saved = []
    backend.marks = []
    backend.refuse = false
  })

  afterEach(() => wrapper.unmount())

  it('is there for several things and not for one, and says what is selected', async () => {
    const topology = await select([1])
    expect(wrapper.find('[role="toolbar"]').exists()).toBe(false)

    topology.toggleNode(2)
    await flushPromises()
    expect(wrapper.get('[role="status"]').text()).toBe('2 devices selected')

    topology.toggleLink(pairKey(3, 2))
    await flushPromises()
    expect(wrapper.get('[role="status"]').text()).toBe('2 devices, 1 connection selected')

    // Connections alone have nothing to grey out or hide.
    topology.toggleNode(1)
    topology.toggleNode(2)
    topology.toggleLink(pairKey(1, 2))
    await flushPromises()
    expect(wrapper.get('[role="status"]').text()).toBe('2 connections selected')
    expect(button('Grey out')).toBeUndefined()
    expect(button('Hide')).toBeUndefined()

    await button('Clear').trigger('click')
    expect(topology.selectionCount).toBe(0)
    expect(wrapper.find('[role="toolbar"]').exists()).toBe(false)
  })

  it('ticks a highlight that holds all of them, and marks one that holds some', async () => {
    await select([1, 2], [[3, 2]])
    await openMenu()
    expect(item('Holds them all').attributes('aria-checked')).toBe('true')
    expect(item('Holds some').attributes('aria-checked')).toBe('mixed')
    expect(item('Holds none').attributes('aria-checked')).toBe('false')
  })

  it('adds all of them with one click, and takes all of them out with the next', async () => {
    await select([1, 2], [[3, 2]])
    await openMenu()

    // What a highlight holds already stays where it is in it.
    await item('Holds some').trigger('click')
    await flushPromises()
    expect(backend.saved).toEqual([
      {
        id: 2,
        name: 'Holds some',
        note: '',
        host_ids: [2, 1],
        links: [
          [5, 6],
          [2, 3],
        ],
      },
    ])
    expect(item('Holds some').attributes('aria-checked')).toBe('true')

    await item('Holds none').trigger('click')
    await flushPromises()
    expect(backend.saved[1]).toEqual({
      id: 3,
      name: 'Holds none',
      note: '',
      host_ids: [1, 2],
      links: [[2, 3]],
    })

    // Out again: all of them and nothing else, in one write.
    await item('Holds them all').trigger('click')
    await flushPromises()
    expect(backend.saved[2]).toEqual({
      id: 1,
      name: 'Holds them all',
      note: '',
      host_ids: [9],
      links: [],
    })
    expect(item('Holds them all').attributes('aria-checked')).toBe('false')
    expect(backend.saved).toHaveLength(3)
  })

  it('starts a new highlight with everything selected in it', async () => {
    const topology = await select([4, 1], [[3, 2]])
    await openMenu()
    await wrapper.get('[role="menuitem"]').trigger('click')
    const field = wrapper.get('input')
    await field.setValue('Cell 4')
    await field.trigger('keydown', { key: 'Enter' })
    await flushPromises()

    expect(backend.saved).toEqual([{ name: 'Cell 4', note: '', host_ids: [4, 1], links: [[2, 3]] }])
    // It shows, and the selection it was made from is still there.
    const highlights = useHighlightsStore()
    expect(highlights.activeId).toBe(10)
    expect(highlights.editingId).toBeNull()
    expect(topology.selectionCount).toBe(3)
  })

  it('greys the selected devices out and shows them as usual again', async () => {
    const topology = await select([1, 2], [[3, 2]])
    expect(button('Grey out').attributes('aria-pressed')).toBe('false')
    await button('Grey out').trigger('click')
    await flushPromises()
    expect(backend.marks).toEqual([{ hostIds: [1, 2], mark: 'dimmed' }])
    expect(button('Grey out').attributes('aria-pressed')).toBe('true')
    // They are still selected, for whatever comes next.
    expect(topology.selectionCount).toBe(3)

    await button('Grey out').trigger('click')
    await flushPromises()
    expect(backend.marks[1]).toEqual({ hostIds: [1, 2], mark: null })
    expect(button('Grey out').attributes('aria-pressed')).toBe('false')
  })

  it('hides the selected devices, which ends the selection', async () => {
    const topology = await select([1, 2], [[3, 2]])
    await button('Hide').trigger('click')
    await flushPromises()
    expect(backend.marks).toEqual([{ hostIds: [1, 2], mark: 'hidden' }])
    expect(topology.selectionCount).toBe(0)
    expect(topology.nodesByHostId.has(1)).toBe(false)
    expect(wrapper.find('[role="toolbar"]').exists()).toBe(false)
  })

  it('says what went wrong and keeps the selection', async () => {
    const topology = await select([1, 2])
    backend.refuse = true
    await button('Hide').trigger('click')
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toContain('disk full')
    expect(topology.selectionCount).toBe(2)
    expect(button('Hide').attributes('disabled')).toBeUndefined()

    // It was about that selection: another one starts without it.
    topology.toggleNode(3)
    await flushPromises()
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
  })
})
