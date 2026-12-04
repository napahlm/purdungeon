import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { Host, Mark } from '@/types/network'
import type { Highlight, HighlightDraft } from '@/types/project'
import { host } from './fixtures'

// An in-memory stand-in for the backend: it keeps the highlights and the
// devices, records what it was asked, and can be told to refuse a command.
const backend = vi.hoisted(() => ({
  highlights: [] as Highlight[],
  hosts: [] as Host[],
  nextId: 1,
  calls: [] as [string, Record<string, unknown>][],
  refuse: null as { command: string; message: string } | null,
}))

// What crosses the IPC boundary is JSON.
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    backend.calls.push([command, copy(args)])
    if (backend.refuse?.command === command) throw backend.refuse.message
    switch (command) {
      case 'get_highlights':
        return copy(backend.highlights)
      case 'save_highlight': {
        const draft = copy(args.highlight as HighlightDraft)
        const saved: Highlight = { ...draft, id: draft.id ?? backend.nextId++ }
        const known = backend.highlights.some((h) => h.id === saved.id)
        backend.highlights = known
          ? backend.highlights.map((h) => (h.id === saved.id ? saved : h))
          : [...backend.highlights, saved]
        return copy(saved)
      }
      case 'delete_highlight':
        backend.highlights = backend.highlights.filter((h) => h.id !== args.id)
        return null
      case 'reorder_highlights':
        backend.highlights = (args.ids as number[]).map(
          (id) => backend.highlights.find((h) => h.id === id)!,
        )
        return null
      case 'set_host_mark':
        for (const device of backend.hosts) {
          if ((args.hostIds as number[]).includes(device.id)) {
            device.mark = args.mark as Mark | null
            device.display = device.mark ?? 'shown'
          }
        }
        return null
      case 'save_bubble_positions':
      case 'save_node_positions':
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
      default:
        throw new Error(`unexpected command ${command}`)
    }
  },
}))

import { useHighlightsStore } from '@/stores/highlights'
import { useTopologyStore } from '@/stores/topology'
import HighlightsTab from './HighlightsTab.vue'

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

describe('the Highlights tab', () => {
  let wrapper: VueWrapper

  async function open(highlights: Highlight[], hosts: Host[] = [host(1), host(2), host(3)]) {
    backend.highlights = highlights
    backend.hosts = hosts
    useTopologyStore().buildGraph(copy(hosts), [], [])
    await useHighlightsStore().load()
    backend.calls = []
    wrapper = mount(HighlightsTab, { attachTo: document.body })
  }

  const row = (id: number) => wrapper.get(`[data-row="${id}"]`)
  const action = (id: number, title: string) => row(id).get(`button[title^="${title}"]`)
  const button = (scope: { findAll: VueWrapper['findAll'] }, text: string) =>
    scope.findAll('button').find((candidate) => candidate.text() === text)!
  const shownIds = () =>
    wrapper.findAll('[data-row]').map((el) => Number(el.attributes('data-row')))

  const PATH: Highlight = {
    id: 1,
    name: 'Laptop to the PLCs',
    note: '',
    // Device 9 went with a file that was taken out.
    host_ids: [1, 9],
    links: [[2, 3]],
  }

  beforeEach(() => {
    setActivePinia(createPinia())
    backend.nextId = 1
    backend.refuse = null
  })

  afterEach(() => wrapper.unmount())

  it('makes a highlight from a typed name and opens it for adding to', async () => {
    await open([])
    expect(wrapper.text()).toContain('No highlights yet')
    await button(wrapper, 'New highlight').trigger('click')
    const field = wrapper.get('input')
    await field.setValue('Laptop to the PLCs')
    await field.trigger('keydown', { key: 'Enter' })
    await flushPromises()

    expect(changes()).toEqual([
      [
        'save_highlight',
        { highlight: { name: 'Laptop to the PLCs', note: '', host_ids: [], links: [] } },
      ],
    ])
    expect(row(1).text()).toContain('Laptop to the PLCs')
    expect(row(1).text()).toContain('Nothing in it yet')
    // Clicks on the canvas now fill it, and the row says so.
    const highlights = useHighlightsStore()
    expect(highlights.editingId).toBe(1)
    expect(action(1, 'Adding to it').attributes('aria-pressed')).toBe('true')

    await action(1, 'Adding to it').trigger('click')
    expect(highlights.editingId).toBeNull()
    expect(highlights.activeId).toBe(1)
  })

  it('lets a name field left empty go, without making anything', async () => {
    await open([])
    await button(wrapper, 'New highlight').trigger('click')
    await wrapper.get('input').trigger('blur')
    expect(wrapper.find('input').exists()).toBe(false)
    expect(changes()).toEqual([])
  })

  it('shows a highlight on a click, brings it into view, and goes back on the next', async () => {
    await open([PATH, { ...PATH, id: 2, name: 'Second', host_ids: [], links: [] }])
    const highlights = useHighlightsStore()
    const topology = useTopologyStore()
    // Only what is still in the project is counted.
    expect(row(1).text()).toContain('1 device · 1 connection')

    await row(1).get('button[aria-label="Show Laptop to the PLCs"]').trigger('click')
    expect(highlights.activeId).toBe(1)
    // The device it names and both ends of its connection.
    expect(topology.focusTarget).toEqual([1, 2, 3])
    expect(row(1).get('button[aria-pressed="true"]').attributes('aria-label')).toBe(
      'Stop showing Laptop to the PLCs',
    )
    expect(row(2).find('button[aria-label^="Stop showing"]').exists()).toBe(false)

    topology.focusTarget = null
    await row(1).get('button[aria-label^="Stop showing"]').trigger('click')
    expect(highlights.activeId).toBeNull()
    expect(topology.focusTarget).toBeNull()
  })

  it('renames in place and keeps the old name when the field is emptied', async () => {
    await open([PATH])
    await action(1, 'Rename').trigger('click')
    await row(1).get('input').setValue('Engineering laptop')
    await row(1).get('input').trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(changes()).toEqual([
      ['save_highlight', { highlight: { ...PATH, name: 'Engineering laptop' } }],
    ])
    expect(row(1).text()).toContain('Engineering laptop')

    await action(1, 'Rename').trigger('click')
    await row(1).get('input').setValue('   ')
    await row(1).get('input').trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(changes()).toHaveLength(1)
    expect(row(1).text()).toContain('Engineering laptop')
  })

  it('saves a note on leaving the field or on Ctrl+Enter, and not on Escape', async () => {
    await open([PATH])
    await action(1, 'Add a note').trigger('click')
    await row(1).get('textarea').setValue('How the laptop reaches the PLCs.')
    await row(1).get('textarea').trigger('blur')
    await flushPromises()
    expect(changes()).toEqual([
      ['save_highlight', { highlight: { ...PATH, note: 'How the laptop reaches the PLCs.' } }],
    ])
    expect(row(1).text()).toContain('How the laptop reaches the PLCs.')

    await action(1, 'Edit the note').trigger('click')
    await row(1).get('textarea').setValue('Thrown away')
    await row(1).get('textarea').trigger('keydown', { key: 'Escape' })
    await flushPromises()
    expect(changes()).toHaveLength(1)

    await action(1, 'Edit the note').trigger('click')
    // Enter alone is a new line in a note.
    await row(1).get('textarea').trigger('keydown', { key: 'Enter' })
    expect(row(1).find('textarea').exists()).toBe(true)
    await row(1).get('textarea').setValue('Second thoughts.')
    await row(1).get('textarea').trigger('keydown', { key: 'Enter', ctrlKey: true })
    await flushPromises()
    expect(changes()[1]).toEqual([
      'save_highlight',
      { highlight: { ...PATH, note: 'Second thoughts.' } },
    ])
  })

  it('asks in the row before deleting one', async () => {
    await open([PATH])
    await action(1, 'Delete this highlight').trigger('click')
    expect(row(1).text()).toContain('The devices and connections it picks out stay as they are.')
    await button(row(1), 'Keep').trigger('click')
    expect(changes()).toEqual([])

    await action(1, 'Delete this highlight').trigger('click')
    await button(row(1), 'Delete').trigger('click')
    await flushPromises()
    expect(changes()).toEqual([['delete_highlight', { id: 1 }]])
    expect(shownIds()).toEqual([])
  })

  it('moves a row with the arrow keys on its handle', async () => {
    await open([PATH, { ...PATH, id: 2, name: 'Second' }, { ...PATH, id: 3, name: 'Third' }])
    await row(3).get('[data-handle]').trigger('keydown', { key: 'ArrowUp' })
    await flushPromises()
    expect(changes()).toEqual([['reorder_highlights', { ids: [1, 3, 2] }]])
    expect(shownIds()).toEqual([1, 3, 2])
  })

  it('says what went wrong in words, and puts the list back as the project has it', async () => {
    await open([PATH])
    backend.refuse = { command: 'save_highlight', message: 'database error: disk full' }
    await action(1, 'Rename').trigger('click')
    await row(1).get('input').setValue('Never stored')
    await row(1).get('input').trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toContain('disk full')
    expect(row(1).text()).toContain('Laptop to the PLCs')
    expect(row(1).text()).not.toContain('Never stored')
  })

  it('lists the devices the user greyed out or hid, each one click from coming back', async () => {
    await open(
      [],
      [
        host(1, { mark: 'hidden', display: 'hidden' }),
        host(2, { mark: 'dimmed', display: 'dimmed' }),
        // Hidden with its file, not by the user: that is the Files tab's business.
        host(3, { display: 'hidden' }),
        host(4),
      ],
    )
    const section = wrapper.get('section')
    const listed = () => section.findAll('li').map((item) => item.text())
    expect(listed()).toHaveLength(2)
    expect(listed()[0]).toContain('10.0.1.1')
    expect(listed()[0]).toContain('hidden')
    expect(listed()[1]).toContain('10.0.1.2')
    expect(listed()[1]).toContain('greyed out')

    await section.get('button[title="Show 10.0.1.1 as usual again"]').trigger('click')
    await flushPromises()
    expect(changes()).toEqual([['set_host_mark', { hostIds: [1], mark: null }]])
    expect(listed()).toHaveLength(1)

    await button(section, 'Show all').trigger('click')
    await flushPromises()
    expect(changes()[1]).toEqual(['set_host_mark', { hostIds: [2], mark: null }])
    expect(listed()).toHaveLength(0)
    expect(section.text()).toContain('is listed here')
  })
})
