import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { Highlight, HighlightDraft } from '@/types/project'

// An in-memory stand-in for the backend's highlights.
const backend = vi.hoisted(() => ({
  highlights: [] as Highlight[],
  nextId: 10,
  saved: [] as HighlightDraft[],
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
        if (backend.refuse) throw 'database error: disk full'
        const draft = copy(args.highlight as HighlightDraft)
        backend.saved.push(draft)
        const saved: Highlight = { ...draft, id: draft.id ?? backend.nextId++ }
        backend.highlights = [...backend.highlights.filter((h) => h.id !== saved.id), saved]
        return copy(saved)
      }
      default:
        throw new Error(`unexpected command ${command}`)
    }
  },
}))

import { useHighlightsStore } from '@/stores/highlights'
import HighlightMenu from './HighlightMenu.vue'

describe('"Add to highlight"', () => {
  let wrapper: VueWrapper

  async function open(target: { hostId: number } | { link: [number, number] }) {
    await useHighlightsStore().load()
    wrapper = mount(HighlightMenu, { props: { target }, attachTo: document.body })
    await wrapper.get('button[aria-haspopup="menu"]').trigger('click')
    await flushPromises()
  }

  const item = (name: string) =>
    wrapper.findAll('[role="menuitemcheckbox"]').find((el) => el.text() === name)!

  beforeEach(() => {
    setActivePinia(createPinia())
    backend.highlights = [
      { id: 1, name: 'Laptop to the PLCs', note: '', host_ids: [4], links: [[4, 7]] },
      { id: 2, name: 'Unknown vendors', note: '', host_ids: [], links: [] },
    ]
    backend.nextId = 10
    backend.saved = []
    backend.refuse = false
  })

  afterEach(() => wrapper.unmount())

  it('ticks the highlights a device is in, and a click puts it in or takes it out', async () => {
    await open({ hostId: 4 })
    expect(item('Laptop to the PLCs').attributes('aria-checked')).toBe('true')
    expect(item('Unknown vendors').attributes('aria-checked')).toBe('false')

    await item('Unknown vendors').trigger('click')
    await flushPromises()
    expect(backend.saved).toEqual([
      { id: 2, name: 'Unknown vendors', note: '', host_ids: [4], links: [] },
    ])
    // The menu stays open: the same device often belongs in more than one.
    expect(item('Unknown vendors').attributes('aria-checked')).toBe('true')

    await item('Laptop to the PLCs').trigger('click')
    await flushPromises()
    expect(backend.saved[1]).toMatchObject({ id: 1, host_ids: [] })
    expect(item('Laptop to the PLCs').attributes('aria-checked')).toBe('false')
  })

  it('does the same for the connection between two devices, whichever end is named first', async () => {
    await open({ link: [7, 4] })
    expect(item('Laptop to the PLCs').attributes('aria-checked')).toBe('true')
    await item('Unknown vendors').trigger('click')
    await flushPromises()
    expect(backend.saved).toEqual([
      { id: 2, name: 'Unknown vendors', note: '', host_ids: [], links: [[4, 7]] },
    ])
  })

  it('starts a new highlight with the device in it, showing and not being added to', async () => {
    await open({ hostId: 5 })
    await wrapper.get('[role="menuitem"]').trigger('click')
    const field = wrapper.get('input')
    await field.setValue('Engineering laptop')
    await field.trigger('keydown', { key: 'Enter' })
    await flushPromises()

    expect(backend.saved).toEqual([
      { name: 'Engineering laptop', note: '', host_ids: [5], links: [] },
    ])
    const highlights = useHighlightsStore()
    expect(highlights.activeId).toBe(10)
    expect(highlights.editingId).toBeNull()
    expect(wrapper.find('[role="menu"]').exists()).toBe(false)
  })

  it('closes on Escape without the window hearing of it', async () => {
    const reachedWindow = vi.fn()
    window.addEventListener('keydown', reachedWindow)
    await open({ hostId: 4 })
    // Naming a new one: the first Escape gives up the name, the second the menu.
    await wrapper.get('[role="menuitem"]').trigger('click')
    await wrapper.get('input').trigger('keydown', { key: 'Escape' })
    expect(wrapper.find('input').exists()).toBe(false)
    expect(wrapper.find('[role="menu"]').exists()).toBe(true)
    await item('Unknown vendors').trigger('keydown', { key: 'Escape' })
    expect(wrapper.find('[role="menu"]').exists()).toBe(false)
    expect(reachedWindow).not.toHaveBeenCalled()
    window.removeEventListener('keydown', reachedWindow)
  })

  it('says what went wrong in the menu, and unticks what was not stored', async () => {
    await open({ hostId: 4 })
    backend.refuse = true
    await item('Unknown vendors').trigger('click')
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toContain('disk full')
    expect(item('Unknown vendors').attributes('aria-checked')).toBe('false')
  })
})
