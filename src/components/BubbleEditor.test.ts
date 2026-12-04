import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('@tauri-apps/api/core', async () => ({
  invoke: (await import('@/canvas/bubbles/testing')).invoke,
}))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }))

import { backend, networks, project, resetBackend, saves } from '@/canvas/bubbles/testing'
import { host } from './sidebar/fixtures'
import { useAppStore } from '@/stores/app'
import { useBubbleEditStore } from '@/stores/bubbleEdit'
import { useTopologyStore } from '@/stores/topology'
import { SWATCH_NAMES } from '@/ui/swatches'
import { pressEscape } from '@/ui/escape'
import BubbleEditor from './BubbleEditor.vue'

const CONTROL = 'net:10.0.1.0/24'
const OFFICE = 'net:10.0.2.0/24'

// Wherever the editor is shown, it is there while a bubble is being edited.
const Host = defineComponent({
  setup() {
    const edit = useBubbleEditStore()
    return () => (edit.open ? h(BubbleEditor) : null)
  },
})

describe('the editor of a bubble', () => {
  let wrapper: VueWrapper
  // The window's own Escape, as the app listens for it.
  const onWindowKey = (event: KeyboardEvent) => {
    if (event.key === 'Escape') pressEscape()
  }

  /** Open the session and the editor of one of its bubbles. */
  async function edit(key: string) {
    backend.settings.networks = [{ cidr: '10.0.1.0/24', name: 'Control', color: 'green' }]
    backend.hosts = [
      host(1),
      host(2),
      host(5, { ip_address: '10.0.2.5', network: '10.0.2.0/24', networks: ['10.0.2.0/24'] }),
    ]
    backend.links = [
      { cidr: '10.0.1.0/24', also: [], devices: 2 },
      { cidr: '10.0.2.0/24', also: [], devices: 1 },
    ]
    useAppStore().project = project()
    const topology = useTopologyStore()
    topology.buildGraph(backend.hosts, [], networks())
    backend.calls = []
    wrapper = mount(Host, { attachTo: document.body })
    const store = useBubbleEditStore()
    store.begin(key, 'title')
    await flushPromises()
    return { store, topology }
  }

  const field = () => wrapper.get('input')
  const swatch = (name: string) => wrapper.get(`[role="radio"][data-swatch="${name}"]`)
  const picked = () =>
    wrapper.findAll('[role="radio"][aria-checked="true"]').map((el) => el.attributes('data-swatch'))
  const bubble = (key: string) => useTopologyStore().bubbles.find((b) => b.key === key)!

  beforeEach(() => {
    setActivePinia(createPinia())
    resetBackend()
    window.addEventListener('keydown', onWindowKey)
  })

  afterEach(() => {
    wrapper.unmount()
    window.removeEventListener('keydown', onWindowKey)
  })

  it('is a field for the name, with the range for a placeholder, and the swatches', async () => {
    await edit(OFFICE)
    expect(field().element.value).toBe('')
    expect(field().attributes('placeholder')).toBe('10.0.2.0/24')
    // Ready to type into.
    expect(document.activeElement).toBe(field().element)
    expect(wrapper.findAll('[role="radio"]').map((el) => el.attributes('data-swatch'))).toEqual([
      'none',
      ...SWATCH_NAMES,
    ])
    expect(picked()).toEqual(['none'])
    // And nothing else: no button but the swatches.
    expect(wrapper.findAll('button')).toHaveLength(SWATCH_NAMES.length + 1)
    expect(wrapper.get('[role="dialog"]').attributes('aria-label')).toBe(
      'Name and colour of 10.0.2.0/24',
    )
  })

  it('opens on the name and the colour a network has, the name selected', async () => {
    await edit(CONTROL)
    const input = field().element
    expect(input.value).toBe('Control')
    expect([input.selectionStart, input.selectionEnd]).toEqual([0, 'Control'.length])
    expect(picked()).toEqual(['green'])
  })

  it('saves the name and the colour on Enter', async () => {
    const { store } = await edit(OFFICE)
    await field().setValue('Office')
    await swatch('violet').trigger('click')
    expect(picked()).toEqual(['violet'])
    // A colour tried is not a colour saved.
    expect(saves()).toEqual([])
    expect(store.colorOf(bubble(OFFICE))).toBe('violet')

    await field().trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(saves()).toHaveLength(1)
    expect(saves()[0].networks).toEqual([
      { cidr: '10.0.1.0/24', name: 'Control', color: 'green' },
      { cidr: '10.0.2.0/24', name: 'Office', color: 'violet' },
    ])
    expect(store.open).toBeNull()
    expect(wrapper.find('input').exists()).toBe(false)
    expect(bubble(OFFICE).title).toBe('Office · 10.0.2.0/24')
    expect(bubble(OFFICE).color).toBe('violet')
  })

  it('leaves an Enter that ends a composed character to the field', async () => {
    const { store } = await edit(OFFICE)
    await field().setValue('オフィス')
    await field().trigger('keydown', { key: 'Enter', isComposing: true })
    await flushPromises()
    expect(store.open).not.toBeNull()
    expect(saves()).toEqual([])
  })

  it('cancels on Escape, and that Escape does nothing else', async () => {
    const { store, topology } = await edit(CONTROL)
    topology.selectNode(1)
    await field().setValue('Plant')
    await swatch('pink').trigger('click')

    await field().trigger('keydown', { key: 'Escape' })
    await flushPromises()
    expect(store.open).toBeNull()
    expect(saves()).toEqual([])
    expect(bubble(CONTROL).title).toBe('Control · 10.0.1.0/24')
    expect(store.colorOf(bubble(CONTROL))).toBe('green')
    // The device is still selected: this Escape was the editor's.
    expect(topology.selectedNodeId).toBe(1)

    // The next one is the window's.
    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    expect(topology.selectedNodeId).toBeNull()
  })

  it('takes Escape wherever the focus is while it is open', async () => {
    const { store, topology } = await edit(CONTROL)
    topology.selectNode(1)
    field().element.blur()
    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    await flushPromises()
    expect(store.open).toBeNull()
    expect(topology.selectedNodeId).toBe(1)
  })

  it('keeps what is in it when something else is pressed', async () => {
    const { store } = await edit(CONTROL)
    await field().setValue('Plant')
    // A press inside it is not a press elsewhere.
    await wrapper.get('[role="dialog"]').trigger('pointerdown')
    await flushPromises()
    expect(store.open).not.toBeNull()
    expect(saves()).toEqual([])

    document.body.dispatchEvent(new Event('pointerdown', { bubbles: true }))
    await flushPromises()
    expect(saves()).toHaveLength(1)
    expect(saves()[0].networks).toEqual([{ cidr: '10.0.1.0/24', name: 'Plant', color: 'green' }])
    expect(store.open).toBeNull()
  })

  it('closes without saving when left as it was', async () => {
    const { store } = await edit(CONTROL)
    document.body.dispatchEvent(new Event('pointerdown', { bubbles: true }))
    await flushPromises()
    expect(store.open).toBeNull()
    expect(saves()).toEqual([])
  })

  it('leaves the keyboard in the name when a swatch is pressed', async () => {
    await edit(CONTROL)
    const press = new MouseEvent('mousedown', { bubbles: true, cancelable: true })
    swatch('lime').element.dispatchEvent(press)
    expect(press.defaultPrevented).toBe(true)
    // A press in the field itself is the field's: it places the caret.
    const inField = new MouseEvent('mousedown', { bubbles: true, cancelable: true })
    field().element.dispatchEvent(inField)
    expect(inField.defaultPrevented).toBe(false)
  })

  it('moves along the swatches with the arrow keys, round the ends', async () => {
    const { store } = await edit(OFFICE)
    const row = wrapper.get('[role="radiogroup"]')
    // Only the picked swatch is a stop for Tab.
    expect(
      wrapper.findAll('[role="radio"]').filter((el) => el.attributes('tabindex') === '0'),
    ).toHaveLength(1)
    await row.trigger('keydown', { key: 'ArrowRight' })
    await flushPromises()
    expect(store.color).toBe(SWATCH_NAMES[0])
    expect(document.activeElement).toBe(swatch(SWATCH_NAMES[0]).element)
    await row.trigger('keydown', { key: 'ArrowLeft' })
    await row.trigger('keydown', { key: 'ArrowLeft' })
    await flushPromises()
    expect(store.color).toBe(SWATCH_NAMES[SWATCH_NAMES.length - 1])
    // Enter there saves, like Enter in the field.
    await row.trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(saves()[0].networks[1]).toEqual({
      cidr: '10.0.2.0/24',
      name: '',
      color: SWATCH_NAMES[SWATCH_NAMES.length - 1],
    })
  })

  it('says why when the project refuses, and stays for another try or an Escape', async () => {
    const { store } = await edit(CONTROL)
    backend.refuse = 'Networks can be changed once the live capture has stopped.'
    await field().setValue('Plant')
    await field().trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toBe(
      'Networks can be changed once the live capture has stopped.',
    )
    expect(field().element.value).toBe('Plant')

    await field().trigger('keydown', { key: 'Escape' })
    await flushPromises()
    expect(store.open).toBeNull()
    expect(bubble(CONTROL).title).toBe('Control · 10.0.1.0/24')
  })

  it('gives the focus back to what opened it from the keyboard', async () => {
    const opener = document.createElement('button')
    document.body.append(opener)
    opener.focus()
    const { store } = await edit(CONTROL)
    expect(document.activeElement).toBe(field().element)
    await field().trigger('keydown', { key: 'Escape' })
    await flushPromises()
    expect(document.activeElement).toBe(opener)

    store.begin(CONTROL, 'legend')
    await flushPromises()
    await field().setValue('Plant')
    await field().trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(saves()).toHaveLength(1)
    expect(document.activeElement).toBe(opener)
    opener.remove()
  })
})
