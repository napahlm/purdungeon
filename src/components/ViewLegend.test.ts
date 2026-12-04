import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'
import type { NetworkInfo } from '@/types/network'
import { host } from './sidebar/fixtures'

// The legend reads what the store holds. Naming and colouring a network
// from its line is all it asks of the backend, beside the store's own
// delayed save of where things sit.
vi.mock('@tauri-apps/api/core', async () => ({
  invoke: (await import('@/canvas/bubbles/testing')).invoke,
}))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }))

import { backend, networks, project, resetBackend, saves } from '@/canvas/bubbles/testing'
import { useAppStore } from '@/stores/app'
import { useBubbleEditStore } from '@/stores/bubbleEdit'
import { useTopologyStore } from '@/stores/topology'
import ViewLegend from './ViewLegend.vue'

const NETWORKS: NetworkInfo[] = [
  {
    cidr: '10.0.1.0/24',
    also: ['fd00:1::/64'],
    name: 'Control',
    color: null,
    origin: 'declared',
    devices: 2,
  },
]

describe('the legend', () => {
  let wrapper: VueWrapper

  async function open() {
    const topology = useTopologyStore()
    topology.buildGraph(
      [
        host(1),
        host(2),
        host(7, { ip_address: '8.8.8.8', is_external: true, network: null, networks: [] }),
      ],
      [],
      NETWORKS,
    )
    wrapper = mount(ViewLegend, { attachTo: document.body })
    await nextTick()
    return topology
  }

  /** The lines of the legend: what each says, name then count, and its
   *  buttons. */
  const lines = () =>
    wrapper.findAll('div.group').map((el) => ({
      text: el
        .findAll('span')
        .map((part) => part.text())
        .filter((said) => said !== '')
        .join(' | '),
      toggle: el.get('button[aria-pressed]'),
      fold: el.find('button[data-fold]'),
      edit: el.find('button[data-edit]'),
      dot: el.get('span.rounded-full'),
      lit: el.classes().includes('bg-bg-elevated'),
    }))

  beforeEach(() => {
    setActivePinia(createPinia())
    resetBackend()
  })
  afterEach(() => wrapper.unmount())

  it('lists the outside as one line with its addresses, and the networks with their devices', async () => {
    await open()
    expect(lines().map((line) => line.text)).toEqual(['Outside | 1', 'Control · 10.0.1.0/24 | 2'])
    // A network's other ranges are a hover away.
    expect(lines()[1].toggle.attributes('title')).toBe(
      'Hide Control · 10.0.1.0/24\nAlso fd00:1::/64',
    )
    expect(lines()[0].toggle.attributes('title')).toBe('Hide Outside')
    // Only the outside can be folded or opened, and only a network can be
    // named and coloured.
    expect(lines()[1].fold.exists()).toBe(false)
    expect(lines()[0].edit.exists()).toBe(false)
    expect(lines()[1].edit.exists()).toBe(true)
  })

  it('opens the outside into a bubble of every address and folds it back, from its line', async () => {
    const topology = await open()
    const [outside] = lines()
    expect(outside.fold.attributes('aria-label')).toContain('Show every outside address')
    await outside.fold.trigger('click')
    expect(topology.collapseExternal).toBe(false)
    // That was the switch's click, not one that hides the line.
    expect(topology.hiddenBands.size).toBe(0)
    expect(lines()[0].text).toBe('External | 1')
    expect(lines()[0].fold.attributes('aria-label')).toContain('Collapse')

    await lines()[0].fold.trigger('click')
    expect(topology.collapseExternal).toBe(true)
    expect(lines()[0].text).toBe('Outside | 1')
  })

  it('hides a line and shows it again on a click, as before', async () => {
    const topology = await open()
    await lines()[0].toggle.trigger('click')
    expect(topology.hiddenBands.has('external')).toBe(true)
    expect(topology.outside).toBeNull()
    expect(lines()[0].toggle.attributes('aria-pressed')).toBe('false')
    expect(lines()[0].toggle.attributes('title')).toBe('Show Outside')
    // Switched off, a line gives no count.
    expect(lines()[0].text).toBe('Outside')

    await lines()[0].toggle.trigger('click')
    expect(topology.hiddenBands.size).toBe(0)
    expect(topology.outside).not.toBeNull()
  })

  describe('naming and colouring a network from its line', () => {
    /** Open a project of two networks, a device with no address and the
     *  outside, the first network named and coloured. */
    async function openProject() {
      backend.settings.networks = [{ cidr: '10.0.1.0/24', name: 'Control', color: 'green' }]
      backend.hosts = [
        host(1),
        host(2),
        host(5, { ip_address: '10.0.2.5', network: '10.0.2.0/24', networks: ['10.0.2.0/24'] }),
        host(7, { ip_address: '8.8.8.8', is_external: true, network: null, networks: [] }),
        host(9, { ip_address: null, network: null, networks: [] }),
      ]
      backend.links = [
        { cidr: '10.0.1.0/24', also: [], devices: 2 },
        { cidr: '10.0.2.0/24', also: [], devices: 1 },
      ]
      useAppStore().project = project()
      const topology = useTopologyStore()
      topology.buildGraph(backend.hosts, [], networks())
      backend.calls = []
      wrapper = mount(ViewLegend, { attachTo: document.body })
      await flushPromises()
      return { topology, edit: useBubbleEditStore() }
    }

    const editor = () => wrapper.find('[role="dialog"]')

    it('shows the colour of a network on its line, and the neutral on the others', async () => {
      await openProject()
      const [outside, control, office, unaddressed] = lines()
      expect(control.text).toBe('Control · 10.0.1.0/24 | 2')
      expect(control.dot.attributes('data-swatch')).toBe('green')
      expect(control.dot.attributes('style')).toContain('var(--color-swatch-green)')
      for (const line of [outside, office, unaddressed]) {
        expect(line.dot.attributes('data-swatch')).toBeUndefined()
        expect(line.dot.attributes('style')).not.toContain('--color-swatch')
      }
      // A way to name and colour a network, and nothing dead on the rest.
      expect(control.edit.attributes('aria-label')).toBe('Name and colour Control · 10.0.1.0/24')
      expect(office.edit.attributes('aria-label')).toBe('Name and colour 10.0.2.0/24')
      expect(outside.edit.exists()).toBe(false)
      expect(unaddressed.edit.exists()).toBe(false)
    })

    it('opens the editor under the line, and saves what is put in it', async () => {
      const { topology, edit } = await openProject()
      expect(editor().exists()).toBe(false)
      const button = lines()[2].edit
      ;(button.element as HTMLElement).focus()
      await button.trigger('click')
      await flushPromises()
      expect(edit.open).toMatchObject({ key: 'net:10.0.2.0/24', place: 'legend' })
      expect(editor().exists()).toBe(true)
      // That was the button's click, not one that hides the line.
      expect(topology.hiddenBands.size).toBe(0)
      // The line it belongs to stays lit while it is open.
      expect(lines().map((line) => line.lit)).toEqual([false, false, true, false])

      const field = wrapper.get('input')
      expect(field.attributes('placeholder')).toBe('10.0.2.0/24')
      expect(document.activeElement).toBe(field.element)
      await field.setValue('Office')
      await wrapper.get('[role="radio"][data-swatch="pink"]').trigger('click')
      // The line shows the colour being tried before it is saved.
      expect(lines()[2].dot.attributes('data-swatch')).toBe('pink')
      expect(saves()).toEqual([])

      await field.trigger('keydown', { key: 'Enter' })
      await flushPromises()
      expect(saves()).toHaveLength(1)
      expect(saves()[0].networks).toEqual([
        { cidr: '10.0.1.0/24', name: 'Control', color: 'green' },
        { cidr: '10.0.2.0/24', name: 'Office', color: 'pink' },
      ])
      expect(editor().exists()).toBe(false)
      expect(lines()[2].text).toBe('Office · 10.0.2.0/24 | 1')
      expect(lines()[2].dot.attributes('data-swatch')).toBe('pink')
      expect(lines()[2].lit).toBe(false)
      // Opened from the keyboard, it hands the keyboard back.
      expect(document.activeElement).toBe(lines()[2].edit.element)
    })

    it('drops a colour that was only tried when the editor is cancelled', async () => {
      const { edit } = await openProject()
      await lines()[1].edit.trigger('click')
      await flushPromises()
      await wrapper.get('[role="radio"][data-swatch="none"]').trigger('click')
      expect(lines()[1].dot.attributes('data-swatch')).toBeUndefined()
      await wrapper.get('input').trigger('keydown', { key: 'Escape' })
      await flushPromises()
      expect(edit.open).toBeNull()
      expect(saves()).toEqual([])
      expect(lines()[1].dot.attributes('data-swatch')).toBe('green')
    })

    it('leaves the editor to the canvas when it was opened from a title', async () => {
      const { edit } = await openProject()
      edit.begin('net:10.0.1.0/24', 'title')
      await flushPromises()
      expect(editor().exists()).toBe(false)
      // The line still shows what is tried there.
      edit.color = 'violet'
      await flushPromises()
      expect(lines()[1].dot.attributes('data-swatch')).toBe('violet')
      expect(lines()[1].lit).toBe(false)
    })
  })
})
