import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('@tauri-apps/api/core', async () => ({
  invoke: (await import('@/canvas/bubbles/testing')).invoke,
}))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }))

import { backend, networks, project, resetBackend, saves } from '@/canvas/bubbles/testing'
import { host } from './sidebar/fixtures'
import type { DeclaredNetwork } from '@/types/project'
import { useAppStore } from '@/stores/app'
import { useTopologyStore } from '@/stores/topology'
import { SWATCH_NAMES } from '@/ui/swatches'
import ProjectSettings from './ProjectSettings.vue'

describe('the colour of a network in the project settings', () => {
  let wrapper: VueWrapper

  /** Open the settings of a project with these networks named. */
  async function open(
    listed: DeclaredNetwork[] = [{ cidr: '10.0.1.0/24', name: 'Control', color: 'green' }],
  ) {
    backend.settings.networks = listed
    backend.hosts = [
      host(1),
      host(5, { ip_address: '10.0.2.5', network: '10.0.2.0/24', networks: ['10.0.2.0/24'] }),
    ]
    backend.links = [
      { cidr: '10.0.1.0/24', also: [], devices: 1 },
      { cidr: '10.0.2.0/24', also: [], devices: 1 },
    ]
    const appStore = useAppStore()
    appStore.project = project()
    appStore.showSettings = true
    useTopologyStore().buildGraph(backend.hosts, [], networks())
    backend.calls = []
    wrapper = mount(ProjectSettings, { attachTo: document.body })
    await flushPromises()
    return appStore
  }

  /** The button of each row that shows its colour and opens the swatches. */
  const pickers = () => wrapper.findAll('button[aria-haspopup="true"]')
  const swatches = () => wrapper.findAll('[role="radio"]')
  const swatch = (name: string) => wrapper.get(`[role="radio"][data-swatch="${name}"]`)
  const button = (label: string) => wrapper.findAll('button').find((el) => el.text() === label)!
  const escape = () =>
    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))

  beforeEach(() => {
    setActivePinia(createPinia())
    resetBackend()
  })

  afterEach(() => wrapper.unmount())

  it('shows the colour each network has, and none on a row that is added', async () => {
    await open([
      { cidr: '10.0.1.0/24', name: 'Control', color: 'green' },
      { cidr: '192.168.0.0/24', name: '', color: null },
    ])
    expect(pickers().map((el) => el.attributes('aria-label'))).toEqual([
      'Colour of Control: Green',
      'Colour of 192.168.0.0/24: No colour',
    ])
    // The swatches are out of the way until asked for.
    expect(swatches()).toHaveLength(0)

    await button('Add a network').trigger('click')
    expect(pickers()).toHaveLength(3)
    expect(pickers()[2].attributes('aria-label')).toBe('Colour of this network: No colour')
    // One that was found gets a row the same way.
    await button('10.0.2.0/24').trigger('click')
    expect(pickers()[3].attributes('aria-label')).toBe('Colour of 10.0.2.0/24: No colour')
  })

  it('picks a colour from the swatches under the button, and saves it with the rest', async () => {
    const appStore = await open()
    await pickers()[0].trigger('click')
    expect(pickers()[0].attributes('aria-expanded')).toBe('true')
    expect(swatches().map((el) => el.attributes('data-swatch'))).toEqual(['none', ...SWATCH_NAMES])
    expect(swatch('green').attributes('aria-checked')).toBe('true')

    await swatch('violet').trigger('click')
    // Picked: the swatches go, the button shows it, nothing is saved yet.
    expect(swatches()).toHaveLength(0)
    expect(pickers()[0].attributes('aria-label')).toBe('Colour of Control: Violet')
    expect(saves()).toEqual([])

    // A row of its own with a colour before it has a name.
    await button('10.0.2.0/24').trigger('click')
    await pickers()[1].trigger('click')
    await swatch('pink').trigger('click')

    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(saves()).toHaveLength(1)
    expect(saves()[0].networks).toEqual([
      { cidr: '10.0.1.0/24', name: 'Control', color: 'violet' },
      { cidr: '10.0.2.0/24', name: '', color: 'pink' },
    ])
    expect(appStore.showSettings).toBe(false)
    expect(useTopologyStore().bubbles.map((b) => [b.key, b.color])).toEqual([
      ['net:10.0.1.0/24', 'violet'],
      ['net:10.0.2.0/24', 'pink'],
    ])
  })

  it('goes back to no colour, and opens one row at a time', async () => {
    await open([
      { cidr: '10.0.1.0/24', name: 'Control', color: 'green' },
      { cidr: '10.0.2.0/24', name: 'Office', color: 'cyan' },
    ])
    await pickers()[0].trigger('click')
    await pickers()[1].trigger('click')
    expect(pickers().map((el) => el.attributes('aria-expanded'))).toEqual(['false', 'true'])
    expect(swatches()).toHaveLength(SWATCH_NAMES.length + 1)
    await swatch('none').trigger('click')
    expect(pickers()[1].attributes('aria-label')).toBe('Colour of Office: No colour')

    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(saves()[0].networks).toEqual([
      { cidr: '10.0.1.0/24', name: 'Control', color: 'green' },
      { cidr: '10.0.2.0/24', name: 'Office', color: null },
    ])
  })

  it('keeps a colour only a newer build knows unless another is picked', async () => {
    await open([
      { cidr: '10.0.1.0/24', name: 'Control', color: 'deep-blue' },
      { cidr: '10.0.2.0/24', name: 'Office', color: 'ultra-violet' },
    ])
    // Shown as none, since it is drawn as none.
    expect(pickers()[0].attributes('aria-label')).toBe('Colour of Control: No colour')
    await pickers()[1].trigger('click')
    await swatch('lime').trigger('click')
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(saves()[0].networks).toEqual([
      { cidr: '10.0.1.0/24', name: 'Control', color: 'deep-blue' },
      { cidr: '10.0.2.0/24', name: 'Office', color: 'lime' },
    ])
  })

  it('moves along the swatches with the arrow keys, and closes them on Escape before the dialog', async () => {
    const appStore = await open()
    await pickers()[0].trigger('click')
    await flushPromises()
    // The keyboard is on the colour the network has.
    expect(document.activeElement).toBe(swatch('green').element)
    await wrapper.get('[role="radiogroup"]').trigger('keydown', { key: 'ArrowRight' })
    await flushPromises()
    const next = SWATCH_NAMES[SWATCH_NAMES.indexOf('green') + 1]
    // The button behind shows it; the swatches stay for the next arrow.
    expect(pickers()[0].attributes('aria-label')).toBe(
      `Colour of Control: ${next[0].toUpperCase()}${next.slice(1)}`,
    )
    expect(swatches()).toHaveLength(SWATCH_NAMES.length + 1)
    expect(document.activeElement).toBe(swatch(next).element)

    // This Escape is the swatches': the dialog and what was typed stay.
    escape()
    await flushPromises()
    expect(swatches()).toHaveLength(0)
    expect(appStore.showSettings).toBe(true)
    expect(document.activeElement).toBe(pickers()[0].element)

    // The next one closes the dialog, with nothing saved.
    escape()
    await flushPromises()
    expect(appStore.showSettings).toBe(false)
    expect(saves()).toEqual([])
  })

  it('closes the swatches on a click beside them, and with the row they belong to', async () => {
    await open()
    await pickers()[0].trigger('click')
    expect(swatches()).toHaveLength(SWATCH_NAMES.length + 1)
    await wrapper.get('div.fixed.inset-0').trigger('click')
    expect(swatches()).toHaveLength(0)
    expect(pickers()[0].attributes('aria-label')).toBe('Colour of Control: Green')

    await pickers()[0].trigger('click')
    await button('Remove').trigger('click')
    expect(pickers()).toHaveLength(0)
    expect(swatches()).toHaveLength(0)
  })
})
