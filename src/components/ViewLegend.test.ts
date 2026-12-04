import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'
import type { NetworkInfo } from '@/types/network'
import { host } from './sidebar/fixtures'

// The legend reads what the store holds. The store's own delayed save of
// where things sit is all that reaches the backend.
vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string) => {
    if (command === 'save_bubble_positions' || command === 'save_node_positions') return null
    throw new Error(`unexpected command ${command}`)
  },
}))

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
      fold: el.find('button:not([aria-pressed])'),
    }))

  beforeEach(() => setActivePinia(createPinia()))
  afterEach(() => wrapper.unmount())

  it('lists the outside as one line with its addresses, and the networks with their devices', async () => {
    await open()
    expect(lines().map((line) => line.text)).toEqual(['Outside | 1', 'Control · 10.0.1.0/24 | 2'])
    // A network's other ranges are a hover away.
    expect(lines()[1].toggle.attributes('title')).toBe(
      'Hide Control · 10.0.1.0/24\nAlso fd00:1::/64',
    )
    expect(lines()[0].toggle.attributes('title')).toBe('Hide Outside')
    // Only the outside can be folded or opened.
    expect(lines()[1].fold.exists()).toBe(false)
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
})
