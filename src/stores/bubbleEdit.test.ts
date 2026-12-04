import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises } from '@vue/test-utils'

vi.mock('@tauri-apps/api/core', async () => ({
  invoke: (await import('@/canvas/bubbles/testing')).invoke,
}))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }))

import { backend, networks, project, resetBackend, saves } from '@/canvas/bubbles/testing'
import { host } from '@/components/sidebar/fixtures'
import type { DeclaredNetwork } from '@/types/project'
import { useAppStore } from './app'
import { useBubbleEditStore, withNetwork } from './bubbleEdit'
import { useTopologyStore } from './topology'

const CONTROL = 'net:10.0.1.0/24'
const OFFICE = 'net:10.0.2.0/24'

describe('the named networks with one renamed or coloured', () => {
  const listed: DeclaredNetwork[] = [
    { cidr: '10.0.1.0/24', name: 'Control', color: 'green' },
    { cidr: '192.168.0.0/24', name: 'Lab' },
  ]

  it('adds a network that was not on the list, under the range its bubble has', () => {
    expect(withNetwork(listed, ['10.0.2.0/24', 'fd00:2::/64'], { name: 'Office' })).toEqual([
      ...listed,
      { cidr: '10.0.2.0/24', name: 'Office', color: null },
    ])
    // Coloured before it was ever named.
    expect(withNetwork([], ['10.0.2.0/24'], { color: 'pink' })).toEqual([
      { cidr: '10.0.2.0/24', name: '', color: 'pink' },
    ])
  })

  it('changes only what was changed on one that was', () => {
    // The name alone: the colour stays.
    expect(withNetwork(listed, ['10.0.1.0/24'], { name: 'Plant' })).toEqual([
      { cidr: '10.0.1.0/24', name: 'Plant', color: 'green' },
      listed[1],
    ])
    // The colour alone: the name stays.
    expect(withNetwork(listed, ['10.0.1.0/24'], { color: 'violet' })).toEqual([
      { cidr: '10.0.1.0/24', name: 'Control', color: 'violet' },
      listed[1],
    ])
    // Nothing else on the list is touched, and what came in is not changed.
    expect(listed[0]).toEqual({ cidr: '10.0.1.0/24', name: 'Control', color: 'green' })
  })

  it('keeps the entry of a network left with no name and no colour', () => {
    expect(withNetwork(listed, ['10.0.1.0/24'], { name: '', color: null })).toEqual([
      { cidr: '10.0.1.0/24', name: '', color: null },
      listed[1],
    ])
  })

  it('renames a network under whichever of its ranges it was listed', () => {
    const dual: DeclaredNetwork[] = [{ cidr: 'fd00:1::/64', name: 'Control', color: null }]
    expect(withNetwork(dual, ['10.0.1.0/24', 'fd00:1::/64'], { name: 'Plant' })).toEqual([
      { cidr: 'fd00:1::/64', name: 'Plant', color: null },
    ])
    // Listed under both, it has one name and one colour after.
    const twice: DeclaredNetwork[] = [
      { cidr: '10.0.1.0/24', name: 'Control', color: null },
      { cidr: 'fd00:1::/64', name: 'Control v6', color: 'green' },
    ]
    expect(
      withNetwork(twice, ['10.0.1.0/24', 'fd00:1::/64'], { name: 'Plant', color: 'cyan' }),
    ).toEqual([
      { cidr: '10.0.1.0/24', name: 'Plant', color: 'cyan' },
      { cidr: 'fd00:1::/64', name: 'Plant', color: 'cyan' },
    ])
  })
})

describe('naming and colouring a bubble', () => {
  /** Open a session of two networks, one of them named and coloured. */
  async function open(listed: DeclaredNetwork[] = [{ cidr: '10.0.1.0/24', name: 'Control' }]) {
    backend.settings.networks = listed
    backend.hosts = [
      host(1),
      host(2),
      host(5, { ip_address: '10.0.2.5', network: '10.0.2.0/24', networks: ['10.0.2.0/24'] }),
      host(9, { ip_address: null, network: null, networks: [] }),
    ]
    backend.links = [
      { cidr: '10.0.1.0/24', also: ['fd00:1::/64'], devices: 2 },
      { cidr: '10.0.2.0/24', also: [], devices: 1 },
    ]
    useAppStore().project = project()
    const topology = useTopologyStore()
    topology.buildGraph(backend.hosts, [], networks())
    backend.calls = []
    return { topology, edit: useBubbleEditStore() }
  }

  const bubble = (key: string) => useTopologyStore().bubbles.find((b) => b.key === key)!

  beforeEach(() => {
    setActivePinia(createPinia())
    resetBackend()
  })

  it('opens on what the network has, for a network and for nothing else', async () => {
    const { edit } = await open([{ cidr: '10.0.1.0/24', name: 'Control', color: 'green' }])
    edit.begin(CONTROL, 'title')
    expect(edit.open).toMatchObject({ key: CONTROL, cidr: '10.0.1.0/24', place: 'title' })
    expect(edit.name).toBe('Control')
    expect(edit.color).toBe('green')
    edit.cancel()
    expect(edit.open).toBeNull()

    // One with no name yet opens the same way, empty.
    edit.begin(OFFICE, 'legend')
    expect(edit.open).toMatchObject({ key: OFFICE, cidr: '10.0.2.0/24', place: 'legend' })
    expect(edit.name).toBe('')
    expect(edit.color).toBeNull()
    edit.cancel()

    // The outside and the devices without an address keep their names.
    edit.begin('external', 'title')
    edit.begin('no-address', 'legend')
    expect(edit.open).toBeNull()
  })

  it('saves a new name for a network that had one, and leaves its colour be', async () => {
    const { edit } = await open([{ cidr: '10.0.1.0/24', name: 'Control', color: 'green' }])
    edit.begin(CONTROL, 'title')
    edit.name = '  Plant floor '
    expect(await edit.commit()).toBe(true)
    expect(saves()).toHaveLength(1)
    expect(saves()[0].networks).toEqual([
      { cidr: '10.0.1.0/24', name: 'Plant floor', color: 'green' },
    ])
    // Nothing else about the project was touched.
    expect({ ...saves()[0], networks: [] }).toEqual({ ...project().settings, networks: [] })
    expect(edit.open).toBeNull()
    // The bubble that was there says so: nothing was rebuilt.
    expect(bubble(CONTROL).title).toBe('Plant floor · 10.0.1.0/24')
    expect(bubble(CONTROL).color).toBe('green')
    expect(useAppStore().project?.settings.networks[0].name).toBe('Plant floor')
  })

  it('saves a colour alone, and a name and a colour for a network not on the list', async () => {
    const { edit } = await open()
    edit.begin(CONTROL, 'title')
    edit.color = 'violet'
    await edit.commit()
    expect(saves()[0].networks).toEqual([{ cidr: '10.0.1.0/24', name: 'Control', color: 'violet' }])
    expect(bubble(CONTROL).color).toBe('violet')

    edit.begin(OFFICE, 'legend')
    edit.name = 'Office'
    edit.color = 'pink'
    await edit.commit()
    expect(saves()[1].networks).toEqual([
      { cidr: '10.0.1.0/24', name: 'Control', color: 'violet' },
      { cidr: '10.0.2.0/24', name: 'Office', color: 'pink' },
    ])
    expect(bubble(OFFICE).title).toBe('Office · 10.0.2.0/24')
    expect(bubble(OFFICE).color).toBe('pink')
  })

  it('clears a name and a colour without taking the network off the list', async () => {
    const { edit } = await open([{ cidr: '10.0.1.0/24', name: 'Control', color: 'green' }])
    edit.begin(CONTROL, 'title')
    edit.name = ''
    edit.color = null
    await edit.commit()
    expect(saves()[0].networks).toEqual([{ cidr: '10.0.1.0/24', name: '', color: null }])
    expect(bubble(CONTROL).title).toBe('10.0.1.0/24')
    expect(bubble(CONTROL).color).toBeNull()
    // Still declared: the range stays inside the site.
    expect(useAppStore().project?.settings.networks).toHaveLength(1)
  })

  it('saves nothing when nothing was changed, and nothing on cancel', async () => {
    const { edit } = await open()
    edit.begin(CONTROL, 'title')
    edit.name = 'Control '
    expect(await edit.commit()).toBe(true)
    expect(edit.open).toBeNull()

    // A network that is not on the list is not put on it by a look.
    edit.begin(OFFICE, 'title')
    await edit.commit()

    edit.begin(OFFICE, 'title')
    edit.name = 'Office'
    edit.color = 'lime'
    edit.cancel()
    await flushPromises()
    expect(edit.open).toBeNull()
    expect(saves()).toEqual([])
  })

  it('keeps a colour only a newer build knows when the network is renamed', async () => {
    const { edit } = await open([{ cidr: '10.0.1.0/24', name: 'Control', color: 'deep-blue' }])
    // Drawn as the neutral, and offered as no colour.
    expect(bubble(CONTROL).color).toBeNull()
    edit.begin(CONTROL, 'title')
    expect(edit.color).toBeNull()
    edit.name = 'Plant'
    await edit.commit()
    expect(saves()[0].networks).toEqual([
      { cidr: '10.0.1.0/24', name: 'Plant', color: 'deep-blue' },
    ])
  })

  it('renames a network that is listed under another of its ranges', async () => {
    const { edit } = await open([{ cidr: 'fd00:1::/64', name: 'Control' }])
    expect(bubble(CONTROL).title).toBe('Control · 10.0.1.0/24')
    edit.begin(CONTROL, 'title')
    edit.name = 'Plant'
    await edit.commit()
    // An entry from before bubbles could be coloured stays as it was written.
    expect(saves()[0].networks).toEqual([{ cidr: 'fd00:1::/64', name: 'Plant' }])
    expect(bubble(CONTROL).title).toBe('Plant · 10.0.1.0/24')
  })

  it('says why when the project refuses, and keeps what was typed', async () => {
    const { edit } = await open()
    backend.refuse = 'Networks can be changed once the live capture has stopped.'
    edit.begin(CONTROL, 'title')
    edit.name = 'Plant'
    edit.color = 'cyan'
    expect(await edit.commit()).toBe(false)
    expect(edit.open?.key).toBe(CONTROL)
    expect(edit.problem).toBe('Networks can be changed once the live capture has stopped.')
    expect(edit.name).toBe('Plant')
    expect(edit.color).toBe('cyan')
    expect(edit.saving).toBe(false)
    expect(bubble(CONTROL).title).toBe('Control · 10.0.1.0/24')

    // Tried again once it can be.
    backend.refuse = null
    expect(await edit.commit()).toBe(true)
    expect(edit.problem).toBeNull()
    expect(bubble(CONTROL).title).toBe('Plant · 10.0.1.0/24')
  })

  it('shows the colour being tried on the bubble that is edited, and on no other', async () => {
    const { edit } = await open([{ cidr: '10.0.1.0/24', name: 'Control', color: 'green' }])
    expect(edit.colorOf(bubble(CONTROL))).toBe('green')
    edit.begin(CONTROL, 'title')
    edit.color = 'pink'
    expect(edit.colorOf(bubble(CONTROL))).toBe('pink')
    expect(edit.colorOf(bubble(OFFICE))).toBeNull()
    edit.color = null
    expect(edit.colorOf(bubble(CONTROL))).toBeNull()
    edit.cancel()
    expect(edit.colorOf(bubble(CONTROL))).toBe('green')
  })

  it('closes when its bubble goes: the devices regrouped, the view switched', async () => {
    const { topology, edit } = await open()
    edit.begin(OFFICE, 'title')
    edit.name = 'Office'
    // A live capture has learnt that the device sits in the other network.
    topology.mergeGraph(
      [host(1), host(2), host(5), host(9, { ip_address: null, network: null, networks: [] })],
      [],
      networks().slice(0, 1),
    )
    await flushPromises()
    expect(edit.open).toBeNull()
    expect(saves()).toEqual([])

    edit.begin(CONTROL, 'legend')
    await topology.setViewMode('purdue')
    await flushPromises()
    expect(edit.open).toBeNull()
  })
})
