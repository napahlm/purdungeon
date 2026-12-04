import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'
import type { Finding } from '@/types/network'
import { PROJECT, runningCapture, source } from './fixtures'

// Choosing a tab reads what the stores hold; nothing here should reach the backend.
vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string) => {
    throw new Error(`unexpected command ${command}`)
  },
}))

import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import { useTopologyStore } from '@/stores/topology'
import Sidebar from './Sidebar.vue'

const FINDING: Finding = {
  id: 1,
  kind: 'cleartext',
  severity: 'medium',
  title: 'Control traffic in cleartext',
  detail: 'Modbus between two devices.',
  host_ids: [1, 2],
  connection_ids: [],
}

describe('the sidebar', () => {
  let wrapper: VueWrapper

  /** The view of a project loads: its findings arrive with a new layout. */
  async function viewLoads(findings: Finding[]) {
    const topology = useTopologyStore()
    topology.buildGraph([], [], [])
    topology.findings = findings
    await nextTick()
  }

  const tab = (name: string) => wrapper.get(`[role="tab"][id="sidebar-tab-${name}"]`)
  const selected = () =>
    wrapper.findAll('[role="tab"]').filter((el) => el.attributes('aria-selected') === 'true')

  beforeEach(() => {
    setActivePinia(createPinia())
    useAppStore().setProject(PROJECT, [source(1), source(2)])
    wrapper = mount(Sidebar, { attachTo: document.body })
  })

  afterEach(() => wrapper.unmount())

  it('waits for the view before it picks a tab, then opens on the findings if there are any', async () => {
    expect(selected()).toHaveLength(0)
    await viewLoads([FINDING])
    expect(useAppStore().sidebarTab).toBe('findings')
    expect(selected().map((el) => el.attributes('id'))).toEqual(['sidebar-tab-findings'])
    expect(wrapper.get('#sidebar-panel-findings').isVisible()).toBe(true)
    expect(wrapper.get('#sidebar-panel-files').isVisible()).toBe(false)
  })

  it('opens on the files when nothing is flagged, and stays there when findings arrive later', async () => {
    await viewLoads([])
    expect(useAppStore().sidebarTab).toBe('files')
    // Another file brought findings: the count says so, the tab does not move.
    await viewLoads([FINDING])
    expect(useAppStore().sidebarTab).toBe('files')
    expect(tab('findings').text()).toContain('1')
  })

  it('never takes back a tab the user chose', async () => {
    await tab('highlights').trigger('click')
    await viewLoads([FINDING])
    expect(useAppStore().sidebarTab).toBe('highlights')
  })

  it('opens on the files for a capture into an empty project, where the live run is', async () => {
    useCaptureStore().applyStatus(runningCapture(0))
    await nextTick()
    expect(useAppStore().sidebarTab).toBe('files')
  })

  it('starts over with the next project', async () => {
    await viewLoads([])
    expect(useAppStore().sidebarTab).toBe('files')
    useAppStore().reset()
    useAppStore().setProject(PROJECT, [source(1)])
    await viewLoads([FINDING])
    expect(useAppStore().sidebarTab).toBe('findings')
  })

  it('counts what each tab holds, and walks the tabs with the arrow keys', async () => {
    await viewLoads([FINDING])
    const label = (name: string) => tab(name).text().replace(/\s+/g, ' ')
    expect(label('files')).toBe('Files 2')
    expect(label('findings')).toBe('Findings 1')
    expect(label('highlights')).toBe('Highlights 0')

    await tab('findings').trigger('keydown', { key: 'ArrowRight' })
    expect(useAppStore().sidebarTab).toBe('highlights')
    await tab('highlights').trigger('keydown', { key: 'ArrowRight' })
    expect(useAppStore().sidebarTab).toBe('files')
    await tab('files').trigger('keydown', { key: 'ArrowLeft' })
    expect(useAppStore().sidebarTab).toBe('highlights')
  })

  it('folds down to a rail whose icons open their tab', async () => {
    await viewLoads([FINDING])
    await wrapper.get('button[title="Fold the sidebar away"]').trigger('click')
    expect(useAppStore().findingsCollapsed).toBe(true)
    expect(wrapper.get('[role="tablist"]').isVisible()).toBe(false)

    const rail = wrapper.get('aside')
    expect(rail.find('button[title="Files (2)"]').exists()).toBe(true)
    expect(rail.find('button[title="Findings (1)"]').exists()).toBe(true)
    await rail.get('button[title="Highlights (0)"]').trigger('click')
    expect(useAppStore().findingsCollapsed).toBe(false)
    expect(useAppStore().sidebarTab).toBe('highlights')
    expect(wrapper.get('#sidebar-panel-highlights').isVisible()).toBe(true)
  })

  it('opens a tab from outside, unfolding first if it has to', async () => {
    const appStore = useAppStore()
    await viewLoads([FINDING])
    appStore.findingsCollapsed = true
    appStore.openSidebar('files')
    await nextTick()
    expect(appStore.findingsCollapsed).toBe(false)
    expect(wrapper.get('#sidebar-panel-files').isVisible()).toBe(true)
  })
})
