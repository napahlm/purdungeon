import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

// Escape only moves what the stores hold. The canvas's own delayed save of
// where things sit is all that may reach the backend.
vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string) => {
    if (command === 'save_bubble_positions' || command === 'save_node_positions') return null
    throw new Error(`unexpected command ${command}`)
  },
}))

import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import { useHighlightsStore } from '@/stores/highlights'
import { useTopologyStore } from '@/stores/topology'
import { host } from '@/components/sidebar/fixtures'
import { pressEscape } from './escape'

describe('Escape', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    useHighlightsStore().list = [
      { id: 1, name: 'Path to the PLCs', note: '', host_ids: [4], links: [] },
    ]
  })

  it('backs out one step at a time: the adding, then the highlight, then the selection', () => {
    const highlights = useHighlightsStore()
    const topology = useTopologyStore()
    highlights.edit(1)
    topology.selectNode(4)

    pressEscape()
    expect(highlights.editingId).toBeNull()
    // Still showing, and the device is still selected.
    expect(highlights.activeId).toBe(1)
    expect(topology.selectedNodeId).toBe(4)

    pressEscape()
    expect(highlights.activeId).toBeNull()
    expect(topology.selectedNodeId).toBe(4)

    pressEscape()
    expect(topology.selectedNodeId).toBeNull()
  })

  it('stops showing a highlight that is not being added to before it touches the selection', () => {
    const highlights = useHighlightsStore()
    const topology = useTopologyStore()
    highlights.show(1)
    topology.selectLink('4-5')

    pressEscape()
    expect(highlights.activeId).toBeNull()
    expect(topology.selectedLinkKey).toBe('4-5')

    pressEscape()
    expect(topology.selectedLinkKey).toBeNull()
  })

  it('clears a selection of several last of all, in one step', () => {
    const highlights = useHighlightsStore()
    const topology = useTopologyStore()
    topology.buildGraph([host(4), host(5)], [], [])
    topology.toggleNode(4)
    topology.toggleNode(5)
    topology.toggleLink('4-5')
    highlights.edit(1)

    pressEscape()
    expect(highlights.editingId).toBeNull()
    pressEscape()
    expect(highlights.activeId).toBeNull()
    // Neither of those touched what is selected.
    expect(topology.selectionCount).toBe(3)

    pressEscape()
    expect(topology.selectionCount).toBe(0)
    expect(topology.selectedSeveral).toBe(false)
  })

  it('lets go of the Outside node like any other selection', () => {
    const highlights = useHighlightsStore()
    const topology = useTopologyStore()
    topology.selectOutside('all')
    highlights.show(1)

    pressEscape()
    expect(topology.selectedOutside).toBe('all')
    pressEscape()
    expect(topology.selectedOutside).toBeNull()
  })

  it('clears the selection and the finding, as it always did, when no highlight is up', () => {
    const topology = useTopologyStore()
    topology.selectEdge(9)
    topology.activeFindingKey = 'cleartext|4,5'

    pressEscape()
    expect(topology.selectedEdgeId).toBeNull()
    expect(topology.activeFindingKey).toBeNull()
  })

  it('lets go of the selected packet on the capture tab and leaves the topology alone', () => {
    const highlights = useHighlightsStore()
    const topology = useTopologyStore()
    const capture = useCaptureStore()
    highlights.edit(1)
    topology.selectNode(4)
    capture.selectedNo = 17
    useAppStore().activeView = 'capture'

    pressEscape()
    expect(capture.selectedNo).toBeNull()
    expect(highlights.editingId).toBe(1)
    expect(topology.selectedNodeId).toBe(4)
  })
})
