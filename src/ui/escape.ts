import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import { useHighlightsStore } from '@/stores/highlights'
import { useTopologyStore } from '@/stores/topology'

/**
 * What Escape does when nothing closer to the key (a field, a menu, a
 * dialog) has taken it. On the topology it backs out one step at a time, the
 * most recent thing first: it ends the adding to a highlight, then stops
 * showing the highlight, and only then clears the selection, whether that is
 * one thing or several. On the capture tab it lets go of the selected packet.
 */
export function pressEscape(): void {
  if (useAppStore().activeView !== 'topology') {
    useCaptureStore().selectedNo = null
    return
  }
  const highlights = useHighlightsStore()
  if (highlights.editingId !== null) highlights.edit(null)
  else if (highlights.activeId !== null) highlights.show(null)
  else useTopologyStore().clearSelection()
}
