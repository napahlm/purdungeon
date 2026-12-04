import { ref, shallowRef, watch } from 'vue'
import { defineStore } from 'pinia'
import type { DeclaredNetwork } from '@/types/project'
import { swatchOf, type Swatch } from '@/ui/swatches'
import { bubbleNetwork } from '@/canvas/bubbles/membership'
import { humanizeError, useTauri } from '@/composables/useTauri'
import { useAppStore } from './app'
import { useTopologyStore } from './topology'

/** Where the editor shows: over the bubble's title on the canvas, or under
 *  the network's line in the legend. */
export type EditorPlace = 'title' | 'legend'

/** The bubble being named and coloured, and what it was when that began. */
export interface BubbleEdit {
  /** The bubble's key. */
  key: string
  /** The network's range, which the name and the colour are kept under. */
  cidr: string
  place: EditorPlace
  name: string
  color: Swatch
}

/** What an edit changed. What it left alone is left out, and stays as the
 *  project has it. */
export interface NetworkChange {
  name?: string
  color?: Swatch
}

/**
 * The project's named networks with one network's name or colour changed.
 * `ranges` are the ranges of that network, the one it is known by first.
 *
 * A network already on the list keeps its entry and takes the change: under
 * whichever of its ranges it was listed, and under each of them if under
 * several, so that it has one name whichever of them names it. One that was
 * not on the list is added under the range its bubble has, which regroups
 * nothing. An entry is never taken off here, not even one left with no name
 * and no colour: it also says that the range is inside the site.
 */
export function withNetwork(
  networks: readonly DeclaredNetwork[],
  ranges: readonly string[],
  change: NetworkChange,
): DeclaredNetwork[] {
  const own = new Set(ranges)
  if (!networks.some((entry) => own.has(entry.cidr.trim()))) {
    return [...networks, { cidr: ranges[0], name: change.name ?? '', color: change.color ?? null }]
  }
  return networks.map((entry) => (own.has(entry.cidr.trim()) ? { ...entry, ...change } : entry))
}

/**
 * Naming and colouring a network's bubble where it is. One bubble at a time
 * is edited, from its title on the canvas or from its line in the legend;
 * both show the same editor and both show the colour being tried, on the
 * bubble and on the line, before anything is saved.
 */
export const useBubbleEditStore = defineStore('bubbleEdit', () => {
  const topology = useTopologyStore()
  const appStore = useAppStore()
  const { updateSettings } = useTauri()

  const open = shallowRef<BubbleEdit | null>(null)
  // What is in the editor: saved together, or dropped together.
  const name = ref('')
  const color = ref<Swatch>(null)
  const saving = ref(false)
  const problem = ref<string | null>(null)

  /** Start editing a bubble. Only a network has a name and a colour to
   *  give: asked for anything else, this does nothing. */
  function begin(key: string, place: EditorPlace): void {
    const cidr = bubbleNetwork(key)
    if (cidr === null || appStore.project === null) return
    const network = topology.networks.find((n) => n.cidr === cidr)
    const edit: BubbleEdit = {
      key,
      cidr,
      place,
      name: network?.name ?? '',
      color: swatchOf(network?.color),
    }
    name.value = edit.name
    color.value = edit.color
    problem.value = null
    open.value = edit
  }

  /** Close the editor and drop what was in it. */
  function cancel(): void {
    open.value = null
    problem.value = null
  }

  /**
   * Save what is in the editor and close it. Resolves to whether it closed:
   * when the project refuses the change the editor stays, saying why, with
   * what was typed still in it.
   */
  async function commit(): Promise<boolean> {
    const edit = open.value
    if (!edit) return true
    if (saving.value) return false
    const change: NetworkChange = {}
    const typed = name.value.trim()
    if (typed !== edit.name) change.name = typed
    if (color.value !== edit.color) change.color = color.value
    const project = appStore.project
    if (!project || (change.name === undefined && change.color === undefined)) {
      cancel()
      return true
    }
    const network = topology.networks.find((n) => n.cidr === edit.cidr)
    const ranges = [edit.cidr, ...(network?.also ?? [])]
    saving.value = true
    problem.value = null
    try {
      await updateSettings({
        ...project.settings,
        networks: withNetwork(project.settings.networks, ranges, change),
      })
      // Another bubble's editor may have opened while this one was saved.
      if (open.value === edit) cancel()
      return true
    } catch (e) {
      problem.value = humanizeError(e instanceof Error ? e.message : String(e))
      return false
    } finally {
      saving.value = false
    }
  }

  /** The colour to show a bubble in: the one being tried on it while it is
   *  edited, else its own. */
  function colorOf(bubble: { key: string; color: Swatch }): Swatch {
    return open.value?.key === bubble.key ? color.value : bubble.color
  }

  // A bubble can go while its editor is open: a live capture regroups its
  // devices, the view is switched, the project is closed. Its editor goes
  // with it.
  watch(
    () => topology.bubbles,
    (bubbles) => {
      const edit = open.value
      if (edit && !bubbles.some((bubble) => bubble.key === edit.key)) cancel()
    },
  )

  return { open, name, color, saving, problem, begin, cancel, commit, colorOf }
})
