import { computed, ref, shallowRef, watch } from 'vue'
import { defineStore } from 'pinia'
import { invoke } from '@tauri-apps/api/core'
import type { ScrollMode, WheelSettings } from '@/canvas/wheel'
import {
  changedTuning,
  resetTuning,
  setTuning,
  tuningRevision,
  type TunableKey,
  type Tuning,
} from '@/canvas/bubbles/tuning'
import { useTopologyStore } from '@/stores/topology'

/** Whether things animate: unless the system asks for less motion, or never. */
export type MotionPreference = 'system' | 'calm'

/** The preferences as the shell keeps them in `preferences.json`. */
export interface StoredPreferences {
  scroll: ScrollMode
  pan_speed: number
  zoom_speed: number
  motion: MotionPreference
  physics_panel: boolean
  /** The numbers of the bubble layout that differ from the built-in ones. */
  physics: Partial<Record<TunableKey, number>>
}

/** What a pan or zoom speed may be: a multiple of what the input says. */
export const SPEED_RANGE = { min: 0.2, max: 4, step: 0.1, default: 1 } as const

const SCROLL_MODES: readonly ScrollMode[] = ['auto', 'trackpad', 'mouse']
/** How long after the last change they are written. A slider being dragged
 *  changes many times a second and is one write. */
const SAVE_DELAY = 300

function speed(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return SPEED_RANGE.default
  const clamped = Math.max(SPEED_RANGE.min, Math.min(SPEED_RANGE.max, value))
  return Math.round(clamped / SPEED_RANGE.step) / Math.round(1 / SPEED_RANGE.step)
}

/**
 * Preferences: what belongs to the person at this machine rather than to a
 * project. How scrolling is read, how fast the view moves, whether things
 * animate, and the feel of the bubble layout.
 *
 * The shell keeps them in a file of the app's own. A change applies at once
 * and is written a moment later; the window never waits for either. If they
 * cannot be read the defaults are in use, if they cannot be written the
 * change still holds until the app is closed, and `problem` says so for the
 * settings dialog to show.
 *
 * It calls the shell itself rather than through `useTauri`: it is needed
 * before there is a project, and has nothing to do with one.
 */
export const usePreferencesStore = defineStore('preferences', () => {
  const scroll = ref<ScrollMode>('auto')
  const panSpeed = ref<number>(SPEED_RANGE.default)
  const zoomSpeed = ref<number>(SPEED_RANGE.default)
  const motion = ref<MotionPreference>('system')
  // Whether the physics panel is open on the canvas.
  const physicsPanel = ref(false)
  // The layout's numbers live in `TUNING`, a plain object the layout reads.
  // This follows it, for whatever shows them: the ones that differ from the
  // built-in ones, which is also what is kept.
  const physics = shallowRef<Partial<Record<TunableKey, number>>>(changedTuning())
  // What a reset of them all took away, until one of them is next changed:
  // a feel that took a while to find is one click from coming back.
  const physicsBeforeReset = shallowRef<Partial<Record<TunableKey, number>> | null>(null)

  // Not kept: the settings dialog, and how the shell answered.
  const settingsOpen = ref(false)
  const loaded = ref(false)
  const problem = ref<string | null>(null)

  /** How the canvas reads a wheel event. One object until a setting changes:
   *  it is asked for on every event. */
  const wheel = computed<WheelSettings>(() => ({
    mode: scroll.value,
    panSpeed: panSpeed.value,
    zoomSpeed: zoomSpeed.value,
  }))

  // What the system asks for, followed while the app runs.
  const systemQuery =
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)')
      : null
  const systemCalm = ref(systemQuery?.matches ?? false)
  systemQuery?.addEventListener?.('change', (event) => (systemCalm.value = event.matches))

  /** Nothing should animate: everything goes straight to where it ends up. */
  const calm = computed(() => motion.value === 'calm' || systemCalm.value)

  // The stylesheet stops what pulses for the system's setting by itself;
  // for the app's own it needs telling.
  watch(
    motion,
    (value) => {
      if (typeof document === 'undefined') return
      if (value === 'calm') document.documentElement.dataset.motion = 'calm'
      else delete document.documentElement.dataset.motion
    },
    { immediate: true },
  )

  const physicsChanges = computed(() => Object.keys(physics.value).length)

  function stored(): StoredPreferences {
    return {
      scroll: scroll.value,
      pan_speed: panSpeed.value,
      zoom_speed: zoomSpeed.value,
      motion: motion.value,
      physics_panel: physicsPanel.value,
      physics: { ...physics.value },
    }
  }

  /** Take in what the shell read, bringing every value into what it may be:
   *  the file can have been written by another version, or by hand. */
  function adopt(from: Partial<StoredPreferences>): void {
    scroll.value = SCROLL_MODES.includes(from.scroll as ScrollMode)
      ? (from.scroll as ScrollMode)
      : 'auto'
    panSpeed.value = speed(from.pan_speed)
    zoomSpeed.value = speed(from.zoom_speed)
    motion.value = from.motion === 'calm' ? 'calm' : 'system'
    physicsPanel.value = from.physics_panel === true
    const saved = from.physics
    retune(() => {
      const before = resetTuning()
      if (saved && typeof saved === 'object') setTuning(saved)
      return before
    })
  }

  /** Read the preferences. Call before anything that goes by them is shown;
   *  it never fails, whatever the shell does. */
  async function load(): Promise<void> {
    try {
      adopt((await invoke<Partial<StoredPreferences> | null>('get_preferences')) ?? {})
      problem.value = null
    } catch (e) {
      console.warn('could not read the preferences', e)
      problem.value = 'Your settings could not be read, so the built-in ones are in use.'
    }
    loaded.value = true
  }

  // One write at a time, and always of the latest: two in flight could
  // reach the file in either order.
  let saveTimer: ReturnType<typeof setTimeout> | null = null
  let saving = false
  let stale = false

  async function save(): Promise<void> {
    if (saving) {
      stale = true
      return
    }
    saving = true
    do {
      stale = false
      try {
        await invoke('set_preferences', { preferences: stored() })
        problem.value = null
      } catch (e) {
        console.warn('could not save the preferences', e)
        problem.value =
          'Your settings could not be saved. They hold until purdungeon is closed, and are tried again with the next change.'
      }
    } while (stale)
    saving = false
  }

  /** Something changed: write it once things have been quiet a moment. */
  function changed(): void {
    if (saveTimer !== null) clearTimeout(saveTimer)
    saveTimer = setTimeout(() => {
      saveTimer = null
      void save()
    }, SAVE_DELAY)
  }

  /** Write a pending change now. */
  async function flush(): Promise<void> {
    if (saveTimer === null) return
    clearTimeout(saveTimer)
    saveTimer = null
    await save()
  }

  function setScroll(mode: ScrollMode): void {
    if (mode === scroll.value) return
    scroll.value = mode
    changed()
  }

  function setPanSpeed(value: number): void {
    const next = speed(value)
    if (next === panSpeed.value) return
    panSpeed.value = next
    changed()
  }

  function setZoomSpeed(value: number): void {
    const next = speed(value)
    if (next === zoomSpeed.value) return
    zoomSpeed.value = next
    changed()
  }

  function setMotion(value: MotionPreference): void {
    if (value === motion.value) return
    motion.value = value
    changed()
  }

  function setPhysicsPanel(open: boolean): void {
    if (open === physicsPanel.value) return
    physicsPanel.value = open
    changed()
  }

  /**
   * Change the layout's numbers, and bring a layout that is on the canvas
   * in line with them, so that the change is seen as it is made. Returns
   * whether any number is different for it.
   */
  function retune(change: () => Tuning): boolean {
    const revision = tuningRevision()
    const before = change()
    if (tuningRevision() === revision) return false
    physics.value = changedTuning()
    useTopologyStore().disturbLayout((layout) => layout.retune(before))
    return true
  }

  /** Set one of the layout's numbers. It is brought into its range, and may
   *  take another with it (see `setTuning`). */
  function tune(key: TunableKey, value: number): void {
    if (!retune(() => setTuning({ [key]: value }))) return
    physicsBeforeReset.value = null
    changed()
  }

  /** Every number of the layout back to the one built in. */
  function resetPhysics(): void {
    const was = physics.value
    if (!retune(resetTuning)) return
    physicsBeforeReset.value = was
    changed()
  }

  /** Take the last reset back. */
  function undoResetPhysics(): void {
    const was = physicsBeforeReset.value
    if (!was) return
    physicsBeforeReset.value = null
    if (retune(() => setTuning(was))) changed()
  }

  /** Warm the layout up, to watch it settle by the numbers in force. */
  function shake(): void {
    useTopologyStore().disturbLayout((layout) => layout.shake())
  }

  return {
    scroll,
    panSpeed,
    zoomSpeed,
    motion,
    physicsPanel,
    physics,
    physicsChanges,
    physicsBeforeReset,
    wheel,
    calm,
    settingsOpen,
    loaded,
    problem,
    load,
    flush,
    setScroll,
    setPanSpeed,
    setZoomSpeed,
    setMotion,
    setPhysicsPanel,
    tune,
    resetPhysics,
    undoResetPhysics,
    shake,
  }
})
