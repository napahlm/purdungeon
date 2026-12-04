<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { useAppStore } from '@/stores/app'
import { SPEED_RANGE, usePreferencesStore, type MotionPreference } from '@/stores/preferences'
import type { ScrollMode } from '@/canvas/wheel'
import { isMac } from '@/ui/platform'
import RangeSlider from './RangeSlider.vue'

const appStore = useAppStore()
const preferences = usePreferencesStore()

const SCROLLING: { value: ScrollMode; label: string; says: string }[] = [
  {
    value: 'auto',
    label: 'Automatic',
    says: 'Tells a trackpad from a mouse wheel by what each scroll looks like: two fingers pan, a pinch or a wheel zooms.',
  },
  {
    value: 'trackpad',
    label: 'Trackpad',
    says: 'Two fingers always pan, and a pinch zooms. A mouse wheel pans as well.',
  },
  {
    value: 'mouse',
    label: 'Mouse',
    says: 'The wheel always zooms. Hold Shift to pan sideways, or drag the canvas to move it.',
  },
]

const MOTION: { value: MotionPreference; label: string; says: string }[] = [
  {
    value: 'system',
    label: 'Follow the system',
    says: 'Things move, unless this computer is set to reduce motion.',
  },
  {
    value: 'calm',
    label: 'Always calm',
    says: 'As if it were: the layout and the view go straight to where they end up, and nothing pulses.',
  },
]

/** The keys that move the view, as a reference. */
const KEYS: { keys: string[]; does: string }[] = [
  { keys: ['←', '↑', '↓', '→'], does: 'Pan, for as long as a key is held' },
  { keys: ['Shift'], does: 'Held with an arrow key: pan faster' },
  { keys: ['+', '−'], does: 'Zoom in and out' },
  { keys: ['0'], does: 'Fit the network in view' },
]

const zoomKeys = isMac ? 'Ctrl or ⌘' : 'Ctrl'

function times(value: number): string {
  return `${value.toFixed(1)}×`
}

function close() {
  preferences.settingsOpen = false
}

/** The panel sits on the canvas, so that is where this goes. */
function openPhysics() {
  preferences.setPhysicsPanel(true)
  appStore.activeView = 'topology'
  close()
}

// ── The keyboard ─────────────────────────────────────────────────────────

const dialog = ref<HTMLDivElement | null>(null)
// What had the focus when the dialog opened, to hand it back to.
let cameFrom: Element | null = null
// Which way Tab was last going, for bringing a focus that got out back in
// at the right end.
let backwards = false

/** Where Tab stops inside the dialog, in order. */
function tabStops(): HTMLElement[] {
  const all = dialog.value?.querySelectorAll<HTMLElement>(
    'button:not(:disabled), input:not(:disabled)',
  )
  return [...(all ?? [])].filter((el) => {
    // A button kept in the layout but out of sight cannot take the focus.
    if (getComputedStyle(el).visibility === 'hidden') return false
    // Of a set of options, Tab stops at the chosen one alone; the arrows
    // move between them.
    return !(el instanceof HTMLInputElement && el.type === 'radio' && !el.checked)
  })
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    // The topology clears its selection on Escape; this one is ours.
    event.stopPropagation()
    close()
    return
  }
  if (event.key !== 'Tab') return
  backwards = event.shiftKey
  // Tab goes round inside the dialog: what lies behind it is out of reach
  // for the pointer, and must be for the keyboard.
  const stops = tabStops()
  if (stops.length === 0) return
  const first = stops[0]
  const last = stops[stops.length - 1]
  const at = document.activeElement
  const inside = at !== null && dialog.value?.contains(at) === true && at !== dialog.value
  if (event.shiftKey && (!inside || at === first)) {
    event.preventDefault()
    last.focus()
  } else if (!event.shiftKey && (!inside || at === last)) {
    event.preventDefault()
    first.focus()
  }
}

/** The focus landed outside the dialog, by whatever way: back in it goes. */
function onFocusIn(event: FocusEvent) {
  const to = event.target
  if (!dialog.value || !(to instanceof Node) || dialog.value.contains(to)) return
  const stops = tabStops()
  const back = backwards ? stops[stops.length - 1] : stops[0]
  ;(back ?? dialog.value).focus()
}

onMounted(() => {
  cameFrom = document.activeElement
  window.addEventListener('keydown', onKeydown, true)
  document.addEventListener('focusin', onFocusIn)
  // The dialog itself takes the focus: a screen reader says what opened,
  // and the first Tab lands on the first setting.
  dialog.value?.focus()
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown, true)
  document.removeEventListener('focusin', onFocusIn)
  if (cameFrom instanceof HTMLElement && cameFrom.isConnected) cameFrom.focus()
})

const HEADING = 'text-xs font-medium uppercase tracking-wider text-text-muted'
const LABEL = 'text-xs font-medium text-text-secondary'
const CHOICE =
  'flex cursor-pointer items-start gap-2.5 rounded-md border px-3 py-2 transition-colors'
// Round also while it has the keyboard: the focus ring's own corners would
// square it off.
const RADIO =
  'mt-0.5 h-3.5 w-3.5 shrink-0 cursor-pointer appearance-none rounded-full! border bg-bg-primary ' +
  'transition-colors border-border-strong checked:border-4 checked:border-accent'
const QUIET_BUTTON =
  'rounded-md border border-border px-3 py-1.5 text-xs text-text-secondary transition-colors ' +
  'hover:border-border-strong hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-50 ' +
  'disabled:hover:border-border disabled:hover:text-text-secondary'
</script>

<!-- What belongs to the person at this computer rather than to a project:
     how the canvas is moved around, whether things animate, and the way in
     to the physics of the bubble layout. Nothing here waits for a Save: a
     speed has to be tried to be judged, so every change applies at once. -->
<template>
  <div
    class="absolute inset-0 z-50 flex items-center justify-center bg-bg-primary/70 backdrop-blur-sm"
    @click.self="close"
  >
    <div
      ref="dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="app-settings-title"
      aria-describedby="app-settings-about"
      tabindex="-1"
      class="flex max-h-[85vh] w-[36rem] max-w-[calc(100vw-2rem)] flex-col overflow-hidden rounded-xl border border-border bg-bg-elevated shadow-lg outline-none!"
    >
      <div class="border-b border-border px-5 py-3.5">
        <h2 id="app-settings-title" class="text-sm font-medium text-text-primary">App settings</h2>
        <p id="app-settings-about" class="mt-1 text-xs leading-relaxed text-text-secondary">
          Kept on this computer, and the same for every project.
        </p>
      </div>

      <div class="flex flex-col gap-6 overflow-y-auto px-5 py-4">
        <!-- Navigation -->
        <section class="flex flex-col gap-4" aria-labelledby="app-settings-navigation">
          <h3 id="app-settings-navigation" :class="HEADING">Navigation</h3>

          <div class="flex flex-col gap-2">
            <div>
              <div id="app-settings-scrolling" :class="LABEL">Scrolling on the canvas</div>
              <p class="mt-1 text-xs leading-relaxed text-text-muted">
                Holding {{ zoomKeys }} while scrolling zooms, whichever is chosen.
              </p>
            </div>
            <div
              class="flex flex-col gap-1.5"
              role="radiogroup"
              aria-labelledby="app-settings-scrolling"
            >
              <label
                v-for="option in SCROLLING"
                :key="option.value"
                :class="[
                  CHOICE,
                  preferences.scroll === option.value
                    ? 'border-border-strong bg-bg-primary/60'
                    : 'border-border hover:border-border-strong',
                ]"
              >
                <input
                  type="radio"
                  name="app-settings-scroll"
                  :class="RADIO"
                  :value="option.value"
                  :checked="preferences.scroll === option.value"
                  @change="preferences.setScroll(option.value)"
                />
                <span class="min-w-0">
                  <span class="block text-xs font-medium text-text-primary">{{
                    option.label
                  }}</span>
                  <span class="mt-0.5 block text-xs leading-relaxed text-text-muted">{{
                    option.says
                  }}</span>
                </span>
              </label>
            </div>
          </div>

          <div class="flex flex-col gap-1">
            <div class="flex items-center justify-between gap-3">
              <span :class="LABEL">Pan speed</span>
              <span class="flex items-center gap-2.5">
                <button
                  type="button"
                  class="text-xs text-text-muted transition-colors hover:text-text-primary"
                  :class="{ invisible: preferences.panSpeed === SPEED_RANGE.default }"
                  :title="`Back to ${times(SPEED_RANGE.default)}`"
                  @click="preferences.setPanSpeed(SPEED_RANGE.default)"
                >
                  Reset
                </button>
                <span class="w-[4ch] text-right font-mono text-xs tabular-nums text-text-primary">{{
                  times(preferences.panSpeed)
                }}</span>
              </span>
            </div>
            <RangeSlider
              :model-value="preferences.panSpeed"
              :min="SPEED_RANGE.min"
              :max="SPEED_RANGE.max"
              :step="SPEED_RANGE.step"
              :default-value="SPEED_RANGE.default"
              label="Pan speed"
              :value-text="times(preferences.panSpeed)"
              @update:model-value="preferences.setPanSpeed"
            />
            <p class="text-xs leading-relaxed text-text-muted">
              How far the view moves for a scroll or an arrow key. The mark is
              {{ times(SPEED_RANGE.default) }}, where it follows the fingers exactly.
            </p>
          </div>

          <div class="flex flex-col gap-1">
            <div class="flex items-center justify-between gap-3">
              <span :class="LABEL">Zoom speed</span>
              <span class="flex items-center gap-2.5">
                <button
                  type="button"
                  class="text-xs text-text-muted transition-colors hover:text-text-primary"
                  :class="{ invisible: preferences.zoomSpeed === SPEED_RANGE.default }"
                  :title="`Back to ${times(SPEED_RANGE.default)}`"
                  @click="preferences.setZoomSpeed(SPEED_RANGE.default)"
                >
                  Reset
                </button>
                <span class="w-[4ch] text-right font-mono text-xs tabular-nums text-text-primary">{{
                  times(preferences.zoomSpeed)
                }}</span>
              </span>
            </div>
            <RangeSlider
              :model-value="preferences.zoomSpeed"
              :min="SPEED_RANGE.min"
              :max="SPEED_RANGE.max"
              :step="SPEED_RANGE.step"
              :default-value="SPEED_RANGE.default"
              label="Zoom speed"
              :value-text="times(preferences.zoomSpeed)"
              @update:model-value="preferences.setZoomSpeed"
            />
            <p class="text-xs leading-relaxed text-text-muted">
              How far a pinch, a turn of the wheel, a zoom key or a zoom button zooms.
            </p>
          </div>

          <div class="flex flex-col gap-2">
            <div>
              <div :class="LABEL">From the keyboard</div>
              <p class="mt-1 text-xs leading-relaxed text-text-muted">
                With the pointer over the canvas, or the canvas reached with Tab. These work the
                same whatever the trackpad or mouse sends.
              </p>
            </div>
            <dl class="grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-1.5 text-xs">
              <template v-for="row in KEYS" :key="row.does">
                <dt class="flex items-center gap-1">
                  <kbd
                    v-for="key in row.keys"
                    :key="key"
                    class="inline-flex h-5 min-w-5 items-center justify-center rounded border border-border px-1 font-sans text-xs text-text-secondary"
                    >{{ key }}</kbd
                  >
                </dt>
                <dd class="text-text-secondary">{{ row.does }}</dd>
              </template>
            </dl>
          </div>
        </section>

        <!-- Motion -->
        <section class="flex flex-col gap-2" aria-labelledby="app-settings-motion">
          <h3 id="app-settings-motion" :class="HEADING">Motion</h3>
          <div
            class="flex flex-col gap-1.5"
            role="radiogroup"
            aria-labelledby="app-settings-motion"
          >
            <label
              v-for="option in MOTION"
              :key="option.value"
              :class="[
                CHOICE,
                preferences.motion === option.value
                  ? 'border-border-strong bg-bg-primary/60'
                  : 'border-border hover:border-border-strong',
              ]"
            >
              <input
                type="radio"
                name="app-settings-motion"
                :class="RADIO"
                :value="option.value"
                :checked="preferences.motion === option.value"
                @change="preferences.setMotion(option.value)"
              />
              <span class="min-w-0">
                <span class="block text-xs font-medium text-text-primary">{{ option.label }}</span>
                <span class="mt-0.5 block text-xs leading-relaxed text-text-muted">{{
                  option.says
                }}</span>
              </span>
            </label>
          </div>
        </section>

        <!-- Canvas physics -->
        <section class="flex flex-col gap-2" aria-labelledby="app-settings-physics">
          <h3 id="app-settings-physics" :class="HEADING">Canvas physics</h3>
          <p class="text-xs leading-relaxed text-text-muted">
            How the bubbles of the network view keep apart, move and come to rest. The panel sits on
            the canvas, so every change can be watched as it is made.
          </p>
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" :class="QUIET_BUTTON" @click="openPhysics">
              Open the physics panel
            </button>
            <button
              type="button"
              :class="QUIET_BUTTON"
              :disabled="preferences.physicsChanges === 0"
              @click="preferences.resetPhysics()"
            >
              Reset physics to defaults
            </button>
            <button
              v-if="preferences.physicsBeforeReset"
              type="button"
              class="text-xs text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
              @click="preferences.undoResetPhysics()"
            >
              Undo the reset
            </button>
          </div>
          <p class="text-xs leading-relaxed text-text-muted tabular-nums" role="status">
            {{
              preferences.physicsChanges === 0
                ? 'Every number is the built-in one.'
                : preferences.physicsChanges === 1
                  ? '1 number differs from the built-in one.'
                  : `${preferences.physicsChanges} numbers differ from the built-in ones.`
            }}
          </p>
        </section>
      </div>

      <div class="flex items-center justify-between gap-4 border-t border-border px-5 py-3">
        <p
          class="min-w-0 text-xs leading-relaxed"
          :class="preferences.problem ? 'text-warn' : 'text-text-muted'"
          role="status"
        >
          {{ preferences.problem ?? 'Changes apply at once, and are kept.' }}
        </p>
        <button
          type="button"
          class="shrink-0 rounded-md bg-accent px-3 py-1.5 text-xs font-medium text-bg-primary transition-colors hover:bg-accent-dim"
          @click="close"
        >
          Done
        </button>
      </div>
    </div>
  </div>
</template>
