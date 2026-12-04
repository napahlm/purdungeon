<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef } from 'vue'
import { watchInput, type InputEntry } from '@/canvas/inputLog'
import { usePreferencesStore } from '@/stores/preferences'
import { copyText } from '@/ui/clipboard'
import ChipButton from '@/components/ui/ChipButton.vue'
import Icon from '@/components/ui/Icon.vue'

const preferences = usePreferencesStore()

/** How many events are kept: a few gestures' worth. */
const KEPT = 30

const open = ref(false)
// The newest first, so what was just done is at the top.
const rows = shallowRef<InputEntry[]>([])

// Events arrive faster than the screen is drawn. They wait here for the
// next frame and are shown together: the readout must not be what makes
// the canvas it is measuring feel slow.
let waiting: InputEntry[] = []
let frame = 0

function take(entry: InputEntry) {
  waiting.push(entry)
  if (frame === 0) frame = requestAnimationFrame(show)
}

function show() {
  frame = 0
  rows.value = [...waiting.reverse(), ...rows.value].slice(0, KEPT)
  waiting = []
}

function stopWaiting() {
  if (frame !== 0) cancelAnimationFrame(frame)
  frame = 0
  waiting = []
}

/** Watch the canvas only while the rows are in sight. */
function toggle() {
  open.value = !open.value
  watchInput(open.value ? take : null)
  if (!open.value) stopWaiting()
}

function clear() {
  stopWaiting()
  rows.value = []
}

onUnmounted(() => {
  watchInput(null)
  stopWaiting()
})

/**
 * Which way the wheel events went. A touchpad whose scrolling is locked to
 * one axis before the page hears of it shows here as events that moved
 * sideways or up and down, and none that did both.
 */
const axes = computed(() => {
  let across = 0
  let down = 0
  let both = 0
  for (const row of rows.value) {
    if (row.type !== 'wheel') continue
    if (row.deltaX !== 0 && row.deltaY !== 0) both++
    else if (row.deltaX !== 0) across++
    else if (row.deltaY !== 0) down++
  }
  return { across, down, both, any: across + down + both > 0 }
})

/** What each rule is called in a row, and what it means. */
const RULES: Record<InputEntry['rule'], { short: string; says: string }> = {
  lines: { short: 'lines', says: 'A wheel: it reports in lines or pages.' },
  'line-tenths': {
    short: 'tenths',
    says: 'A wheel: tenths of a line, as WebKit reports one on macOS.',
  },
  notches: { short: 'notches', says: 'A wheel: whole notches.' },
  pinch: { short: 'pinch', says: 'A pinch: small deltas with Ctrl set.' },
  modifier: { short: 'key held', says: 'Ctrl or Cmd is held, which zooms.' },
  'two-axis': { short: 'two-axis', says: 'A trackpad: it has a sideways part.' },
  pixels: { short: 'pixels', says: 'A trackpad: pixel deltas that are no whole notch.' },
  'mid-slide': {
    short: 'mid-slide',
    says: 'A notch by its numbers, but a trackpad was in use a moment before.',
  },
  'trackpad-setting': { short: 'setting', says: 'The Trackpad setting: everything pans.' },
  'mouse-setting': { short: 'setting', says: 'The Mouse setting: the wheel zooms.' },
  sideways: {
    short: 'sideways',
    says: 'The Mouse setting, with Shift held or the wheel turned sideways.',
  },
  gesture: { short: 'gesture', says: 'One of the pinch events WebKit sends.' },
}

const UNITS = ['px', 'ln', 'pg']
const SOURCES = {
  wheel: 'a wheel',
  'likely-wheel': 'a wheel, unless a trackpad was just in use',
  trackpad: 'a trackpad',
}

/** A delta as it arrived, short enough for its column. */
function delta(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(2)
}

function keysOf(row: InputEntry): string {
  const held = [row.ctrlKey && 'ctrl', row.metaKey && 'cmd', row.shiftKey && 'shft'].filter(
    (key): key is string => key !== false,
  )
  if (held.length <= 1) return held[0] ?? ''
  return held.map((key) => key[0]).join('+')
}

function explain(row: InputEntry): string {
  const lines = [`Read as a ${row.read}. ${RULES[row.rule].says}`]
  if (row.source) lines.push(`By its numbers alone it looks like ${SOURCES[row.source]}.`)
  return lines.join('\n')
}

// ── Copying ──────────────────────────────────────────────────────────────

const COLUMNS = [
  'type',
  'deltaX',
  'deltaY',
  'deltaMode',
  'ctrlKey',
  'metaKey',
  'shiftKey',
  'wheelDeltaY',
  'scale',
  'msSincePrevious',
  'looksLike',
  'readAs',
  'rule',
] as const

/** Everything needed to tell what a device sends, as text to pass on: the
 *  events oldest first and exactly as they arrived, with the webview and
 *  the settings they were read under. */
function report(): string {
  const events = [...rows.value]
    .reverse()
    .map((row) =>
      JSON.stringify([
        row.type,
        row.deltaX,
        row.deltaY,
        row.deltaMode,
        row.ctrlKey,
        row.metaKey,
        row.shiftKey,
        row.wheelDeltaY,
        row.scale,
        row.gap === null ? null : Math.round(row.gap * 10) / 10,
        row.source,
        row.read,
        row.rule,
      ]),
    )
  return [
    '{',
    `  "webview": ${JSON.stringify(navigator.userAgent)},`,
    `  "pixelRatio": ${window.devicePixelRatio},`,
    `  "scrolling": ${JSON.stringify(preferences.scroll)},`,
    `  "panSpeed": ${preferences.panSpeed},`,
    `  "zoomSpeed": ${preferences.zoomSpeed},`,
    `  "columns": ${JSON.stringify(COLUMNS)},`,
    '  "events": [',
    events.map((event) => `    ${event}`).join(',\n'),
    '  ]',
    '}',
  ].join('\n')
}

const said = ref('')
let saidTimer: ReturnType<typeof setTimeout> | null = null

async function copy() {
  const copied = await copyText(report())
  said.value = copied ? 'Copied' : 'Could not copy'
  if (saidTimer !== null) clearTimeout(saidTimer)
  saidTimer = setTimeout(() => (said.value = ''), 2000)
}

onUnmounted(() => {
  if (saidTimer !== null) clearTimeout(saidTimer)
})

const GRID =
  'grid grid-cols-[7ch_7ch_2ch_4ch_5ch_4ch_minmax(0,1fr)] items-baseline gap-x-1.5 font-mono text-[10px] tabular-nums'
</script>

<!-- What the trackpad or mouse really sends when it scrolls or pinches on
     the canvas, and what each event was read as. Closed, it watches nothing. -->
<template>
  <div>
    <button
      type="button"
      class="flex w-full items-center gap-1.5 px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-text-muted transition-colors hover:text-text-primary"
      :aria-expanded="open"
      aria-controls="physics-input"
      @click="toggle"
    >
      <Icon :name="open ? 'chevronDown' : 'chevronRight'" />
      Input readout
    </button>
    <div v-if="open" id="physics-input" class="flex flex-col gap-2 px-3 pb-3">
      <p class="text-xs leading-snug text-text-muted">
        The last {{ KEPT }} scroll and pinch events on the canvas, newest first, as the webview
        hands them over.
      </p>
      <div class="flex items-center gap-1.5">
        <ChipButton
          :disabled="rows.length === 0"
          title="Copy these events, with the webview and the settings they were read under"
          @click="copy"
        >
          Copy
        </ChipButton>
        <ChipButton :disabled="rows.length === 0" title="Empty the list" @click="clear">
          Clear
        </ChipButton>
        <span class="ml-auto text-xs text-text-muted" role="status">{{ said }}</span>
      </div>

      <p v-if="rows.length === 0" class="text-xs leading-snug text-text-secondary">
        Scroll with two fingers, pinch, or turn the wheel over the canvas.
      </p>
      <template v-else>
        <!-- Sideways and up-and-down side by side: a stream in which one of
             them is always zero is one that was locked to an axis. -->
        <p v-if="axes.any" class="text-xs leading-snug text-text-secondary tabular-nums">
          Sideways only {{ axes.across }} · up or down only {{ axes.down }} · both
          {{ axes.both }}
        </p>
        <div role="table" aria-label="Scroll and pinch events" class="flex flex-col gap-px">
          <div role="row" :class="GRID" class="text-text-muted">
            <span role="columnheader" class="text-right">ΔX</span>
            <span role="columnheader" class="text-right">ΔY</span>
            <span role="columnheader" title="What the deltas count in: pixels, lines or pages"
              >in</span
            >
            <span role="columnheader" title="Ctrl, Cmd or Shift held">keys</span>
            <span
              role="columnheader"
              class="text-right"
              title="wheelDeltaY: the older reading, in 120ths of a notch"
              >wΔY</span
            >
            <span
              role="columnheader"
              class="text-right"
              title="Milliseconds since the event before it"
              >ms</span
            >
            <span role="columnheader" class="font-sans">read as</span>
          </div>
          <div
            v-for="row in rows"
            :key="row.id"
            role="row"
            :class="GRID"
            class="text-text-secondary"
            :title="explain(row)"
          >
            <template v-if="row.type === 'wheel'">
              <span
                role="cell"
                class="text-right"
                :class="row.deltaX === 0 ? 'text-text-muted' : 'text-text-primary'"
                >{{ delta(row.deltaX) }}</span
              >
              <span
                role="cell"
                class="text-right"
                :class="row.deltaY === 0 ? 'text-text-muted' : 'text-text-primary'"
                >{{ delta(row.deltaY) }}</span
              >
              <span role="cell">{{ UNITS[row.deltaMode] ?? row.deltaMode }}</span>
            </template>
            <template v-else>
              <span role="cell" class="col-span-2 text-right text-text-primary"
                >×{{ (row.scale ?? 1).toFixed(3) }}</span
              >
              <span role="cell" />
            </template>
            <span role="cell" class="text-text-primary">{{ keysOf(row) }}</span>
            <span role="cell" class="text-right">{{ row.wheelDeltaY ?? '' }}</span>
            <span role="cell" class="text-right">{{
              row.gap === null ? '' : Math.min(9999, Math.round(row.gap))
            }}</span>
            <span role="cell" class="truncate font-sans">
              <span class="text-text-primary">{{ row.read }}</span>
              · {{ RULES[row.rule].short
              }}{{ row.type === 'wheel' ? '' : ` ${row.type.slice('gesture'.length)}` }}
            </span>
          </div>
        </div>
      </template>
    </div>
  </div>
</template>
