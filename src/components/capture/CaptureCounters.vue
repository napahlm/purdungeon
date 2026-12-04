<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { useAppStore } from '@/stores/app'
import { useCaptureStore } from '@/stores/capture'
import { PROTO_COLORS } from '@/canvas/palette'
import { formatBytes, formatElapsed, formatRate } from '@/utils/format'
import type { CaptureStatus } from '@/types/capture'
import { familyForProtocol } from './protocolFamily'

const appStore = useAppStore()
const captureStore = useCaptureStore()

/** Protocols shown beside the counters, most frames first. */
const CHIPS = 6
/** A chip gives the size of a protocol's share, not its last digit: the
 *  exact count is in its tooltip. */
const compact = new Intl.NumberFormat('en', { notation: 'compact', maximumSignificantDigits: 3 })

interface Chip {
  name: string
  count: string
  exact: string
}

// The numbers stand still while the tab is not showing: the status is only
// taken in when someone can see it, and picked up whole on the way back.
const showing = computed(() => appStore.activeView === 'capture')
const status = computed<CaptureStatus | null>((shown) => {
  const latest = captureStore.status
  return showing.value || latest === null || shown === undefined ? latest : shown
})

// Every number is a computed of its own, holding the text it is drawn as.
// The capture ticks twice a second whether or not a frame arrived, and a
// tick that changes none of these texts redraws nothing.
const state = computed(() => status.value?.state ?? null)
const linktype = computed(() => status.value?.linktype ?? '')
const promiscuous = computed(() => status.value?.promiscuous ?? true)
const frames = computed(() => (status.value?.counts.frames_read ?? 0).toLocaleString())
const rate = computed(() => formatRate(status.value?.pps ?? 0))
const bytes = computed(() => formatBytes(status.value?.bytes ?? 0))
const devices = computed(() => (status.value?.counts.host_count ?? 0).toLocaleString())
const conversations = computed(() => (status.value?.counts.connection_count ?? 0).toLocaleString())

const dropped = computed(() => {
  const s = status.value
  return s ? s.kernel_dropped + s.if_dropped + s.app_dropped : 0
})
const droppedTitle = computed(() => {
  const s = status.value
  if (!s) return ''
  return `OS buffer ${s.kernel_dropped.toLocaleString()} · interface ${s.if_dropped.toLocaleString()} · purdungeon ${s.app_dropped.toLocaleString()}`
})

const chips = computed<Chip[]>((shown) => {
  const next = (status.value?.protocol_counts ?? []).slice(0, CHIPS).map(([name, count]) => ({
    name,
    count: compact.format(count),
    exact: `${count.toLocaleString()} frames`,
  }))
  const same =
    shown !== undefined &&
    shown.length === next.length &&
    shown.every((chip, i) => chip.name === next[i].name && chip.exact === next[i].exact)
  return same ? shown : next
})

// Elapsed time runs on a clock of its own while the capture does. Each step
// is taken just past a whole second of the capture's age, so the display
// moves once a second and never stalls for two and then skips one.
const now = ref(Date.now() / 1000)
let clock: ReturnType<typeof setTimeout> | null = null

function step() {
  now.value = Date.now() / 1000
  const age = now.value - (status.value?.started_at ?? now.value)
  const intoSecond = age - Math.floor(age)
  clock = setTimeout(step, (1 - intoSecond) * 1000 + 5)
}

watch(
  () => state.value === 'running' && showing.value,
  (ticking) => {
    if (clock !== null) clearTimeout(clock)
    clock = null
    if (ticking) step()
  },
  { immediate: true },
)
onUnmounted(() => {
  if (clock !== null) clearTimeout(clock)
})

const elapsed = computed(() => {
  const s = status.value
  if (!s) return formatElapsed(0)
  return formatElapsed(Math.max(0, (s.stopped_at ?? now.value) - s.started_at))
})

const stateLabel = computed(() => {
  switch (state.value) {
    case 'running':
      return 'Capturing'
    case 'stopped':
      return 'Stopped'
    case 'failed':
      return 'Failed'
    default:
      return 'Idle'
  }
})
</script>

<!-- One line of counters. Every number that moves sits right-aligned in a
     width kept for it, in figures of equal width, so a digit more or less
     never pushes its neighbours; the line is one fixed height and cannot
     wrap. -->
<template>
  <div
    class="flex h-8 shrink-0 items-center gap-4 overflow-hidden whitespace-nowrap border-b border-border bg-bg-secondary/60 px-4 text-xs"
  >
    <span class="flex shrink-0 items-center gap-1.5 text-text-secondary">
      <span
        class="inline-block h-1.5 w-1.5 rounded-full"
        :class="state === 'running' ? 'bg-alert' : state === 'failed' ? 'bg-warn' : 'bg-text-muted'"
      />
      <!-- The longest label holds the place, so Start and Stop move nothing. -->
      <span class="inline-grid">
        <span class="invisible col-start-1 row-start-1" aria-hidden="true">Capturing</span>
        <span class="col-start-1 row-start-1">{{ stateLabel }}</span>
      </span>
      <span v-if="state" class="font-mono text-text-muted">{{ linktype }}</span>
      <span
        v-if="state && !promiscuous"
        class="text-text-muted"
        title="The interface refused promiscuous mode; only traffic to and from this machine is seen"
      >
        · not promiscuous
      </span>
    </span>

    <template v-if="state">
      <span class="shrink-0 text-text-secondary">
        <span class="inline-block min-w-[9ch] text-right tabular-nums text-text-primary">{{
          frames
        }}</span>
        frames
      </span>
      <span class="min-w-[12ch] shrink-0 text-right tabular-nums text-text-secondary">{{
        rate
      }}</span>
      <span class="min-w-[9ch] shrink-0 text-right tabular-nums text-text-secondary">{{
        bytes
      }}</span>
      <span class="min-w-[7ch] shrink-0 text-right tabular-nums text-text-secondary">{{
        elapsed
      }}</span>
      <span
        class="shrink-0"
        :class="dropped > 0 ? 'text-warn' : 'text-text-muted'"
        :title="droppedTitle"
      >
        <span class="inline-block min-w-[5ch] text-right tabular-nums">{{
          dropped.toLocaleString()
        }}</span>
        dropped
      </span>
      <span class="shrink-0 text-text-secondary">
        <span class="inline-block min-w-[4ch] text-right tabular-nums text-text-primary">{{
          devices
        }}</span>
        devices ·
        <span class="inline-block min-w-[5ch] text-right tabular-nums text-text-primary">{{
          conversations
        }}</span>
        conversations
      </span>
      <!-- As many whole chips as fit: the rest wrap onto a line that is cut off. -->
      <span class="flex h-5 min-w-0 flex-1 flex-wrap justify-end gap-x-1.5 gap-y-3 overflow-hidden">
        <span
          v-for="chip in chips"
          :key="chip.name"
          class="flex h-5 items-center gap-1 rounded-md bg-bg-elevated px-1.5 text-text-secondary"
          :title="chip.exact"
        >
          <span
            class="inline-block h-1.5 w-1.5 rounded-full"
            :style="{ backgroundColor: PROTO_COLORS[familyForProtocol(chip.name)] }"
          />
          {{ chip.name }}
          <span class="min-w-[5ch] text-right tabular-nums text-text-muted">{{ chip.count }}</span>
        </span>
      </span>
    </template>
    <span v-else class="text-text-muted">Pick an interface and press Start.</span>
  </div>
</template>
