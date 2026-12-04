<script setup lang="ts">
import { computed, onUnmounted, reactive, ref } from 'vue'
import { TUNING_DEFAULTS, TUNING_RANGES, type TunableKey } from '@/canvas/bubbles/tuning'
import { usePreferencesStore } from '@/stores/preferences'
import { useTopologyStore } from '@/stores/topology'
import { copyText } from '@/ui/clipboard'
import { PHYSICS_PANEL_WIDTH } from '@/ui/layout'
import ChipButton from '@/components/ui/ChipButton.vue'
import Icon from '@/components/ui/Icon.vue'
import IconButton from '@/components/ui/IconButton.vue'
import InputReadout from './InputReadout.vue'
import RangeSlider from './RangeSlider.vue'
import { PHYSICS_GROUPS, shown, widthOf, type PhysicsGroup } from './physics'

const preferences = usePreferencesStore()
const topology = useTopologyStore()

// Which groups are unfolded. The solver's numbers are the least likely to
// be what a feel hangs on, so they start out of the way.
const unfolded = reactive<Record<string, boolean>>({ room: true, motion: true, solver: false })

// The bubbles are the network view's: in the Purdue view there is nothing
// for these numbers to move.
const bubbled = computed(() => topology.viewMode === 'network')

function valueOf(key: TunableKey): number {
  return preferences.physics[key] ?? TUNING_DEFAULTS[key]
}

function isChanged(key: TunableKey): boolean {
  return preferences.physics[key] !== undefined
}

function changedIn(group: PhysicsGroup): number {
  let count = 0
  for (const part of group.parts) {
    for (const control of part.controls) if (isChanged(control.key)) count++
  }
  return count
}

const said = ref('')
let saidTimer: ReturnType<typeof setTimeout> | null = null

/** The numbers that differ from the built-in ones, as text to pass on: a
 *  feel worth keeping can be sent to whoever sets the defaults. */
async function copyValues() {
  const copied = await copyText(JSON.stringify(preferences.physics, null, 2))
  said.value = copied ? 'Copied' : 'Could not copy'
  if (saidTimer !== null) clearTimeout(saidTimer)
  saidTimer = setTimeout(() => (said.value = ''), 2000)
}

onUnmounted(() => {
  if (saidTimer !== null) clearTimeout(saidTimer)
})

const GROUP_HEADING =
  'flex w-full items-center gap-1.5 px-3 py-2 text-left text-xs font-medium uppercase ' +
  'tracking-wider text-text-muted transition-colors hover:text-text-primary'
</script>

<!-- Every number the bubble layout runs by, to be changed while watching
     what it does. It floats on the canvas rather than standing in front of
     it: the bubbles are the readout. A change applies as the slider moves
     and is kept with the app's settings, for every project. -->
<template>
  <section
    aria-label="Canvas physics"
    class="pointer-events-auto flex max-h-full flex-col overflow-hidden rounded-lg border border-border bg-bg-secondary/95 shadow-lg backdrop-blur"
    :style="{ width: `${PHYSICS_PANEL_WIDTH}px` }"
  >
    <header
      class="flex items-center justify-between gap-2 border-b border-border py-1.5 pl-3 pr-1.5"
    >
      <h2 class="text-xs font-medium text-text-primary">Canvas physics</h2>
      <IconButton
        icon="close"
        label="Close the physics panel. It opens again from the app settings."
        @click="preferences.setPhysicsPanel(false)"
      />
    </header>

    <div class="flex flex-wrap items-center gap-1.5 border-b border-border px-3 py-2">
      <ChipButton
        :disabled="!bubbled"
        title="Warm the layout up and watch it settle again by these numbers. The bubbles find their places anew."
        @click="preferences.shake()"
      >
        Shake
      </ChipButton>
      <ChipButton
        :disabled="preferences.physicsChanges === 0"
        title="Copy the numbers that differ from the built-in ones, as JSON"
        @click="copyValues"
      >
        Copy values
      </ChipButton>
      <!-- Last in the row: its label changes, and nothing is beside it to
           be moved by that. -->
      <ChipButton
        v-if="preferences.physicsBeforeReset"
        title="Bring back the numbers the reset took away"
        @click="preferences.undoResetPhysics()"
      >
        Undo reset
      </ChipButton>
      <ChipButton
        v-else
        :disabled="preferences.physicsChanges === 0"
        title="Put every number back to the built-in one"
        @click="preferences.resetPhysics()"
      >
        Reset all
      </ChipButton>
      <span class="ml-auto text-xs text-text-muted" role="status">{{ said }}</span>
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto">
      <p
        v-if="!bubbled"
        class="border-b border-border px-3 py-2 text-xs leading-snug text-text-secondary"
      >
        These numbers shape the bubbles of the Network view.
        <button
          type="button"
          class="text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
          @click="topology.setViewMode('network')"
        >
          Show it
        </button>
      </p>

      <div v-for="group in PHYSICS_GROUPS" :key="group.id" class="border-b border-border">
        <button
          type="button"
          :class="GROUP_HEADING"
          :aria-expanded="unfolded[group.id]"
          :aria-controls="`physics-${group.id}`"
          @click="unfolded[group.id] = !unfolded[group.id]"
        >
          <Icon :name="unfolded[group.id] ? 'chevronDown' : 'chevronRight'" />
          {{ group.title }}
          <span
            v-if="changedIn(group) > 0"
            class="ml-auto font-normal normal-case tracking-normal text-text-secondary tabular-nums"
          >
            {{ changedIn(group) }} changed
          </span>
        </button>
        <div
          v-if="unfolded[group.id]"
          :id="`physics-${group.id}`"
          class="flex flex-col gap-4 px-3 pb-3"
        >
          <div
            v-for="part in group.parts"
            :key="part.caption ?? group.id"
            class="flex flex-col gap-2.5"
          >
            <div v-if="part.caption" class="text-xs font-medium text-text-secondary">
              {{ part.caption }}
            </div>
            <div v-for="control in part.controls" :key="control.key" class="flex flex-col">
              <div class="flex items-baseline justify-between gap-2">
                <span class="min-w-0 truncate text-xs text-text-primary">{{ control.label }}</span>
                <span class="flex shrink-0 items-baseline gap-2">
                  <button
                    type="button"
                    class="text-xs text-text-muted transition-colors hover:text-text-primary"
                    :class="{ invisible: !isChanged(control.key) }"
                    :title="`Back to ${shown(control.key, TUNING_DEFAULTS[control.key])}`"
                    :aria-label="`Reset ${control.label} to ${shown(control.key, TUNING_DEFAULTS[control.key])}`"
                    @click="preferences.tune(control.key, TUNING_DEFAULTS[control.key])"
                  >
                    Reset
                  </button>
                  <!-- As wide as it ever gets, so the reset beside it
                       stays put while the value changes. -->
                  <span
                    v-if="control.amounts"
                    class="min-w-[11ch] text-right text-xs text-text-muted tabular-nums"
                    >{{ control.amounts(valueOf(control.key)) }}</span
                  >
                  <span
                    class="text-right font-mono text-xs tabular-nums"
                    :class="isChanged(control.key) ? 'text-text-primary' : 'text-text-secondary'"
                    :style="{ width: `${widthOf(control.key)}ch` }"
                    >{{ shown(control.key, valueOf(control.key)) }}</span
                  >
                </span>
              </div>
              <RangeSlider
                :model-value="valueOf(control.key)"
                :min="TUNING_RANGES[control.key].min"
                :max="TUNING_RANGES[control.key].max"
                :step="TUNING_RANGES[control.key].step"
                :default-value="TUNING_DEFAULTS[control.key]"
                :label="control.label"
                @update:model-value="preferences.tune(control.key, $event)"
              />
              <p class="text-xs leading-snug text-text-muted">{{ control.hint }}</p>
            </div>
          </div>
        </div>
      </div>

      <InputReadout />
    </div>
  </section>
</template>
