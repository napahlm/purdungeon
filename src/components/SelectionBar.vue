<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { pairEnds, useTopologyStore } from '@/stores/topology'
import { humanizeError, useTauri } from '@/composables/useTauri'
import type { Mark } from '@/types/network'
import type { Picked } from '@/stores/highlights'
import ChipButton from './ui/ChipButton.vue'
import Icon from './ui/Icon.vue'
import HighlightMenu from './HighlightMenu.vue'

const topology = useTopologyStore()
const { setHostMark } = useTauri()

/** Everything selected, as a highlight takes it. */
const picked = computed<Picked>(() => ({
  hostIds: [...topology.selectedNodeIds],
  links: [...topology.selectedLinkKeys].map(pairEnds),
}))

function plural(n: number, one: string): string {
  return `${n.toLocaleString()} ${n === 1 ? one : `${one}s`}`
}

/** "3 devices, 1 connection selected". */
const summary = computed(() => {
  const { hostIds, links } = picked.value
  const parts: string[] = []
  if (hostIds.length > 0) parts.push(plural(hostIds.length, 'device'))
  if (links.length > 0) parts.push(plural(links.length, 'connection'))
  return `${parts.join(', ')} selected`
})

/** Every device selected is greyed out by the user's own hand: then the
 *  switch is on, and a click shows them as usual again. */
const greyed = computed(
  () =>
    picked.value.hostIds.length > 0 &&
    picked.value.hostIds.every((id) => topology.hostsById.get(id)?.mark === 'dimmed'),
)

const marking = ref(false)
const problem = ref<string | null>(null)
// What went wrong was about the selection it went wrong for.
watch(picked, () => (problem.value = null))

/** Grey out or hide the devices selected. Connections have no mark of
 *  their own: they follow their devices. */
async function setMark(next: Mark | null) {
  if (marking.value) return
  marking.value = true
  problem.value = null
  try {
    await setHostMark(picked.value.hostIds, next)
    // Hidden, the devices are off the canvas. The connections selected
    // with them are let go too, not left as a selection nobody made.
    if (next === 'hidden') topology.clearSelection()
  } catch (e) {
    problem.value = humanizeError(e instanceof Error ? e.message : String(e))
  } finally {
    marking.value = false
  }
}
</script>

<!-- Several things are selected: no one of them has the detail panel, so
     what can be done with all of them at once is offered here instead.

     The backing is a layer of its own. Blurring what lies behind an element
     makes that element the frame of anything fixed inside it, and the
     click-away layer of the menu has to cover the window, not the bar. -->
<template>
  <Transition name="overlay">
    <div
      v-if="topology.selectedSeveral"
      role="toolbar"
      aria-label="Selection"
      class="pointer-events-auto relative flex max-w-full flex-col gap-1.5 py-1.5 pl-3 pr-1.5 text-xs text-text-secondary"
    >
      <div
        class="absolute inset-0 rounded-lg border border-border-strong bg-bg-secondary/90 shadow-lg backdrop-blur"
        aria-hidden="true"
      />
      <div class="relative flex flex-wrap items-center gap-1.5">
        <p class="mr-1.5 font-medium text-text-primary tabular-nums" role="status">
          {{ summary }}
        </p>
        <HighlightMenu align="left" :target="picked" />
        <template v-if="picked.hostIds.length > 0">
          <ChipButton
            :pressed="greyed"
            :disabled="marking"
            :title="
              greyed
                ? 'Greyed out. Click to show these devices as usual again.'
                : 'Grey the selected devices out on the canvas'
            "
            @click="setMark(greyed ? null : 'dimmed')"
          >
            <Icon name="dim" />
            Grey out
          </ChipButton>
          <ChipButton
            :disabled="marking"
            title="Take the selected devices off the canvas. They are listed under Highlights, in the sidebar, to bring back."
            @click="setMark('hidden')"
          >
            <Icon name="eye" />
            Hide
          </ChipButton>
        </template>
        <ChipButton title="Clear the selection" @click="topology.clearSelection()">
          Clear
        </ChipButton>
      </div>
      <p v-if="problem" role="alert" class="relative pr-1.5 leading-relaxed text-alert">
        {{ problem }}
      </p>
    </div>
  </Transition>
</template>
