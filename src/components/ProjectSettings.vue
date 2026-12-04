<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useAppStore } from '@/stores/app'
import { useTopologyStore } from '@/stores/topology'
import { useCaptureStore } from '@/stores/capture'
import { humanizeError, useTauri } from '@/composables/useTauri'
import type { DeclaredNetwork } from '@/types/project'
import { swatchOf } from '@/ui/swatches'
import SwatchPicker from './ui/SwatchPicker.vue'

const appStore = useAppStore()
const topology = useTopologyStore()
const captureStore = useCaptureStore()
const { updateSettings } = useTauri()

// A copy to edit: nothing changes until Save, and Cancel is just closing.
const current = appStore.project?.settings
const name = ref(current?.name ?? '')
const notes = ref(current?.notes ?? '')
const networks = ref<DeclaredNetwork[]>((current?.networks ?? []).map((n) => ({ ...n })))

// The row whose swatches are showing, if any: one at a time.
const picking = ref<number | null>(null)

const saving = ref(false)
const problem = ref<string | null>(null)

/** Networks purdungeon worked out by itself, not yet in the list above:
 *  one click turns a guess into a named network. */
const found = computed(() => {
  const listed = new Set(networks.value.map((n) => n.cidr.trim()))
  return topology.networks.filter((n) => n.origin !== 'declared' && !listed.has(n.cidr))
})

function addNetwork(cidr = '') {
  networks.value = [...networks.value, { cidr, name: '', color: null }]
}

function removeNetwork(index: number) {
  picking.value = null
  networks.value = networks.value.filter((_, i) => i !== index)
}

function close() {
  appStore.showSettings = false
}

async function save() {
  const project = appStore.project
  if (!project || saving.value) return
  saving.value = true
  problem.value = null
  try {
    await updateSettings({
      ...project.settings,
      name: name.value,
      notes: notes.value,
      networks: networks.value.filter((n) => n.cidr.trim() !== ''),
    })
    close()
  } catch (e) {
    problem.value = humanizeError(e instanceof Error ? e.message : String(e))
  } finally {
    saving.value = false
  }
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    // The topology clears its selection on Escape; this one is ours. It
    // closes one thing at a time: the swatches of a row before the dialog.
    event.stopPropagation()
    if (picking.value !== null) picking.value = null
    else close()
  }
}

onMounted(() => window.addEventListener('keydown', onKeydown, true))
onUnmounted(() => window.removeEventListener('keydown', onKeydown, true))

const INPUT =
  'w-full rounded-md border border-border bg-bg-primary px-2.5 py-1.5 text-sm text-text-primary ' +
  'placeholder:text-text-muted focus:border-accent focus:outline-none'
</script>

<!-- What belongs to the project rather than to its files: its name, notes
     about the job, and the networks the user knows by name. -->
<template>
  <div
    class="absolute inset-0 z-50 flex items-center justify-center bg-bg-primary/70 backdrop-blur-sm"
    @click.self="close"
  >
    <form
      class="flex max-h-[85vh] w-[36rem] max-w-[calc(100vw-2rem)] flex-col overflow-hidden rounded-xl border border-border bg-bg-elevated shadow-lg"
      @submit.prevent="save"
    >
      <div class="border-b border-border px-5 py-3.5">
        <h2 class="text-sm font-medium text-text-primary">Project settings</h2>
        <p class="mt-1 text-xs leading-relaxed text-text-secondary">
          Kept in the project file, so they travel with it.
        </p>
      </div>

      <div class="flex flex-col gap-5 overflow-y-auto px-5 py-4">
        <label class="flex flex-col gap-1.5">
          <span class="text-xs font-medium text-text-secondary">Name</span>
          <input
            v-model="name"
            :class="INPUT"
            :placeholder="appStore.project?.unsaved ? 'Unsaved session' : appStore.project?.name"
            maxlength="120"
          />
        </label>

        <label class="flex flex-col gap-1.5">
          <span class="text-xs font-medium text-text-secondary">Notes</span>
          <textarea
            v-model="notes"
            :class="INPUT"
            class="min-h-20 resize-y leading-relaxed"
            placeholder="The site, the scope, who took which file and when."
          />
        </label>

        <div class="flex flex-col gap-2">
          <div>
            <div class="text-xs font-medium text-text-secondary">Networks</div>
            <p class="mt-1 text-xs leading-relaxed text-text-muted">
              Devices are grouped by network. Where nothing says otherwise a /24 is assumed; name a
              range here and its devices are grouped under it and count as inside the site, public
              addresses included.
            </p>
          </div>

          <div
            v-for="(network, index) in networks"
            :key="index"
            class="grid grid-cols-[11rem_1fr_auto_auto] items-center gap-2"
          >
            <input
              v-model="network.cidr"
              :class="INPUT"
              class="font-mono"
              placeholder="10.0.1.0/24"
              aria-label="Range"
            />
            <input
              v-model="network.name"
              :class="INPUT"
              placeholder="Name, like Control network"
              aria-label="Name"
            />
            <!-- A colour this build does not know shows as none, and is kept
                 as it is unless another is picked. -->
            <SwatchPicker
              :model-value="swatchOf(network.color)"
              :open="picking === index"
              :label="`Colour of ${network.name.trim() || network.cidr.trim() || 'this network'}`"
              @update:model-value="network.color = $event"
              @update:open="picking = $event ? index : null"
            />
            <button
              type="button"
              class="rounded-md px-2 py-1 text-xs text-text-muted transition-colors hover:text-alert"
              title="Take this network off the list"
              @click="removeNetwork(index)"
            >
              Remove
            </button>
          </div>

          <div class="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs">
            <button
              type="button"
              class="text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
              @click="addNetwork()"
            >
              Add a network
            </button>
            <template v-if="found.length > 0">
              <span class="text-text-muted">or name one that was found:</span>
              <button
                v-for="network in found"
                :key="network.cidr"
                type="button"
                class="rounded-md border border-border px-2 py-0.5 font-mono text-text-secondary transition-colors hover:border-border-strong hover:text-text-primary"
                :title="`${network.devices} ${network.devices === 1 ? 'device' : 'devices'}`"
                @click="addNetwork(network.cidr)"
              >
                {{ network.cidr }}
              </button>
            </template>
          </div>
          <p v-if="captureStore.running" class="text-xs leading-relaxed text-warn">
            While the live capture runs only names and colours can be changed; ranges once it has
            stopped.
          </p>
        </div>
      </div>

      <div class="flex items-center justify-between gap-4 border-t border-border px-5 py-3">
        <p class="min-w-0 text-xs leading-relaxed text-alert">{{ problem }}</p>
        <div class="flex shrink-0 items-center gap-2">
          <button
            type="button"
            class="rounded-md px-3 py-1.5 text-xs text-text-secondary transition-colors hover:bg-bg-secondary hover:text-text-primary"
            @click="close"
          >
            Cancel
          </button>
          <button
            type="submit"
            class="rounded-md bg-accent px-3 py-1.5 text-xs font-medium text-bg-primary transition-colors hover:bg-accent-dim disabled:cursor-not-allowed disabled:opacity-50"
            :disabled="saving"
          >
            {{ saving ? 'Saving…' : 'Save' }}
          </button>
        </div>
      </div>
    </form>
  </div>
</template>
