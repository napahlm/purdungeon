<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ServiceInfo } from '@/types/network'
import PanelSection from '../ui/PanelSection.vue'
import ScriptRow from './ScriptRow.vue'
import { howSure, serviceName, serviceProduct } from './scan'

const props = defineProps<{ services: ServiceInfo[] }>()

/** How many ports are listed before the rest is asked for: a server can
 *  have hundreds open, and the panel has more to show below. */
const FIRST = 12

const all = ref(false)
const shown = computed(() => (all.value ? props.services : props.services.slice(0, FIRST)))
const held = computed(() => props.services.length - shown.value.length)
</script>

<!-- What scans found listening, and everything they said about each port:
     what it is, what is behind it, how the scanner knows, which tool and
     file said so, and what scripts run against it printed. Never a
     conversation: a scan proves a port answers, not that anyone talks to
     it. -->
<template>
  <PanelSection :label="`Open ports (${services.length})`">
    <ul class="divide-y divide-border/40">
      <li
        v-for="service in shown"
        :key="`${service.port}/${service.transport}`"
        class="py-1.5 first:pt-0 last:pb-0"
        data-test="port"
      >
        <div class="flex items-baseline gap-2 text-xs">
          <span class="w-18 shrink-0 font-mono tabular-nums text-text-primary">
            {{ service.port }}/{{ service.transport }}
          </span>
          <span class="min-w-0 flex-1 text-text-secondary">
            <span class="text-text-primary">{{ serviceName(service) }}</span>
            <template v-if="serviceProduct(service)">
              <span class="text-text-muted"> · </span>{{ serviceProduct(service) }}
            </template>
          </span>
        </div>
        <!-- How the scanner knows, and who said so. -->
        <p class="mt-0.5 ml-20 text-[11px] leading-relaxed text-text-muted">
          {{ howSure(service) }} · {{ service.tools.join(', ') }} ·
          <span class="font-mono">{{ service.sources.join(', ') }}</span>
        </p>
        <div v-if="service.scripts.length" class="mt-1 ml-20 space-y-0.5">
          <ScriptRow v-for="script in service.scripts" :key="script.id" :script="script" />
        </div>
      </li>
    </ul>
    <button
      v-if="held > 0"
      class="mt-2 text-xs text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
      @click="all = true"
    >
      Show the other {{ held }}
    </button>
    <p class="mt-2 text-xs leading-relaxed text-text-muted">
      Found open by a scan. Whether anything uses them shows under Conversations.
    </p>
  </PanelSection>
</template>
