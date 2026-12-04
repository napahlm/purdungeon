<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import { useTopologyStore } from '@/stores/topology'
import { useAppStore } from '@/stores/app'
import { humanizeError, useTauri } from '@/composables/useTauri'
import type {
  Evidence,
  HostDetail,
  Mark,
  ModbusHostActivity,
  Role,
  SourceKind,
} from '@/types/network'
import { ROLE_LABELS, ASSIGNABLE_ROLES, hostLabel } from '@/types/network'
import { UI } from '@/ui/tokens'
import { formatBytes, formatTime } from '@/utils/format'
import DetailPanel from './ui/DetailPanel.vue'
import PanelSection from './ui/PanelSection.vue'
import DetailRow from './ui/DetailRow.vue'
import SelectMenu from './ui/SelectMenu.vue'
import WriteBadge from './ui/WriteBadge.vue'
import ChipButton from './ui/ChipButton.vue'
import Icon from './ui/Icon.vue'
import HighlightMenu from './HighlightMenu.vue'
import OpenPorts from './device/OpenPorts.vue'
import ScanFindings from './device/ScanFindings.vue'
import ScriptRow from './device/ScriptRow.vue'
import { scanFacts, type ScanFacts } from './device/scan'

const topology = useTopologyStore()
const appStore = useAppStore()
const { getHostDetail, getModbusHostActivity, setRoleOverride, setLevelOverride, setHostMark } =
  useTauri()

const detail = ref<HostDetail | null>(null)
const modbus = ref<ModbusHostActivity | null>(null)
const loading = ref(false)
const error = ref<string | null>(null)

const host = computed(() => detail.value?.host ?? null)
const speaksModbus = computed(() => host.value?.protocols.includes('modbus') ?? false)

/** The tools that described a device no capture has seen talk. */
const describedBy = computed(() => {
  const tools: string[] = []
  for (const sighting of detail.value?.sightings ?? []) {
    if (sighting.kind !== 'capture' && sighting.kind !== 'live' && !tools.includes(sighting.tool)) {
      tools.push(sighting.tool)
    }
  }
  return tools
})

/** What scans worked out about the device as a whole: its system, its
 *  type, how long it has been up, how far it is, and when it was scanned. */
const scan = computed<ScanFacts>(() =>
  detail.value
    ? scanFacts(detail.value)
    : { os: [], types: [], uptime: null, distance: null, scans: [] },
)

/** Where a fact came from, for its tooltip: the files that said so. */
function evidenceTitle(e: Evidence): string {
  return e.sources.length > 0 ? `${e.value}\n\nfrom ${e.sources.join(', ')}` : e.value
}

const SIGHTING_KINDS: Record<SourceKind, string> = {
  capture: 'capture',
  live: 'live capture',
  scan: 'scan',
  table: 'table',
  inventory: 'inventory',
}

function openHost(hostId: number | null) {
  if (hostId !== null && topology.nodesByHostId.has(hostId)) topology.selectNode(hostId)
}

// The dot beside the name is the device as the canvas draws it, so it takes
// the colour the active view gives it.
const nodeColor = computed(() => (host.value ? topology.hostColor(host.value) : UI.textMuted))

/** The network the device sits in, with the name it goes by if it has one. */
const network = computed(() => {
  const cidr = host.value?.network
  if (!cidr) return null
  return { cidr, name: topology.networks.find((n) => n.cidr === cidr)?.name ?? null }
})

const roleOptions = computed(() => {
  if (!host.value) return []
  const auto =
    host.value.role !== 'unknown'
      ? `Auto - ${ROLE_LABELS[host.value.role]} (${Math.round(host.value.role_confidence * 100)}%)`
      : `Auto - ${ROLE_LABELS[host.value.role]}`
  return [
    { value: 'auto', label: auto },
    ...ASSIGNABLE_ROLES.map((r) => ({ value: r, label: ROLE_LABELS[r] })),
  ]
})

const levelOptions = computed(() => {
  if (!host.value) return []
  const auto =
    host.value.purdue_level === null ? 'Auto - unplaced' : `Auto - Level ${host.value.purdue_level}`
  return [
    { value: 'auto', label: auto },
    ...[0, 1, 2, 3, 4, 5].map((l) => ({ value: String(l), label: `Level ${l}` })),
  ]
})

let requestSeq = 0

/** Fetch the device. `silent` keeps the current content up while the next
 *  arrives, for the once-a-second refresh during a live capture. */
async function load(hostId: number | null, silent: boolean) {
  if (hostId === null) {
    detail.value = null
    modbus.value = null
    return
  }
  const seq = ++requestSeq
  if (!silent) loading.value = true
  error.value = null
  try {
    const result = await getHostDetail(hostId)
    const activity = result.host.protocols.includes('modbus')
      ? await getModbusHostActivity(hostId)
      : null
    if (seq !== requestSeq) return
    detail.value = result
    modbus.value = activity
  } catch (e) {
    if (seq !== requestSeq) return
    detail.value = null
    modbus.value = null
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (seq === requestSeq) loading.value = false
  }
}

watch(
  () => topology.selectedNodeId,
  (hostId) => load(hostId, false),
  { immediate: true },
)

watch(
  () => appStore.liveTick,
  () => {
    if (topology.selectedNodeId !== null) void load(topology.selectedNodeId, true)
  },
)

async function onRoleChange(value: string) {
  if (!host.value) return
  const role = value === 'auto' ? null : (value as Role)
  try {
    await setRoleOverride(host.value.id, role)
  } catch (err) {
    // The session didn't record it - don't update the view as if it had.
    error.value = err instanceof Error ? err.message : String(err)
    return
  }
  host.value.role_override = role
  topology.refreshHost({ ...host.value })
}

async function onLevelChange(value: string) {
  if (!host.value) return
  const level = value === 'auto' ? null : Number(value)
  try {
    await setLevelOverride(host.value.id, level)
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
    return
  }
  host.value.level_override = level
  topology.refreshHost({ ...host.value })
}

// ── Greying out and hiding ──────────────────────────────────────────────

// The device as the canvas has it. After a change the canvas is told first,
// and the panel's own copy is a moment older until it has been fetched again.
const drawn = computed(() =>
  host.value ? (topology.hostsById.get(host.value.id) ?? host.value) : null,
)
/** What the user set on this device itself. */
const mark = computed(() => drawn.value?.mark ?? null)
/** How the device is drawn when that is not its own mark's doing: the files
 *  it is known from are greyed out or hidden, and it goes with them. */
const displayFromFiles = computed(() => {
  const display = drawn.value?.display ?? 'shown'
  return display !== 'shown' && display !== mark.value ? display : null
})

const marking = ref(false)
const markProblem = ref<string | null>(null)

async function setMark(next: Mark | null) {
  if (!host.value || marking.value) return
  const id = host.value.id
  marking.value = true
  markProblem.value = null
  try {
    await setHostMark([id], next)
    // A hidden device is off the canvas, so there is nothing left to have a
    // panel open on. The Highlights tab lists it, to bring back.
    if (next === 'hidden' && topology.selectedNodeId === id) close()
  } catch (e) {
    markProblem.value = humanizeError(e instanceof Error ? e.message : String(e))
  } finally {
    marking.value = false
  }
}

function registerRange(start: number, quantity: number): string {
  return quantity > 1 ? `${start}-${start + quantity - 1}` : String(start)
}

function openEdge(connectionId: number) {
  topology.selectEdge(connectionId)
}

function close() {
  topology.selectNode(null)
}
</script>

<template>
  <DetailPanel @close="close">
    <template #header>
      <div class="flex items-center gap-2.5">
        <span
          class="inline-block h-2.5 w-2.5 rounded-full"
          :style="{ backgroundColor: nodeColor }"
        />
        <h2 class="truncate font-mono text-sm font-semibold text-text-primary">
          {{ host ? hostLabel(host) : 'Device' }}
        </h2>
      </div>
    </template>

    <!-- What can be done with the device. It stays put while the rest
         scrolls, and its menu opens over the rest. -->
    <div v-if="detail && host && !loading && !error" class="border-b border-border px-4 py-2.5">
      <div class="flex flex-wrap items-center gap-1.5">
        <ChipButton
          :pressed="mark === 'dimmed'"
          :disabled="marking"
          :title="
            mark === 'dimmed'
              ? 'Greyed out. Click to show it as usual again.'
              : 'Grey this device out on the canvas'
          "
          @click="setMark(mark === 'dimmed' ? null : 'dimmed')"
        >
          <Icon name="dim" />
          Grey out
        </ChipButton>
        <ChipButton
          :pressed="mark === 'hidden'"
          :disabled="marking"
          :title="
            mark === 'hidden'
              ? 'Hidden. Click to show it on the canvas again.'
              : 'Take this device off the canvas. It is listed under Highlights, in the sidebar, to bring back.'
          "
          @click="setMark(mark === 'hidden' ? null : 'hidden')"
        >
          <Icon :name="mark === 'hidden' ? 'eyeOff' : 'eye'" />
          Hide
        </ChipButton>
        <HighlightMenu class="ml-auto" :target="{ hostId: host.id }" />
      </div>
      <p v-if="displayFromFiles" class="mt-2 text-xs leading-relaxed text-text-muted">
        {{ displayFromFiles === 'hidden' ? 'Hidden' : 'Greyed out' }} because the files it comes
        from are.
        <button
          class="text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
          @click="appStore.openSidebar('files')"
        >
          Show the files
        </button>
      </p>
      <p v-if="markProblem" role="alert" class="mt-2 text-xs leading-relaxed text-alert">
        {{ markProblem }}
      </p>
    </div>

    <div v-if="loading" class="flex flex-1 items-center justify-center text-sm text-text-muted">
      Loading…
    </div>

    <div
      v-else-if="error"
      class="flex flex-1 items-center justify-center px-6 text-center text-sm text-text-muted"
    >
      Couldn’t load this device: {{ error }}
    </div>

    <div v-else-if="detail && host" class="flex-1 overflow-y-auto">
      <PanelSection label="Classification">
        <div class="space-y-2 text-sm">
          <div class="flex items-center justify-between gap-2">
            <span class="text-text-secondary">Role</span>
            <SelectMenu
              :model-value="host.role_override ?? 'auto'"
              :options="roleOptions"
              @update:model-value="onRoleChange"
            />
          </div>
          <div class="flex items-center justify-between gap-2">
            <span class="text-text-secondary">Purdue level</span>
            <SelectMenu
              :model-value="host.level_override === null ? 'auto' : String(host.level_override)"
              :options="levelOptions"
              @update:model-value="onLevelChange"
            />
          </div>
          <p v-if="host.role_evidence" class="text-xs leading-relaxed text-text-muted">
            {{ host.role_evidence }}
          </p>
          <!-- Drawn as an outline on the canvas: say what that means here -->
          <p
            v-if="!host.observed && !host.is_external"
            class="flex items-start gap-2 text-xs leading-relaxed text-text-secondary"
          >
            <span
              class="mt-1 inline-block h-2 w-2 shrink-0 rounded-full border"
              :style="{ borderColor: nodeColor }"
            />
            <span>
              Known from {{ describedBy.join(' and ') || 'a scan' }} only. No capture has seen this
              device talk.
            </span>
          </p>
        </div>
      </PanelSection>

      <PanelSection label="Identity">
        <div class="space-y-1.5 text-sm">
          <DetailRow v-if="host.hostname" label="Name" mono>
            {{ host.hostname }}
          </DetailRow>
          <div v-if="network" class="flex items-start justify-between gap-3">
            <span class="shrink-0 text-text-secondary">Network</span>
            <span class="min-w-0 text-right text-text-primary">
              <template v-if="network.name">{{ network.name }} · </template>
              <span class="font-mono">{{ network.cidr }}</span>
            </span>
          </div>
          <div
            v-if="host.ip_address && host.addresses.length"
            class="flex items-start justify-between gap-3"
          >
            <span class="shrink-0 text-text-secondary">Also at</span>
            <span class="text-right font-mono text-xs leading-relaxed text-text-primary">
              <template v-for="address in host.addresses" :key="address">
                {{ address }}<br />
              </template>
            </span>
          </div>
          <DetailRow label="MAC" mono>
            {{ host.mac_address || '-' }}
          </DetailRow>
          <DetailRow label="Vendor">
            {{ host.vendor ?? '-' }}
          </DetailRow>
          <DetailRow v-if="host.link_protocols" label="Link-layer">
            seen in {{ host.link_protocols.toUpperCase().split(',').join(' · ') }}
          </DetailRow>
          <div v-if="host.protocols" class="flex items-start justify-between gap-3">
            <span class="text-text-secondary">Protocols</span>
            <span class="text-right font-mono text-xs leading-relaxed text-text-primary">
              {{ host.protocols.split(',').join(' · ') }}
            </span>
          </div>
          <DetailRow v-if="detail.vlans.length" label="VLAN" mono>
            {{ detail.vlans.join(', ') }}
          </DetailRow>
          <DetailRow label="First seen">
            {{ formatTime(host.first_seen) }}
          </DetailRow>
          <DetailRow label="Last seen">
            {{ formatTime(host.last_seen) }}
          </DetailRow>
          <DetailRow label="Traffic">
            <template v-if="host.observed || detail.total_packets > 0">
              {{ detail.total_packets.toLocaleString() }} packets ·
              {{ formatBytes(detail.total_bytes) }}
            </template>
            <template v-else>none seen</template>
          </DetailRow>
          <DetailRow v-if="detail.routes_through > 0" label="Routes">
            a hop on the way to {{ detail.routes_through }}
            {{ detail.routes_through === 1 ? 'device' : 'devices' }}
          </DetailRow>

          <!-- What scans worked out about the device as a whole. Guesses,
               said as such: the scanner's own accuracy beside each. -->
          <div
            v-if="scan.os.length"
            class="flex items-start justify-between gap-3"
            data-test="scan-os"
          >
            <span class="shrink-0 text-text-secondary">System</span>
            <span class="min-w-0 text-right text-text-primary">
              <span
                v-for="(guess, index) in scan.os"
                :key="guess.name"
                class="block"
                :class="index > 0 ? 'text-xs text-text-secondary' : ''"
                :title="`${guess.name}\n\naccording to ${guess.said}`"
              >
                {{ guess.name
                }}<span v-if="guess.accuracy !== null" class="text-text-muted">
                  · {{ guess.accuracy }}%</span
                >
              </span>
            </span>
          </div>
          <DetailRow v-if="scan.types.length" label="Device type">
            {{ scan.types.join(', ') }}
          </DetailRow>
          <div v-if="scan.uptime" class="flex items-start justify-between gap-3">
            <span class="shrink-0 text-text-secondary">Uptime</span>
            <span class="min-w-0 text-right text-text-primary">{{ scan.uptime }}</span>
          </div>
          <DetailRow v-if="scan.distance" label="Distance">
            {{ scan.distance }} from the scanner
          </DetailRow>
          <div
            v-for="visit in scan.scans"
            :key="visit.label"
            class="flex items-start justify-between gap-3"
            data-test="scan-visit"
          >
            <span class="shrink-0 text-text-secondary">Scanned</span>
            <span class="min-w-0 text-right text-text-primary" :title="visit.label">
              {{ formatTime(visit.from) }}
              <span class="block text-xs text-text-secondary">
                by {{ visit.tool
                }}<template v-if="visit.credentialed === true"
                  >, logged in<template v-if="visit.over">
                    over {{ visit.over }}</template
                  ></template
                ><template v-else-if="visit.credentialed === false">, without logging in</template>
              </span>
            </span>
          </div>
        </div>
      </PanelSection>

      <!-- What scans found: the ports that answer, what a vulnerability scan
           made of the device, and what scripts printed about it as a whole.
           Up here, before the evidence and the traffic, because for a
           device a scan described this is most of what is known. -->
      <OpenPorts
        v-if="detail.services.length"
        :key="`ports-${host.id}`"
        :services="detail.services"
      />

      <ScanFindings
        v-if="detail.findings.length"
        :key="`findings-${host.id}`"
        :findings="detail.findings"
      />

      <PanelSection v-if="detail.scripts.length" :label="`Host scripts (${detail.scripts.length})`">
        <div class="space-y-0.5">
          <ScriptRow v-for="script in detail.scripts" :key="script.id" :script="script" />
        </div>
      </PanelSection>

      <PanelSection v-if="detail.route.length" label="Route from the scanner">
        <ol class="space-y-0.5">
          <li v-for="hop in detail.route" :key="hop.ttl" class="flex items-baseline gap-2 text-xs">
            <span class="w-5 shrink-0 text-right tabular-nums text-text-muted">{{ hop.ttl }}</span>
            <button
              v-if="hop.host_id !== null && hop.host_id !== host.id"
              class="min-w-0 flex-1 truncate text-left font-mono text-text-primary transition-colors hover:text-accent"
              @click="openHost(hop.host_id)"
            >
              {{ hop.label }}
            </button>
            <span
              v-else-if="hop.host_id !== null"
              class="min-w-0 flex-1 truncate font-mono text-text-secondary"
            >
              {{ hop.label }} (this device)
            </span>
            <span v-else class="min-w-0 flex-1 text-text-muted">no answer</span>
            <span v-if="hop.rtt_ms !== null" class="shrink-0 tabular-nums text-text-muted">
              {{ hop.rtt_ms.toFixed(1) }} ms
            </span>
          </li>
        </ol>
      </PanelSection>

      <PanelSection v-if="detail.evidence.length" :label="`Evidence (${detail.evidence.length})`">
        <div class="space-y-1">
          <div v-for="e in detail.evidence" :key="e.id" class="flex items-baseline gap-2 text-xs">
            <span class="w-24 shrink-0 text-text-secondary">{{ e.kind }}</span>
            <span
              class="min-w-0 flex-1 truncate font-mono text-text-primary"
              :title="evidenceTitle(e)"
            >
              {{ e.value }}
            </span>
            <span class="shrink-0 tabular-nums text-text-muted">
              {{ e.source_protocol }} · {{ Math.round(e.confidence * 100) }}%<template
                v-if="e.count > 1"
              >
                · ×{{ e.count }}</template
              >
            </span>
          </div>
        </div>
      </PanelSection>

      <PanelSection
        v-if="detail.sightings.length > 1 || !host.observed"
        :label="`Seen by (${detail.sightings.length})`"
      >
        <div class="space-y-1">
          <div
            v-for="sighting in detail.sightings"
            :key="sighting.source_id"
            class="flex items-baseline justify-between gap-3 text-xs"
          >
            <span class="min-w-0 truncate font-mono text-text-primary" :title="sighting.label">
              {{ sighting.label }}
            </span>
            <span class="shrink-0 text-text-muted">
              {{
                sighting.tool === 'capture'
                  ? SIGHTING_KINDS[sighting.kind]
                  : `${sighting.tool} ${SIGHTING_KINDS[sighting.kind]}`
              }}
            </span>
          </div>
        </div>
      </PanelSection>

      <PanelSection v-if="speaksModbus && modbus" label="Modbus">
        <div v-if="modbus.unit_ids_served.length" class="mb-2 flex justify-between text-sm">
          <span class="text-text-secondary">Unit IDs served</span>
          <span class="font-mono text-text-primary">{{ modbus.unit_ids_served.join(', ') }}</span>
        </div>
        <div v-if="modbus.exceptions_returned > 0" class="mb-2 flex justify-between text-sm">
          <span class="text-text-secondary">Exceptions returned</span>
          <span class="text-warn">{{ modbus.exceptions_returned }}</span>
        </div>

        <template
          v-for="(stats, kind) in { Receives: modbus.as_server, Sends: modbus.as_client }"
          :key="kind"
        >
          <div v-if="stats.length" class="mt-2">
            <div class="mb-1 text-xs text-text-muted">
              {{ kind }}
            </div>
            <div class="space-y-0.5">
              <div
                v-for="fn in stats"
                :key="fn.function_code"
                class="flex items-center justify-between text-xs"
              >
                <span class="flex items-center gap-1.5 text-text-primary">
                  <WriteBadge v-if="fn.is_write" />
                  {{ fn.function_name }}
                </span>
                <span class="tabular-nums text-text-secondary">{{
                  fn.count.toLocaleString()
                }}</span>
              </div>
            </div>
          </div>
        </template>

        <template
          v-for="(regs, title) in {
            'Data points on this device': modbus.registers,
            'Data points it touches elsewhere': modbus.registers_remote,
          }"
          :key="title"
        >
          <div v-if="regs.length" class="mt-3">
            <div class="mb-1 text-xs text-text-muted">
              {{ title }}
            </div>
            <table class="w-full text-xs">
              <thead>
                <tr class="text-left text-text-muted">
                  <th class="pb-1 font-normal">Type</th>
                  <th class="pb-1 font-normal">Address</th>
                  <th class="pb-1 text-right font-normal">R</th>
                  <th class="pb-1 text-right font-normal">W</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(r, i) in regs.slice(0, 12)" :key="i" class="border-t border-border/40">
                  <td class="py-0.5 text-text-secondary">
                    {{ r.kind }}
                  </td>
                  <td class="py-0.5 font-mono text-text-primary">
                    {{ registerRange(r.start, r.quantity) }}
                  </td>
                  <td class="py-0.5 text-right tabular-nums text-text-secondary">
                    {{ r.reads }}
                  </td>
                  <td
                    class="py-0.5 text-right tabular-nums"
                    :class="r.writes > 0 ? 'font-medium text-alert' : 'text-text-secondary'"
                  >
                    {{ r.writes }}
                  </td>
                </tr>
              </tbody>
            </table>
            <p v-if="regs.length > 12" class="mt-1 text-xs text-text-muted">
              and {{ regs.length - 12 }} more
            </p>
          </div>
        </template>
      </PanelSection>

      <PanelSection :label="`Conversations (${detail.connections.length})`" :divider="false">
        <div class="space-y-0.5">
          <button
            v-for="conn in detail.connections"
            :key="conn.connection_id"
            class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm transition-colors hover:bg-bg-elevated"
            @click="openEdge(conn.connection_id)"
          >
            <span class="w-7 text-xs text-text-muted">
              <svg
                v-if="conn.direction === 'outbound'"
                viewBox="0 0 16 16"
                class="h-3 w-3"
                fill="none"
                stroke="currentColor"
                stroke-width="1.5"
              >
                <path
                  d="M3 8h10M9.5 4.5L13 8l-3.5 3.5"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
              <svg
                v-else
                viewBox="0 0 16 16"
                class="h-3 w-3"
                fill="none"
                stroke="currentColor"
                stroke-width="1.5"
              >
                <path
                  d="M13 8H3M6.5 4.5L3 8l3.5 3.5"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
            </span>
            <span class="flex-1 truncate font-mono text-text-primary">{{ conn.peer_ip }}</span>
            <span class="text-xs text-text-muted">{{
              conn.app_protocol ?? conn.protocol.toLowerCase()
            }}</span>
            <span class="text-xs tabular-nums text-text-secondary">{{
              conn.packet_count.toLocaleString()
            }}</span>
          </button>
        </div>
      </PanelSection>
    </div>
  </DetailPanel>
</template>
