<script setup lang="ts">
import { computed } from 'vue'
import { useTopologyStore } from '@/stores/topology'
import { effectiveRole, hostLabel, ROLE_LABELS, type Host } from '@/types/network'
import type { OutsideEdge } from '@/types/canvas'
import { compareAddresses } from '@/utils/search'
import { formatBytes } from '@/utils/format'
import DetailPanel from './ui/DetailPanel.vue'
import PanelSection from './ui/PanelSection.vue'
import DetailRow from './ui/DetailRow.vue'
import ChipButton from './ui/ChipButton.vue'
import Icon from './ui/Icon.vue'

const topology = useTopologyStore()

/** The device whose line was clicked, when the panel is about what that
 *  one carries; null when it is about everything outside. */
const through = computed(() => {
  const selected = topology.selectedOutside
  return typeof selected === 'number' ? (topology.hostsById.get(selected) ?? null) : null
})

/** The conversations the panel is about, as the filters leave them. */
const edges = computed<OutsideEdge[]>(() =>
  through.value === null
    ? topology.filteredOutsideEdges
    : (topology.outsideLinkByCarrier.get(through.value.id)?.edges ?? []),
)

function traffic(list: OutsideEdge[]) {
  let packets = 0
  let bytes = 0
  for (const edge of list) {
    packets += edge.connection.packet_count
    bytes += edge.connection.byte_count
  }
  return { packets, bytes }
}

const totals = computed(() => traffic(edges.value))

interface AddressRow {
  host: Host
  bytes: number
  /** The devices inside the site that talk to it, busiest first. */
  peers: Host[]
}

/** The outside addresses, busiest first. With no line picked, those that
 *  nothing in view talks to are listed too, at the end: they are part of
 *  what the node counts. */
const addresses = computed<AddressRow[]>(() => {
  const rows = new Map<number, AddressRow & { byPeer: Map<Host, number> }>()
  const rowOf = (host: Host) => {
    let row = rows.get(host.id)
    if (!row) {
      row = { host, bytes: 0, peers: [], byPeer: new Map() }
      rows.set(host.id, row)
    }
    return row
  }
  for (const edge of edges.value) {
    const row = rowOf(edge.outside)
    const peer = edge.inside.host
    row.bytes += edge.connection.byte_count
    row.byPeer.set(peer, (row.byPeer.get(peer) ?? 0) + edge.connection.byte_count)
  }
  if (through.value === null) for (const host of topology.outsideInView) rowOf(host)
  for (const row of rows.values()) {
    row.peers = [...row.byPeer].sort((a, b) => b[1] - a[1]).map(([peer]) => peer)
  }
  return [...rows.values()].sort(
    (a, b) =>
      b.bytes - a.bytes || compareAddresses(a.host.ip_address ?? '', b.host.ip_address ?? ''),
  )
})

// A busy capture can name thousands of outside addresses, and the list is
// redrawn every second while it runs: the busiest are the ones to read.
const MAX_ROWS = 200
const listed = computed(() => addresses.value.slice(0, MAX_ROWS))

/** The devices the lines to the Outside node start at, busiest first. */
const waysOut = computed(() =>
  topology.outsideLinks
    .map((link) => ({
      host: link.carrier.host,
      addresses: new Set(link.edges.map((edge) => edge.outside.id)).size,
      bytes: traffic(link.edges).bytes,
    }))
    .sort((a, b) => b.bytes - a.bytes),
)

/** Whether every line starts at the device that talks, because no address
 *  in view says which device it was reached through. That is why there are
 *  several lines, which is worth a word. */
const unrouted = computed(
  () =>
    topology.outsideLinks.length > 1 &&
    topology.filteredOutsideEdges.every((edge) => edge.outside.via === null),
)

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`
}

/** "with 10.0.1.5, 10.0.1.9 and 2 more": who inside talks to an address. */
function peersText(peers: Host[]): string {
  const named = peers.slice(0, 2).map(hostLabel).join(', ')
  const more = peers.length - 2
  return more > 0 ? `with ${named} and ${more} more` : `with ${named}`
}

function close() {
  topology.selectOutside(null)
}
</script>

<!-- Everything outside the site while it is drawn as one node: how much of
     it there is, which devices lead there, and the addresses themselves,
     each one click from its own panel. Opened from a line, it is about
     what that one device carries. -->
<template>
  <DetailPanel @close="close">
    <template #header>
      <div class="flex items-center gap-2.5">
        <Icon name="globe" size="md" class="text-text-secondary" />
        <h2 class="text-sm font-semibold text-text-primary">Outside</h2>
      </div>
    </template>

    <div class="border-b border-border px-4 py-2.5">
      <ChipButton
        title="Draw every outside address as a device of its own, in one bubble"
        @click="topology.setCollapseExternal(false)"
      >
        <Icon name="expand" />
        Show every address
      </ChipButton>
    </div>

    <div class="flex-1 overflow-y-auto">
      <PanelSection>
        <div class="space-y-1.5 text-sm">
          <DetailRow label="Addresses">
            {{ addresses.length.toLocaleString() }}
          </DetailRow>
          <DetailRow label="Conversations">
            {{ edges.length.toLocaleString() }}
          </DetailRow>
          <DetailRow label="Traffic">
            {{ totals.packets.toLocaleString() }} packets · {{ formatBytes(totals.bytes) }}
          </DetailRow>
        </div>
      </PanelSection>

      <PanelSection v-if="through" label="Through">
        <button
          class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm transition-colors hover:bg-bg-elevated"
          :title="`Open ${hostLabel(through)}`"
          @click="topology.selectNode(through.id)"
        >
          <span class="flex-1 truncate font-mono text-text-primary">{{ hostLabel(through) }}</span>
          <span class="text-xs text-text-muted">{{ ROLE_LABELS[effectiveRole(through)] }}</span>
        </button>
        <button
          class="mt-1.5 px-2 text-xs text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
          @click="topology.selectOutside('all')"
        >
          Show everything outside
        </button>
      </PanelSection>

      <PanelSection v-else-if="waysOut.length" :label="`Ways out (${waysOut.length})`">
        <div class="space-y-0.5">
          <button
            v-for="way in waysOut"
            :key="way.host.id"
            class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm transition-colors hover:bg-bg-elevated"
            :title="`Show what goes outside through ${hostLabel(way.host)}`"
            @click="topology.selectOutside(way.host.id)"
          >
            <span class="flex-1 truncate font-mono text-text-primary">{{
              hostLabel(way.host)
            }}</span>
            <span class="text-xs text-text-muted">{{
              plural(way.addresses, 'address', 'addresses')
            }}</span>
            <span class="w-16 text-right text-xs tabular-nums text-text-secondary">{{
              formatBytes(way.bytes)
            }}</span>
          </button>
        </div>
        <p v-if="unrouted" class="mt-2 text-xs leading-relaxed text-text-muted">
          The files do not say which device these addresses are reached through, so each device that
          talks to them has a line of its own.
        </p>
      </PanelSection>

      <PanelSection :label="`Addresses (${addresses.length.toLocaleString()})`" :divider="false">
        <div class="space-y-0.5">
          <button
            v-for="row in listed"
            :key="row.host.id"
            class="block w-full rounded-md px-2 py-1.5 text-left transition-colors hover:bg-bg-elevated"
            :title="`Open ${hostLabel(row.host)}`"
            @click="topology.openOutsideAddress(row.host.id)"
          >
            <span class="flex items-baseline gap-2 text-sm">
              <span class="min-w-0 flex-1 truncate font-mono text-text-primary">{{
                hostLabel(row.host)
              }}</span>
              <span class="shrink-0 text-xs tabular-nums text-text-secondary">{{
                row.peers.length ? formatBytes(row.bytes) : '-'
              }}</span>
            </span>
            <span
              v-if="(row.host.hostname && row.host.ip_address) || row.peers.length"
              class="mt-0.5 flex items-baseline gap-2 text-xs text-text-muted"
            >
              <span
                v-if="row.host.hostname && row.host.ip_address"
                class="min-w-0 shrink truncate text-text-secondary"
                >{{ row.host.hostname }}</span
              >
              <span v-if="row.peers.length" class="min-w-0 flex-1 truncate font-mono">{{
                peersText(row.peers)
              }}</span>
            </span>
          </button>
        </div>
        <p v-if="addresses.length === 0" class="text-xs leading-relaxed text-text-muted">
          {{
            through
              ? 'Nothing in view goes outside through this device.'
              : 'No outside address is in view.'
          }}
        </p>
        <p v-if="addresses.length > listed.length" class="mt-2 text-xs text-text-muted">
          and {{ (addresses.length - listed.length).toLocaleString() }} more with less traffic
        </p>
      </PanelSection>
    </div>
  </DetailPanel>
</template>
