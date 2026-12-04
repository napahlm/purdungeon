import { ref, computed, shallowRef } from 'vue'
import { defineStore } from 'pinia'
import type {
  Host,
  Connection,
  Finding,
  NetworkInfo,
  Question,
  RouteLink,
  ViewMode,
} from '@/types/network'
import { effectiveRole, hostLabel, ROLE_LABELS } from '@/types/network'
import type { CanvasNode, CanvasEdge, CanvasLink, CanvasRoute, BandLayout } from '@/types/canvas'
import { protoFamily, PROTO_COLORS, type ProtoFamily } from '@/canvas/palette'
import { groupingFor, type Grouping } from '@/canvas/views'
import { UI } from '@/ui/tokens'
import { parseCidr, ipInCidr, compareAddresses, TRANSPORT_TOKENS } from '@/utils/search'
import { shortAddress } from '@/utils/format'
import { useTauri } from '@/composables/useTauri'
import { useTimelineStore } from './timeline'

const BAND_HEIGHT = 200
/** How close to its band's edge a node may sit. */
const BAND_PAD = 28
const NODE_SPACING = 120
const BARYCENTER_SWEEPS = 4

/** A node's saved spot: host id, x, y. */
type SavedPosition = [number, number, number]

function nodeShape(host: Host): CanvasNode['shape'] {
  const role = effectiveRole(host)
  if (role === 'plc' || role === 'field-device') return 'square'
  if (role === 'network-gear') return 'diamond'
  return 'circle'
}

/** A device no capture has seen talking is drawn as an outline. An external
 *  host keeps its own dashed outline either way. */
function nodeHollow(host: Host): boolean {
  return !host.observed && !host.is_external
}

const MAX_SUBLABEL = 18

/** The second label line: the device's name when the first line is its
 *  address, otherwise its role; nothing for a nameless device of unknown role. */
function nodeSublabel(host: Host): string | null {
  if (host.ip_address && host.hostname) {
    const name = host.hostname
    return name.length > MAX_SUBLABEL ? `${name.slice(0, MAX_SUBLABEL - 1)}…` : name
  }
  const role = effectiveRole(host)
  if (role === 'unknown') return null
  return role === 'engineering-workstation' ? 'Eng. workstation' : ROLE_LABELS[role]
}

/** Link thickness from the pair's total bytes: floored so a thin link stays
 *  visible, capped so a busy one can't bully its neighbours. */
function linkWidth(totalBytes: number): number {
  const base = Math.log2(totalBytes / 512 + 2)
  return Math.max(1.5, Math.min(base, 8))
}

export function pairKey(a: number, b: number): string {
  return a < b ? `${a}-${b}` : `${b}-${a}`
}

function addAdjacency(adjacency: Map<number, number[]>, a: number, b: number): void {
  const list = adjacency.get(a)
  if (list) list.push(b)
  else adjacency.set(a, [b])
}

/** Collapse every conversation between a host pair into one straight link. */
function buildLinks(edgeList: CanvasEdge[]): CanvasLink[] {
  const groups = new Map<string, CanvasEdge[]>()
  for (const e of edgeList) {
    const key = pairKey(e.source.host.id, e.target.host.id)
    const arr = groups.get(key)
    if (arr) arr.push(e)
    else groups.set(key, [e])
  }

  const links: CanvasLink[] = []
  for (const [key, edges] of groups) {
    const bytesByFamily = new Map<ProtoFamily, number>()
    let totalBytes = 0
    let crossZone = false
    for (const e of edges) {
      totalBytes += e.connection.byte_count
      bytesByFamily.set(e.family, (bytesByFamily.get(e.family) ?? 0) + e.connection.byte_count)
      if (e.crossZone) crossZone = true
    }
    // Dominant protocol family by volume drives the link colour, unless the
    // pair crosses a zone - a security signal that always wins.
    let dominantFamily = edges[0].family
    let max = -1
    for (const [family, bytes] of bytesByFamily) {
      if (bytes > max) {
        max = bytes
        dominantFamily = family
      }
    }
    links.push({
      key,
      source: edges[0].source,
      target: edges[0].target,
      edges,
      crossZone,
      dominantFamily,
      conversationCount: edges.length,
      color: crossZone ? UI.alert : PROTO_COLORS[dominantFamily],
      width: linkWidth(totalBytes),
    })
  }
  return links
}

/** The bands the nodes occupy, as the view orders them, stacked top to bottom. */
function stackBands(nodes: CanvasNode[], view: Grouping): BandLayout[] {
  const occupied = new Set(nodes.map((n) => n.bandKey))
  return view.bands(occupied).map((band, index) => ({
    ...band,
    y: index * BAND_HEIGHT,
    height: BAND_HEIGHT,
    index,
  }))
}

/**
 * Static banded layout. Hosts sit in the horizontal bands the view groups
 * them into: networks in address order, or Purdue levels with the process at
 * the bottom and enterprise at the top. Within a band, a few barycenter
 * sweeps pull connected nodes toward their peers in other bands, then nodes
 * are spaced evenly - deterministic and overlap-free.
 */
function layoutBands(
  nodes: CanvasNode[],
  adjacency: Map<number, number[]>,
  view: Grouping,
): BandLayout[] {
  const byBand = new Map<string, CanvasNode[]>()
  for (const node of nodes) {
    let arr = byBand.get(node.bandKey)
    if (!arr) {
      arr = []
      byBand.set(node.bandKey, arr)
    }
    arr.push(node)
  }

  const layouts = stackBands(nodes, view)

  const nodeById = new Map<number, CanvasNode>()
  for (const node of nodes) nodeById.set(node.host.id, node)

  // Initial order: by IP, spaced around x = 0
  for (const layout of layouts) {
    const band = byBand.get(layout.key)!
    band.sort((a, b) => compareAddresses(a.host.ip_address ?? '', b.host.ip_address ?? ''))
    respace(band, layout)
  }

  // Barycenter sweeps: pull nodes under their neighbors, keep even spacing
  for (let sweep = 0; sweep < BARYCENTER_SWEEPS; sweep++) {
    for (const layout of layouts) {
      const band = byBand.get(layout.key)!
      const desired = new Map<number, number>()
      for (const node of band) {
        const peers = adjacency.get(node.host.id) ?? []
        const xs = peers
          .map((id) => nodeById.get(id))
          .filter((n): n is CanvasNode => !!n && n.bandKey !== node.bandKey)
          .map((n) => n.x)
        desired.set(
          node.host.id,
          xs.length > 0 ? xs.reduce((a, b) => a + b, 0) / xs.length : node.x,
        )
      }
      band.sort((a, b) => desired.get(a.host.id)! - desired.get(b.host.id)!)
      respace(band, layout)
    }
  }

  return layouts
}

/** Drop each node onto its band's centre line, keeping its x. */
function centreInBands(nodes: CanvasNode[], layouts: BandLayout[]): void {
  const byKey = new Map(layouts.map((l) => [l.key, l]))
  for (const node of nodes) {
    const layout = byKey.get(node.bandKey)
    if (layout) node.y = layout.y + layout.height / 2
  }
}

/**
 * Move laid-out nodes to the spots the user arranged in this view; a node
 * without one keeps its computed spot. A saved height only counts inside the
 * node's band: bands restack when a network or level appears, and a height
 * saved before that would strand the node in a neighbouring band.
 */
function applySavedPositions(
  nodes: CanvasNode[],
  positions: SavedPosition[],
  layouts: BandLayout[],
): void {
  const saved = new Map(positions.map(([id, x, y]) => [id, { x, y }]))
  const byKey = new Map(layouts.map((l) => [l.key, l]))
  for (const node of nodes) {
    const spot = saved.get(node.host.id)
    if (!spot) continue
    node.x = spot.x
    const band = byKey.get(node.bandKey)
    if (band && spot.y >= band.y + BAND_PAD && spot.y <= band.y + band.height - BAND_PAD) {
      node.y = spot.y
    }
  }
}

/**
 * Identifies a finding by what it is about rather than by its row id or its
 * text: the analysis rewrites the findings table on every run during a live
 * capture, so ids churn, and titles and details quote packet, request, port
 * and peer counts that grow while the finding itself stays the same. The
 * kind and the hosts it names are unique per finding; host order is kept
 * because write and scan findings are directional.
 */
export function findingKey(finding: Finding): string {
  return `${finding.kind}|${finding.host_ids.join(',')}`
}

/**
 * Nudge `node` right along its band until it is clear of the `others`
 * sharing that band, so it never lands on top of one and hides it.
 */
function clearInBand(node: CanvasNode, others: Iterable<CanvasNode>): void {
  const taken: number[] = []
  for (const other of others) {
    if (other !== node && other.bandKey === node.bandKey) taken.push(other.x)
  }
  while (taken.some((t) => Math.abs(t - node.x) < NODE_SPACING * 0.75)) node.x += NODE_SPACING
}

/**
 * Where a node that just appeared goes: under the neighbours it talks to
 * in other bands if any are placed, else to the right of its band, nudged
 * right until it is clear of the nodes already there. Nothing else moves.
 */
function placeNewNode(
  node: CanvasNode,
  placed: CanvasNode[],
  peers: CanvasNode[],
  band: BandLayout,
): void {
  const inBand = placed.filter((n) => n.bandKey === node.bandKey)
  const elsewhere = peers.filter((p) => p.bandKey !== node.bandKey)
  if (elsewhere.length > 0) {
    node.x = elsewhere.reduce((sum, p) => sum + p.x, 0) / elsewhere.length
  } else if (inBand.length > 0) {
    node.x = Math.max(...inBand.map((n) => n.x)) + NODE_SPACING
  } else {
    node.x = 0
  }
  clearInBand(node, inBand)
  node.y = band.y + band.height / 2
}

function respace(band: CanvasNode[], layout: BandLayout): void {
  const n = band.length
  for (let i = 0; i < n; i++) {
    band[i].x = (i - (n - 1) / 2) * NODE_SPACING
    band[i].y = layout.y + layout.height / 2
  }
}

/** Kinds of finding that are about the Purdue mapping rather than the network. */
const LEVEL_FINDING_KINDS = new Set(['cross-zone'])

export const useTopologyStore = defineStore('topology', () => {
  const { getNodePositions } = useTauri()

  // Which grouping the canvas shows the session through. The network view
  // comes first: what is there, before how it maps onto the Purdue model.
  const viewMode = ref<ViewMode>('network')
  // The session's networks, for the names the network view puts on its bands.
  const networks = shallowRef<NetworkInfo[]>([])
  const grouping = computed(() => groupingFor(viewMode.value, networks.value))

  const nodes = shallowRef<CanvasNode[]>([])
  const edges = shallowRef<CanvasEdge[]>([])
  const bands = shallowRef<BandLayout[]>([])
  // Canvas nodes by host id, so per-pointermove work (drag) is O(1), not a
  // scan of every node.
  const nodesByHostId = shallowRef(new Map<number, CanvasNode>())
  // Every host and connection from the capture, including broadcast/multicast
  // pseudo-hosts and self-loops that never become canvas nodes or edges. The
  // detail panels resolve from these so a selection is never a dead end.
  const hostsById = shallowRef(new Map<number, Host>())
  const connectionsById = shallowRef(new Map<number, Connection>())
  const layoutVersion = ref(0)
  const selectedNodeId = ref<number | null>(null)
  const selectedEdgeId = ref<number | null>(null)
  const selectedLinkKey = ref<string | null>(null)
  const searchQuery = ref('')

  // Filters: empty sets mean "show everything"
  const hiddenFamilies = ref(new Set<ProtoFamily>())
  const hiddenBands = ref(new Set<string>())
  const crossZoneOnly = ref(false)

  // Routes scans traced, as links between neighbouring devices. Topology,
  // not traffic: drawn in a style of their own and toggled on their own.
  const routeLinks = shallowRef<RouteLink[]>([])
  const showRoutes = ref(true)

  // The choices the files left open, each with its default already in force.
  const questions = ref<Question[]>([])
  const openQuestions = computed(() => questions.value.filter((q) => q.answer === null))

  // Findings and the highlight they drive on the canvas
  const findings = ref<Finding[]>([])
  // Findings that only mean something once devices are mapped to Purdue
  // levels. The network view shows what is there and leaves the mapping out,
  // so these wait for the Purdue view.
  const shownFindings = computed(() =>
    viewMode.value === 'purdue'
      ? findings.value
      : findings.value.filter((finding) => !LEVEL_FINDING_KINDS.has(finding.kind)),
  )
  const levelFindingCount = computed(() => findings.value.length - shownFindings.value.length)
  const activeFindingKey = ref<string | null>(null)

  const activeFinding = computed(
    () => findings.value.find((f) => findingKey(f) === activeFindingKey.value) ?? null,
  )

  function toggleFinding(finding: Finding) {
    const key = findingKey(finding)
    if (activeFindingKey.value === key) {
      activeFindingKey.value = null
      return
    }
    activeFindingKey.value = key
    // A finding about exactly one conversation opens its detail directly; one
    // about several conversations between the same pair opens their link list.
    if (finding.connection_ids.length === 1) {
      selectEdge(finding.connection_ids[0])
    } else if (finding.connection_ids.length > 1) {
      const key = sharedLinkKey(finding.connection_ids)
      if (key) selectLink(key)
    } else if (finding.host_ids.length === 1) {
      selectNode(finding.host_ids[0])
    }
  }

  /** The link key shared by these conversations, or null if they span more
   *  than one host pair (or no link is currently visible for them). */
  function sharedLinkKey(connectionIds: number[]): string | null {
    let key: string | null = null
    for (const id of connectionIds) {
      const c = connectionsById.value.get(id)
      if (!c) return null
      const k = pairKey(c.src_host_id, c.dst_host_id)
      if (key === null) key = k
      else if (key !== k) return null
    }
    return key && links.value.some((l) => l.key === key) ? key : null
  }

  const timelineStore = useTimelineStore()

  const visibleNodes = computed(() => {
    if (hiddenBands.value.size === 0) return nodes.value
    return nodes.value.filter((n) => !hiddenBands.value.has(n.bandKey))
  })

  const filteredEdges = computed(() => {
    let result = edges.value
    if (hiddenBands.value.size > 0) {
      result = result.filter(
        (e) => !hiddenBands.value.has(e.source.bandKey) && !hiddenBands.value.has(e.target.bandKey),
      )
    }
    if (hiddenFamilies.value.size > 0) {
      result = result.filter((e) => !hiddenFamilies.value.has(e.family))
    }
    if (crossZoneOnly.value) {
      result = result.filter((e) => e.crossZone)
    }
    if (timelineStore.filtering) {
      const { start, end } = timelineStore.filterRange
      result = result.filter(
        (e) => e.connection.last_seen >= start && e.connection.first_seen <= end,
      )
    }
    return result
  })

  /** Hosts that take part in any conversation at all, whatever is filtered. */
  const hostsWithTraffic = computed(() => {
    const ids = new Set<number>()
    for (const edge of edges.value) {
      ids.add(edge.source.host.id)
      ids.add(edge.target.host.id)
    }
    return ids
  })

  const filteredNodes = computed(() => {
    // A family filter removes edges, so without this a node whose every edge
    // is hidden would float unconnected - hide it along with its traffic.
    if (!timelineStore.filtering && !crossZoneOnly.value && hiddenFamilies.value.size === 0) {
      return visibleNodes.value
    }
    const activeHostIds = new Set<number>()
    for (const edge of filteredEdges.value) {
      activeHostIds.add(edge.source.host.id)
      activeHostIds.add(edge.target.host.id)
    }
    // Hiding a protocol family hides its traffic, not the devices that never
    // had any (a scanned-only device, one heard only in ARP). A time window
    // or the cross-zone view is about what was active, so there they go.
    const keepIdle = !timelineStore.filtering && !crossZoneOnly.value
    return visibleNodes.value.filter(
      (n) => activeHostIds.has(n.host.id) || (keepIdle && !hostsWithTraffic.value.has(n.host.id)),
    )
  })

  /** Traced routes between devices that are both in view. */
  const routes = computed<CanvasRoute[]>(() => {
    if (!showRoutes.value || routeLinks.value.length === 0) return []
    const visible = new Set(filteredNodes.value.map((n) => n.host.id))
    const byPair = new Map<string, CanvasRoute>()
    for (const link of routeLinks.value) {
      const source = nodesByHostId.value.get(link.from_host_id)
      const target = nodesByHostId.value.get(link.to_host_id)
      if (!source || !target || source === target) continue
      if (!visible.has(source.host.id) || !visible.has(target.host.id)) continue
      const key = pairKey(source.host.id, target.host.id)
      const known = byPair.get(key)
      if (known) {
        // The same pair traversed both ways (two vantage points) is one line.
        known.routes += link.routes
        known.silentHops = Math.max(known.silentHops, link.silent_hops)
      } else {
        byPair.set(key, {
          key,
          source,
          target,
          routes: link.routes,
          silentHops: link.silent_hops,
        })
      }
    }
    return [...byPair.values()]
  })

  /** Routes touching each host, so a drag only updates that node's routes. */
  const routesByHostId = computed(() => {
    const byHost = new Map<number, CanvasRoute[]>()
    for (const route of routes.value) {
      for (const id of [route.source.host.id, route.target.host.id]) {
        const list = byHost.get(id)
        if (list) list.push(route)
        else byHost.set(id, [route])
      }
    }
    return byHost
  })

  /** One straight link per host pair, derived from the visible conversations. */
  const links = computed<CanvasLink[]>(() => buildLinks(filteredEdges.value))

  /** Links touching each host, so a drag only updates the dragged node's links. */
  const linksByHostId = computed(() => {
    const byHost = new Map<number, CanvasLink[]>()
    for (const link of links.value) {
      for (const id of [link.source.host.id, link.target.host.id]) {
        const list = byHost.get(id)
        if (list) list.push(link)
        else byHost.set(id, [link])
      }
    }
    return byHost
  })

  const selectedLink = computed(
    () => links.value.find((l) => l.key === selectedLinkKey.value) ?? null,
  )

  /** Protocol families present in the capture, for the filter bar. */
  const presentFamilies = computed<ProtoFamily[]>(() => {
    const found = new Set<ProtoFamily>()
    for (const e of edges.value) found.add(e.family)
    return (['modbus', 'ot', 'it', 'other'] as ProtoFamily[]).filter((f) => found.has(f))
  })

  const crossZoneCount = computed(() => edges.value.filter((e) => e.crossZone).length)

  /**
   * Search understands more than substrings: a CIDR like `10.0.0.0/25` matches
   * hosts by subnet, a transport token (`tcp`/`udp`/`icmp`) or a protocol name
   * (`modbus`, `s7comm`, …) highlights that traffic and its endpoints, and
   * anything else falls back to matching host IP/name/MAC/role/vendor/protocols.
   */
  const searchMatch = computed<{ nodeIds: Set<number>; linkKeys: Set<string> }>(() => {
    const raw = searchQuery.value.trim()
    const q = raw.toLowerCase()
    const nodeIds = new Set<number>()
    const linkKeys = new Set<string>()
    if (!q) return { nodeIds, linkKeys }

    const cidr = parseCidr(raw)
    const transport = TRANSPORT_TOKENS.has(q) ? q.toUpperCase() : null

    // Host matches (skipped for a pure transport query, which is about traffic)
    for (const node of nodes.value) {
      const h = node.host
      let hit = false
      if (cidr) {
        hit =
          (h.ip_address !== null && ipInCidr(h.ip_address, cidr)) ||
          h.addresses.some((a) => ipInCidr(a, cidr))
      } else if (!transport) {
        hit =
          (h.ip_address ?? '').toLowerCase().includes(q) ||
          (h.hostname ?? '').toLowerCase().includes(q) ||
          h.mac_address.toLowerCase().includes(q) ||
          effectiveRole(h).toLowerCase().includes(q) ||
          (h.vendor ?? '').toLowerCase().includes(q) ||
          h.protocols.toLowerCase().includes(q) ||
          h.services.toLowerCase().includes(q) ||
          h.addresses.some((a) => a.toLowerCase().includes(q))
      }
      if (hit) nodeIds.add(h.id)
    }

    // Protocol / transport matches highlight the link and both its endpoints
    if (!cidr) {
      for (const link of links.value) {
        const hit = link.edges.some((e) =>
          transport
            ? e.connection.protocol.toUpperCase() === transport
            : e.family === q ||
              e.connection.app_protocol?.toLowerCase() === q ||
              e.connection.protocol.toLowerCase() === q,
        )
        if (hit) {
          linkKeys.add(link.key)
          nodeIds.add(link.source.host.id)
          nodeIds.add(link.target.host.id)
        }
      }
    }

    // For host-oriented searches, also light up links fully inside the match.
    if (linkKeys.size === 0) {
      for (const link of links.value) {
        if (nodeIds.has(link.source.host.id) && nodeIds.has(link.target.host.id)) {
          linkKeys.add(link.key)
        }
      }
    }

    return { nodeIds, linkKeys }
  })

  const matchedNodeIds = computed(() => searchMatch.value.nodeIds)
  const matchedLinkKeys = computed(() => searchMatch.value.linkKeys)

  /** Take a snapshot of the session and lay it out from scratch. `positions`
   *  are the ones saved for the active view. */
  function buildGraph(
    hosts: Host[],
    connections: Connection[],
    known: NetworkInfo[],
    positions: SavedPosition[] = [],
    traced: RouteLink[] = [],
  ) {
    routeLinks.value = traced
    networks.value = known
    hostsById.value = new Map(hosts.map((h) => [h.id, h]))
    connectionsById.value = new Map(connections.map((c) => [c.id, c]))
    layoutGraph(positions)
  }

  /**
   * Group, colour and lay out the session the store holds for the active
   * view, then re-fit the canvas. Everything it needs is already here, so a
   * view switch rebuilds the graph without importing anything again.
   */
  function layoutGraph(positions: SavedPosition[]) {
    const view = grouping.value
    const nodeMap = new Map<number, CanvasNode>()
    const built: CanvasNode[] = []

    for (const host of hostsById.value.values()) {
      const bandKey = view.bandKey(host)
      if (!bandKey) continue // broadcast/multicast pseudo-hosts stay out of the view
      const node: CanvasNode = {
        host,
        x: 0,
        y: 0,
        bandKey,
        color: view.nodeColor(host),
        label: host.ip_address ? shortAddress(host.ip_address) : hostLabel(host),
        sublabel: nodeSublabel(host),
        shape: nodeShape(host),
        dashed: host.is_external,
        hollow: nodeHollow(host),
      }
      nodeMap.set(host.id, node)
      built.push(node)
    }

    const adjacency = new Map<number, number[]>()
    const builtEdges: CanvasEdge[] = []
    for (const conn of connectionsById.value.values()) {
      const source = nodeMap.get(conn.src_host_id)
      const target = nodeMap.get(conn.dst_host_id)
      if (!source || !target || source === target) continue

      const family = protoFamily(conn.app_protocol)
      const crossZone = view.crossZone(source.host, target.host)
      builtEdges.push({
        connection: conn,
        source,
        target,
        color: crossZone ? UI.alert : PROTO_COLORS[family],
        family,
        crossZone,
      })
      addAdjacency(adjacency, conn.src_host_id, conn.dst_host_id)
      addAdjacency(adjacency, conn.dst_host_id, conn.src_host_id)
    }

    // Routes pull devices together the way conversations do: a router sits
    // above what is reached through it even when nothing was seen talking.
    for (const link of routeLinks.value) {
      if (nodeMap.has(link.from_host_id) && nodeMap.has(link.to_host_id)) {
        addAdjacency(adjacency, link.from_host_id, link.to_host_id)
        addAdjacency(adjacency, link.to_host_id, link.from_host_id)
      }
    }

    const layouts = layoutBands(built, adjacency, view)
    applySavedPositions(built, positions, layouts)
    bands.value = layouts
    nodes.value = built
    nodesByHostId.value = nodeMap
    edges.value = builtEdges
    layoutVersion.value++
  }

  /**
   * Restack the bands for where the nodes now sit. When a band appeared or
   * emptied, every node drops onto its band's new centre line, keeping its
   * x; otherwise only `moved`, the nodes that changed band, do. Labels are
   * refreshed either way: a network can be given a name at any time.
   */
  function restack(all: CanvasNode[], moved: CanvasNode[]) {
    const next = stackBands(all, grouping.value)
    const sameStack =
      next.length === bands.value.length && next.every((b, i) => b.key === bands.value[i].key)
    bands.value = next
    centreInBands(sameStack ? moved : all, next)
  }

  /**
   * Fold a newer snapshot of the session into the graph in place: live
   * traffic has added hosts and conversations, or changed what is known
   * about the existing ones. Nodes keep their objects (so the canvas keeps
   * their groups and the user keeps pan, zoom and positions), edges keep
   * theirs (so link widths follow the byte counts), new nodes are placed
   * beside what is already there, and bands only restack when one appears
   * or empties. `layoutVersion` is untouched: nothing re-fits.
   */
  function mergeGraph(hosts: Host[], connections: Connection[], known: NetworkInfo[]) {
    networks.value = known
    hostsById.value = new Map(hosts.map((h) => [h.id, h]))
    connectionsById.value = new Map(connections.map((c) => [c.id, c]))

    const view = grouping.value
    const previous = nodesByHostId.value
    const nodeMap = new Map<number, CanvasNode>()
    const kept: CanvasNode[] = []
    const added: CanvasNode[] = []
    const moved: CanvasNode[] = []
    for (const host of hosts) {
      const bandKey = view.bandKey(host)
      if (!bandKey) continue
      const node = previous.get(host.id)
      if (node) {
        node.host = host
        node.color = view.nodeColor(host)
        node.label = host.ip_address ? shortAddress(host.ip_address) : hostLabel(host)
        node.sublabel = nodeSublabel(host)
        node.shape = nodeShape(host)
        node.dashed = host.is_external
        node.hollow = nodeHollow(host)
        if (node.bandKey !== bandKey) {
          node.bandKey = bandKey
          moved.push(node)
        }
        nodeMap.set(host.id, node)
        kept.push(node)
      } else {
        const fresh: CanvasNode = {
          host,
          x: 0,
          y: 0,
          bandKey,
          color: view.nodeColor(host),
          label: host.ip_address ? shortAddress(host.ip_address) : hostLabel(host),
          sublabel: nodeSublabel(host),
          shape: nodeShape(host),
          dashed: host.is_external,
          hollow: nodeHollow(host),
        }
        nodeMap.set(host.id, fresh)
        added.push(fresh)
      }
    }

    const previousEdges = new Map(edges.value.map((e) => [e.connection.id, e]))
    const nextEdges: CanvasEdge[] = []
    const adjacency = new Map<number, number[]>()
    for (const conn of connections) {
      const source = nodeMap.get(conn.src_host_id)
      const target = nodeMap.get(conn.dst_host_id)
      if (!source || !target || source === target) continue
      const family = protoFamily(conn.app_protocol)
      const crossZone = view.crossZone(source.host, target.host)
      const color = crossZone ? UI.alert : PROTO_COLORS[family]
      const edge = previousEdges.get(conn.id)
      if (edge) {
        edge.connection = conn
        edge.source = source
        edge.target = target
        edge.family = family
        edge.crossZone = crossZone
        edge.color = color
        nextEdges.push(edge)
      } else {
        nextEdges.push({ connection: conn, source, target, color, family, crossZone })
      }
      addAdjacency(adjacency, conn.src_host_id, conn.dst_host_id)
      addAdjacency(adjacency, conn.dst_host_id, conn.src_host_id)
    }

    const all = [...kept, ...added]
    restack(all, moved)

    // A node that changed band (reclassified, or found to sit in another
    // network) keeps its x in its new band, nudged clear of the nodes already
    // there (a new PLC must not land on an existing one), in address order so
    // the same traffic lands the same way.
    const byAddress = (a: CanvasNode, b: CanvasNode) =>
      compareAddresses(a.host.ip_address ?? '', b.host.ip_address ?? '')
    moved.sort(byAddress)
    const movedSet = new Set(moved)
    const placed = kept.filter((n) => !movedSet.has(n))
    for (const node of moved) {
      clearInBand(node, placed)
      placed.push(node)
    }

    // New nodes are placed one at a time, each beside what is placed so far.
    added.sort(byAddress)
    const byKey = new Map(bands.value.map((b) => [b.key, b]))
    for (const node of added) {
      const band = byKey.get(node.bandKey)
      if (!band) continue
      const peers = (adjacency.get(node.host.id) ?? [])
        .map((id) => nodeMap.get(id))
        .filter((n): n is CanvasNode => !!n && placed.includes(n))
      placeNewNode(node, placed, peers, band)
      placed.push(node)
    }

    nodes.value = all
    nodesByHostId.value = nodeMap
    edges.value = nextEdges
  }

  /**
   * Re-derive band, color, and shape after a role/level override - without
   * disturbing the layout the user has arranged. Only the changed node moves
   * (to its new band); everyone keeps their horizontal position, and the view
   * is not re-fit. Bands are restacked vertically only when the override adds
   * or empties one. In the network view an override moves nothing: a device's
   * band is its network.
   */
  function refreshHost(updated: Host) {
    const view = grouping.value
    // Replace the map so computeds reading hostsById (the detail panels)
    // notice the change - an in-place .set on a shallowRef is invisible.
    const nextHosts = new Map(hostsById.value)
    nextHosts.set(updated.id, updated)
    hostsById.value = nextHosts
    const node = nodesByHostId.value.get(updated.id)
    if (!node) return
    node.host = updated
    node.color = view.nodeColor(updated)
    node.shape = nodeShape(updated)
    node.hollow = nodeHollow(updated)
    node.sublabel = nodeSublabel(updated)

    const newBand = view.bandKey(updated)
    if (newBand && newBand !== node.bandKey) {
      node.bandKey = newBand
      restack(nodes.value, [node])
      clearInBand(node, nodes.value)
    }

    for (const e of edges.value) {
      if (e.source.host.id === updated.id || e.target.host.id === updated.id) {
        e.crossZone = view.crossZone(e.source.host, e.target.host)
        e.color = e.crossZone ? UI.alert : PROTO_COLORS[e.family]
      }
    }
    // Re-emit so the derived links (and their colours) refresh and the canvas
    // re-renders in place - no relayout, no re-fit.
    nodes.value = [...nodes.value]
    edges.value = [...edges.value]
  }

  /** Drag: free horizontally, clamped to the node's band vertically. */
  function moveNode(hostId: number, x: number, y: number) {
    const node = nodesByHostId.value.get(hostId)
    if (!node) return
    const band = bands.value.find((b) => b.key === node.bandKey)
    node.x = x
    if (band) {
      node.y = Math.max(band.y + BAND_PAD, Math.min(band.y + band.height - BAND_PAD, y))
    } else {
      node.y = y
    }
  }

  /** The colour a device is drawn in under the active view. */
  function hostColor(host: Host): string {
    return grouping.value.nodeColor(host)
  }

  // Counts the view switches asked for, so a slow answer to an earlier one
  // cannot land on top of a later one.
  let viewRequest = 0

  /**
   * Show the session through another view: the same devices, regrouped and
   * laid out again, at the spots the user arranged in that view. Hidden bands
   * and the cross-zone filter name things of the view being left, so they
   * are cleared. Asking for the active view only cancels a pending switch.
   */
  async function setViewMode(mode: ViewMode) {
    const request = ++viewRequest
    if (mode === viewMode.value) return
    // Saved positions are a convenience: without them the view still opens,
    // in its computed arrangement.
    const positions = await getNodePositions(mode).catch((e: unknown): SavedPosition[] => {
      console.warn('failed to load node positions', e)
      return []
    })
    if (request !== viewRequest) return
    viewMode.value = mode
    hiddenBands.value = new Set()
    crossZoneOnly.value = false
    layoutGraph(positions)
  }

  function toggleFamily(family: ProtoFamily) {
    const s = new Set(hiddenFamilies.value)
    if (s.has(family)) s.delete(family)
    else s.add(family)
    hiddenFamilies.value = s
  }

  function toggleBand(key: string) {
    const s = new Set(hiddenBands.value)
    if (s.has(key)) s.delete(key)
    else s.add(key)
    hiddenBands.value = s
  }

  function selectNode(hostId: number | null) {
    selectedNodeId.value = hostId
    if (hostId !== null) {
      selectedEdgeId.value = null
      selectedLinkKey.value = null
    }
  }

  /** Select a single conversation. The parent link stays selected so closing
   *  the conversation panel returns to its list. */
  function selectEdge(edgeId: number | null) {
    selectedEdgeId.value = edgeId
    if (edgeId !== null) selectedNodeId.value = null
  }

  function selectLink(key: string | null) {
    selectedLinkKey.value = key
    if (key !== null) {
      selectedNodeId.value = null
      selectedEdgeId.value = null
    }
  }

  function clearSelection() {
    selectedNodeId.value = null
    selectedEdgeId.value = null
    selectedLinkKey.value = null
    activeFindingKey.value = null
  }

  // Devices some panel asked to have brought into view (a saved highlight
  // being shown, say). The canvas watches this and frames them; a new array
  // each time, so asking twice for the same devices frames them twice.
  const focusTarget = shallowRef<number[] | null>(null)

  /** Bring these devices into view on the canvas. */
  function focus(hostIds: number[]) {
    focusTarget.value = [...hostIds]
  }

  /** Forget the session. The view mode is a choice about the project, not
   *  about what is loaded, so it stays. */
  function reset() {
    networks.value = []
    nodes.value = []
    edges.value = []
    bands.value = []
    nodesByHostId.value = new Map()
    hostsById.value = new Map()
    connectionsById.value = new Map()
    selectedNodeId.value = null
    selectedEdgeId.value = null
    selectedLinkKey.value = null
    searchQuery.value = ''
    hiddenFamilies.value = new Set()
    hiddenBands.value = new Set()
    crossZoneOnly.value = false
    findings.value = []
    activeFindingKey.value = null
    routeLinks.value = []
    questions.value = []
  }

  return {
    viewMode,
    setViewMode,
    networks,
    hostColor,
    nodes,
    edges,
    bands,
    nodesByHostId,
    hostsById,
    connectionsById,
    layoutVersion,
    selectedNodeId,
    selectedEdgeId,
    selectedLinkKey,
    searchQuery,
    hiddenFamilies,
    hiddenBands,
    crossZoneOnly,
    findings,
    shownFindings,
    levelFindingCount,
    activeFindingKey,
    activeFinding,
    toggleFinding,
    routeLinks,
    showRoutes,
    routes,
    routesByHostId,
    questions,
    openQuestions,
    presentFamilies,
    crossZoneCount,
    filteredNodes,
    filteredEdges,
    links,
    linksByHostId,
    selectedLink,
    matchedNodeIds,
    matchedLinkKeys,
    buildGraph,
    mergeGraph,
    refreshHost,
    moveNode,
    toggleFamily,
    toggleBand,
    selectNode,
    selectEdge,
    selectLink,
    clearSelection,
    reset,
    focusTarget,
    focus,
  }
})
