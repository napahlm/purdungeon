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
import type {
  CanvasNode,
  CanvasEdge,
  CanvasLink,
  CanvasRoute,
  CanvasBubble,
  CanvasLeg,
  OutsideEdge,
  OutsideLink,
  BandLayout,
  LegendGroup,
  LayoutChanges,
} from '@/types/canvas'
import { protoFamily, PROTO_COLORS, type ProtoFamily } from '@/canvas/palette'
import { groupingFor } from '@/canvas/views'
import {
  stackBands,
  layoutBands,
  centreInBands,
  clampToBand,
  applySavedPositions,
  clearInBand,
  placeNewNode,
  type SavedPosition,
} from '@/canvas/bands'
import { BubbleLayout, type LayoutInput } from '@/canvas/bubbles/layout'
import {
  EXTERNAL_BUBBLE,
  bubbleLabel,
  bubbleNetwork,
  carrierOf,
  compareBubbles,
  foldOf,
  homeBubble,
  hostLegs,
} from '@/canvas/bubbles/membership'
import { UI } from '@/ui/tokens'
import { parseCidr, ipInCidr, compareAddresses, TRANSPORT_TOKENS } from '@/utils/search'
import { shortAddress } from '@/utils/format'
import { useTauri } from '@/composables/useTauri'
import { useTimelineStore } from './timeline'

/** A bubble's saved spot: its key, x, y. */
type SavedBubble = [string, number, number]

/** How long the bubble layout rests before where it came to rest is
 *  written to the project, so a run of changes is one write. */
const SAVE_DELAY = 300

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

/** The two devices a link's key names, lower id first. */
export function pairEnds(key: string): [number, number] {
  const [a, b] = key.split('-')
  return [Number(a), Number(b)]
}

/** The key of the line from a device to the Outside node. */
export function outsideKey(carrierId: number): string {
  return `${carrierId}>outside`
}

/** What is selected of the outside while it is one node: the node itself
 *  (`all`), or the line of one device that carries traffic there, by that
 *  device's id. */
export type OutsideSelection = 'all' | number

function addAdjacency(adjacency: Map<number, number[]>, a: number, b: number): void {
  const list = adjacency.get(a)
  if (list) list.push(b)
  else adjacency.set(a, [b])
}

/**
 * Whether two rows from the backend say the same thing. Their fields are
 * plain values or lists of plain values, and both rows have the same fields.
 */
function sameRecord(a: object, b: object): boolean {
  const left = a as Record<string, unknown>
  const right = b as Record<string, unknown>
  for (const key in left) {
    const x = left[key]
    const y = right[key]
    if (x === y) continue
    if (!Array.isArray(x) || !Array.isArray(y) || x.length !== y.length) return false
    for (let i = 0; i < x.length; i++) {
      if (x[i] !== y[i]) return false
    }
  }
  return true
}

/** Whether a fresh list of rows is what the store already holds. */
function sameRows<T extends { id: number }>(rows: T[], known: Map<number, T>): boolean {
  if (rows.length !== known.size) return false
  for (const row of rows) {
    const old = known.get(row.id)
    if (!old || !sameRecord(old, row)) return false
  }
  return true
}

function sameList<T extends object>(rows: T[], known: T[]): boolean {
  return rows.length === known.length && rows.every((row, i) => sameRecord(row, known[i]))
}

function sameItems(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((item, i) => item === b[i])
}

/** How much a group of conversations carried, and the protocol family most
 *  of it was in: what a line's width and colour are drawn from. */
function volume(edges: { connection: Connection; family: ProtoFamily }[]): {
  bytes: number
  family: ProtoFamily
} {
  const bytesByFamily = new Map<ProtoFamily, number>()
  let bytes = 0
  for (const e of edges) {
    bytes += e.connection.byte_count
    bytesByFamily.set(e.family, (bytesByFamily.get(e.family) ?? 0) + e.connection.byte_count)
  }
  let family = edges[0].family
  let max = -1
  for (const [candidate, carried] of bytesByFamily) {
    if (carried > max) {
      max = carried
      family = candidate
    }
  }
  return { bytes, family }
}

/** Collapse every conversation between a host pair into one link. */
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
    let crossZone = false
    let allDimmed = true
    for (const e of edges) {
      if (e.crossZone) crossZone = true
      if (e.connection.display !== 'dimmed') allDimmed = false
    }
    // Dominant protocol family by volume drives the link colour, unless the
    // pair crosses a zone - a security signal that always wins.
    const { bytes, family } = volume(edges)
    const { source, target } = edges[0]
    links.push({
      key,
      source,
      target,
      edges,
      crossZone,
      dominantFamily: family,
      conversationCount: edges.length,
      color: crossZone ? UI.alert : PROTO_COLORS[family],
      width: linkWidth(bytes),
      dimmed: allDimmed || source.dimmed || target.dimmed,
    })
  }
  return links
}

/**
 * Collapse every conversation with the outside into one line per device
 * that carries it there. A greyed-out address does not grey the line: only
 * the carrier does, or every conversation on it being greyed, by its files,
 * its address or its device.
 */
function buildOutsideLinks(edgeList: OutsideEdge[]): OutsideLink[] {
  const groups = new Map<number, OutsideEdge[]>()
  for (const e of edgeList) {
    const arr = groups.get(e.carrier.host.id)
    if (arr) arr.push(e)
    else groups.set(e.carrier.host.id, [e])
  }

  const links: OutsideLink[] = []
  for (const [carrierId, edges] of groups) {
    const allDimmed = edges.every(
      (e) => e.connection.display === 'dimmed' || e.outside.display === 'dimmed' || e.inside.dimmed,
    )
    const { bytes, family } = volume(edges)
    const { carrier } = edges[0]
    links.push({
      key: outsideKey(carrierId),
      carrier,
      edges,
      crossZone: false,
      dominantFamily: family,
      conversationCount: edges.length,
      color: PROTO_COLORS[family],
      width: linkWidth(bytes),
      dimmed: allDimmed || carrier.dimmed,
    })
  }
  return links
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

/** Kinds of finding that are about the Purdue mapping rather than the network. */
const LEVEL_FINDING_KINDS = new Set(['cross-zone'])

export const useTopologyStore = defineStore('topology', () => {
  const {
    getNodePositions,
    getBubblePositions,
    saveNodePosition,
    saveNodePositions,
    saveBubblePositions,
  } = useTauri()

  // Which grouping the canvas shows the session through. The network view
  // comes first: what is there, before how it maps onto the Purdue model.
  const viewMode = ref<ViewMode>('network')
  // The session's networks, for the names the network view puts on its bubbles.
  const networks = shallowRef<NetworkInfo[]>([])
  const grouping = computed(() => groupingFor(viewMode.value))

  const nodes = shallowRef<CanvasNode[]>([])
  const edges = shallowRef<CanvasEdge[]>([])
  // The Purdue view's bands; empty in the network view.
  const bands = shallowRef<BandLayout[]>([])
  // The network view's bubbles; empty in the Purdue view.
  const bubbles = shallowRef<CanvasBubble[]>([])
  // Canvas nodes by host id, so per-pointermove work (drag) is O(1), not a
  // scan of every node.
  const nodesByHostId = shallowRef(new Map<number, CanvasNode>())
  // Every host and connection from the capture, including broadcast/multicast
  // pseudo-hosts, hidden devices and self-loops that never become canvas
  // nodes or edges. The detail panels resolve from these so a selection is
  // never a dead end.
  const hostsById = shallowRef(new Map<number, Host>())
  const connectionsById = shallowRef(new Map<number, Connection>())
  const layoutVersion = ref(0)
  const searchQuery = ref('')

  // ── Selection ─────────────────────────────────────────────────────────

  // The devices and links selected on the canvas. One of either is a
  // selection of one thing, which has a detail panel; more are a selection
  // of several, which has the selection bar instead. Replaced, never changed
  // in place.
  const selectedNodeIds = ref(new Set<number>())
  const selectedLinkKeys = ref(new Set<string>())
  // A single conversation, opened from a panel's list or by a finding.
  const selectedEdgeId = ref<number | null>(null)
  // The Outside node, or one of the lines to it. Never part of a selection
  // of several: there is nothing of it to put in a highlight.
  const selectedOutside = ref<OutsideSelection | null>(null)

  const selectionCount = computed(() => selectedNodeIds.value.size + selectedLinkKeys.value.size)
  const selectedSeveral = computed(() => selectionCount.value > 1)

  function only<T>(set: Set<T>): T | null {
    return selectionCount.value === 1 && set.size === 1 ? set.values().next().value! : null
  }
  /** The one device selected, when nothing else is: the device panel's. */
  const selectedNodeId = computed(() => only(selectedNodeIds.value))
  /** The one link selected, when nothing else is: the link panel's. */
  const selectedLinkKey = computed(() => only(selectedLinkKeys.value))

  // Filters: empty sets mean "show everything"
  const hiddenFamilies = ref(new Set<ProtoFamily>())
  // Bands or bubbles switched off in the legend, by key.
  const hiddenBands = ref(new Set<string>())
  const crossZoneOnly = ref(false)

  // Routes scans traced, as links between neighbouring devices. Topology,
  // not traffic: drawn in a style of their own and toggled on their own.
  const routeLinks = shallowRef<RouteLink[]>([])
  const showRoutes = ref(true)

  // Whether everything outside the site is drawn as one node rather than as
  // a bubble of every address. A choice about the project, like the view. It
  // is the network view's: the Purdue view draws every device in its band.
  const collapseExternal = ref(true)

  /** Whether anything shown is on the site at all. A capture of nothing but
   *  public addresses has no inside to tell the outside from: folded into
   *  one node it would be a picture of nothing, so there the addresses are
   *  drawn as they are and there is nothing to fold. */
  const hasInside = computed(() => {
    for (const host of hostsById.value.values()) {
      const home = homeBubble(host)
      if (host.display !== 'hidden' && home !== null && home !== EXTERNAL_BUBBLE) return true
    }
    return false
  })
  const folded = computed(
    () => collapseExternal.value && viewMode.value === 'network' && hasInside.value,
  )

  /** Whether a host is one of the addresses folded into the Outside node,
   *  and so not drawn as a device. */
  function inOutside(host: Host): boolean {
    return folded.value && host.display !== 'hidden' && homeBubble(host) === EXTERNAL_BUBBLE
  }

  /** The addresses the Outside node stands for: outside the site, and not
   *  hidden. None while the outside is not folded. */
  const outsideHosts = computed<Host[]>(() => {
    if (!folded.value) return []
    const list: Host[] = []
    for (const host of hostsById.value.values()) if (inOutside(host)) list.push(host)
    return list
  })
  const outsideHostIds = computed(() => new Set(outsideHosts.value.map((host) => host.id)))

  /**
   * The conversations between the devices on the canvas and the addresses
   * folded into the Outside node. One between two outside addresses is not
   * among them: it says nothing about the site.
   */
  const outsideEdges = computed<OutsideEdge[]>(() => {
    if (outsideHosts.value.length === 0) return []
    const outside = new Map(outsideHosts.value.map((host) => [host.id, host]))
    const drawn = nodesByHostId.value
    const list: OutsideEdge[] = []
    for (const connection of connectionsById.value.values()) {
      if (connection.display === 'hidden') continue
      const source = drawn.get(connection.src_host_id)
      const inside = source ?? drawn.get(connection.dst_host_id)
      const address = outside.get(source ? connection.dst_host_id : connection.src_host_id)
      if (!inside || !address) continue
      list.push({
        connection,
        inside,
        outside: address,
        carrier: carrierOf(address, inside, drawn),
        family: protoFamily(connection.app_protocol),
      })
    }
    return list
  })

  /** How many conversations the picture holds: those drawn between devices,
   *  and those a line to the Outside node stands for. Folding the outside
   *  changes how they are drawn, not how many there are. */
  const conversationCount = computed(() => edges.value.length + outsideEdges.value.length)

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

  /** Whether the legend leaves a device showing. One between networks goes
   *  only when every network it has an address in is switched off. */
  function shownInLegend(node: CanvasNode, hidden: Set<string>): boolean {
    if (!node.ties) return !hidden.has(node.bandKey)
    return node.ties.some((tie) => tie.kind === 'member' && !hidden.has(tie.bubble))
  }

  const visibleNodes = computed(() => {
    const hidden = hiddenBands.value
    if (hidden.size === 0) return nodes.value
    return nodes.value.filter((n) => shownInLegend(n, hidden))
  })

  /** Whether the protocol filter and the time window leave a conversation
   *  showing; null while neither is on. */
  const trafficFilter = computed(() => {
    const families = hiddenFamilies.value
    const range = timelineStore.filtering ? timelineStore.filterRange : null
    if (families.size === 0 && !range) return null
    return (e: { connection: Connection; family: ProtoFamily }) =>
      !families.has(e.family) &&
      (!range || (e.connection.last_seen >= range.start && e.connection.first_seen <= range.end))
  })

  const filteredEdges = computed(() => {
    let result = edges.value
    const hidden = hiddenBands.value
    if (hidden.size > 0) {
      result = result.filter(
        (e) => shownInLegend(e.source, hidden) && shownInLegend(e.target, hidden),
      )
    }
    if (trafficFilter.value) result = result.filter(trafficFilter.value)
    if (crossZoneOnly.value) {
      result = result.filter((e) => e.crossZone)
    }
    return result
  })

  /** The conversations with the outside that the filters leave showing:
   *  what the lines to the Outside node count. */
  const filteredOutsideEdges = computed(() => {
    let result = outsideEdges.value
    const hidden = hiddenBands.value
    // Switched off in the legend, the Outside node takes its lines with it.
    // And nothing here crosses a zone: the network view maps no levels.
    if (hidden.has(EXTERNAL_BUBBLE) || crossZoneOnly.value) return []
    if (hidden.size > 0) {
      result = result.filter(
        (e) => shownInLegend(e.inside, hidden) && shownInLegend(e.carrier, hidden),
      )
    }
    if (trafficFilter.value) result = result.filter(trafficFilter.value)
    return result
  })

  /** Hosts that take part in any conversation at all, whatever is filtered. */
  const hostsWithTraffic = computed(() => {
    const ids = new Set<number>()
    for (const edge of edges.value) {
      ids.add(edge.source.host.id)
      ids.add(edge.target.host.id)
    }
    for (const edge of outsideEdges.value) {
      ids.add(edge.inside.host.id)
      ids.add(edge.outside.id)
    }
    return ids
  })

  /** Whether a filter is on that takes devices away with their traffic. */
  function filteringTraffic(): boolean {
    return timelineStore.filtering || crossZoneOnly.value || hiddenFamilies.value.size > 0
  }

  const filteredNodes = computed(() => {
    // A family filter removes edges, so without this a node whose every edge
    // is hidden would float unconnected - hide it along with its traffic.
    if (!filteringTraffic()) return visibleNodes.value
    const activeHostIds = new Set<number>()
    for (const edge of filteredEdges.value) {
      activeHostIds.add(edge.source.host.id)
      activeHostIds.add(edge.target.host.id)
    }
    // A device that carries others' traffic outside is where their line
    // starts, so it stays while they talk, whatever it said itself.
    for (const edge of filteredOutsideEdges.value) {
      activeHostIds.add(edge.inside.host.id)
      activeHostIds.add(edge.carrier.host.id)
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
      // A route only hidden files traced is not drawn, like their devices.
      if (link.display === 'hidden') continue
      const source = nodesByHostId.value.get(link.from_host_id)
      const target = nodesByHostId.value.get(link.to_host_id)
      if (!source || !target || source === target) continue
      if (!visible.has(source.host.id) || !visible.has(target.host.id)) continue
      const key = pairKey(source.host.id, target.host.id)
      const greyed = link.display === 'dimmed'
      const known = byPair.get(key)
      if (known) {
        // The same pair traversed both ways (two vantage points) is one line,
        // greyed only if both traces are.
        known.routes += link.routes
        known.silentHops = Math.max(known.silentHops, link.silent_hops)
        known.dimmed = known.dimmed && (greyed || source.dimmed || target.dimmed)
      } else {
        byPair.set(key, {
          key,
          source,
          target,
          routes: link.routes,
          silentHops: link.silent_hops,
          dimmed: greyed || source.dimmed || target.dimmed,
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

  /** One link per host pair, derived from the visible conversations. */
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

  /** One line per device that carries traffic outside, to the Outside node. */
  const outsideLinks = computed<OutsideLink[]>(() => buildOutsideLinks(filteredOutsideEdges.value))

  /** The line to the Outside node by the device it starts at, so a move
   *  redraws only its own. */
  const outsideLinkByCarrier = computed(
    () => new Map(outsideLinks.value.map((link) => [link.carrier.host.id, link])),
  )

  /** The outside addresses in view, by the rule devices follow: a time
   *  window keeps those that talked in it, a protocol filter also those
   *  that never talked to the site at all. */
  const outsideInView = computed<Host[]>(() => {
    if (hiddenBands.value.has(EXTERNAL_BUBBLE)) return []
    if (!filteringTraffic()) return outsideHosts.value
    const active = new Set<number>()
    for (const edge of filteredOutsideEdges.value) active.add(edge.outside.id)
    const keepIdle = !timelineStore.filtering && !crossZoneOnly.value
    return outsideHosts.value.filter(
      (host) => active.has(host.id) || (keepIdle && !hostsWithTraffic.value.has(host.id)),
    )
  })

  /** Protocol families present in the capture, for the filter bar. */
  const presentFamilies = computed<ProtoFamily[]>(() => {
    const found = new Set<ProtoFamily>()
    for (const e of edges.value) found.add(e.family)
    for (const e of outsideEdges.value) found.add(e.family)
    return (['modbus', 'ot', 'it', 'other'] as ProtoFamily[]).filter((f) => found.has(f))
  })

  const crossZoneCount = computed(() => edges.value.filter((e) => e.crossZone).length)

  // ── The network view's bubbles ────────────────────────────────────────

  const bubblesByKey = computed(() => new Map(bubbles.value.map((b) => [b.key, b])))

  /** The bubbles the legend leaves showing. */
  const shownBubbles = computed(() =>
    hiddenBands.value.size === 0
      ? bubbles.value
      : bubbles.value.filter((b) => !hiddenBands.value.has(b.key)),
  )

  /** The Outside node, while the outside is folded into one and showing. It
   *  is the bubble the outside addresses would be in, drawn as a node. */
  const outside = computed(() => shownBubbles.value.find((b) => b.fold === 'folded') ?? null)

  /** Devices in view per bubble, for its label. One between networks counts
   *  in every network it has an address in. The Outside node counts the
   *  addresses it stands for. */
  const bubbleCounts = computed(() => {
    const counts = new Map<string, number>()
    const count = (key: string) => counts.set(key, (counts.get(key) ?? 0) + 1)
    for (const node of filteredNodes.value) {
      if (!node.ties) count(node.bandKey)
      else for (const tie of node.ties) if (tie.kind === 'member') count(tie.bubble)
    }
    if (folded.value) counts.set(EXTERNAL_BUBBLE, outsideInView.value.length)
    return counts
  })

  /** The lines from the devices between networks to the rims of those
   *  networks. A network that is not on the canvas gets none. */
  const legs = computed<CanvasLeg[]>(() => {
    const list: CanvasLeg[] = []
    const hidden = hiddenBands.value
    for (const node of filteredNodes.value) {
      if (!node.ties) continue
      for (const tie of node.ties) {
        const bubble = bubblesByKey.value.get(tie.bubble)
        if (!bubble || hidden.has(tie.bubble)) continue
        // The line that carries a device's traffic to the Outside node says
        // where it leads as well: one line there, not two.
        if (bubble.fold === 'folded' && outsideLinkByCarrier.value.has(node.host.id)) continue
        list.push({ key: `${node.host.id}>${tie.bubble}`, node, bubble, kind: tie.kind })
      }
    }
    return list
  })

  /** Legs by device and by bubble, so a move redraws only its own. */
  const legsByHostId = computed(() => {
    const byHost = new Map<number, CanvasLeg[]>()
    for (const leg of legs.value) {
      const list = byHost.get(leg.node.host.id)
      if (list) list.push(leg)
      else byHost.set(leg.node.host.id, [leg])
    }
    return byHost
  })
  const legsByBubble = computed(() => {
    const byBubble = new Map<string, CanvasLeg[]>()
    for (const leg of legs.value) {
      const list = byBubble.get(leg.bubble.key)
      if (list) list.push(leg)
      else byBubble.set(leg.bubble.key, [leg])
    }
    return byBubble
  })

  /** What the legend lists for the active view: its bands or its bubbles. */
  const legend = computed<LegendGroup[]>(() =>
    viewMode.value === 'network'
      ? bubbles.value.map((b) => ({
          key: b.key,
          label: b.title,
          also: b.also,
          color: UI.textSecondary,
          network: b.network,
          swatch: b.color,
          count: hiddenBands.value.has(b.key) ? null : (bubbleCounts.value.get(b.key) ?? 0),
          fold: b.fold,
        }))
      : bands.value.map((b) => ({
          key: b.key,
          label: b.label,
          also: [],
          color: b.color,
          network: null,
          swatch: null,
          count: null,
          fold: null,
        })),
  )

  // The layout itself is plain, unobserved state: it changes sixty times a
  // second while it moves, and the canvas is told what moved directly.
  let layout: BubbleLayout | null = null
  // Bumped when the layout has been given something to do; the canvas
  // starts its loop on it.
  const layoutWake = ref(0)
  // What the project holds, so that only what changed is written.
  const savedBubbles = new Map<string, string>()
  const savedNodes = new Map<number, string>()
  let seenRevision = 0
  let saveTimer: ReturnType<typeof setTimeout> | null = null
  const changes: LayoutChanges = { moving: false, nodes: [], bubbles: [] }

  /** What the layout arranges, from the nodes and conversations held. */
  function layoutInput(): LayoutInput {
    const keys = new Set<string>()
    const members: CanvasNode[] = []
    const joints: LayoutInput['joints'] = []
    for (const node of nodes.value) {
      if (node.ties) {
        joints.push({ id: node.host.id, legs: node.ties })
        // A network exists on the canvas for the devices with an address in
        // it, also when every one of them sits between networks.
        for (const tie of node.ties) if (tie.kind === 'member') keys.add(tie.bubble)
      } else {
        keys.add(node.bandKey)
        members.push(node)
      }
    }
    members.sort((a, b) => compareAddresses(a.host.ip_address ?? '', b.host.ip_address ?? ''))

    // Who relates to whom: conversations, and routes, which place a router
    // by what is reached through it even when nothing was seen talking.
    const pairs = new Map<string, [number, number]>()
    for (const edge of edges.value) {
      const a = edge.source.host.id
      const b = edge.target.host.id
      pairs.set(pairKey(a, b), [a, b])
    }
    for (const link of routeLinks.value) {
      pairs.set(pairKey(link.from_host_id, link.to_host_id), [link.from_host_id, link.to_host_id])
    }

    // Folded, the outside is a bubble with nothing in it, and the devices
    // that carry traffic there are what it belongs near.
    const foldedKeys: string[] = []
    const carriers = new Set<number>()
    if (outsideHosts.value.length > 0) {
      keys.add(EXTERNAL_BUBBLE)
      foldedKeys.push(EXTERNAL_BUBBLE)
      for (const edge of outsideEdges.value) carriers.add(edge.carrier.host.id)
    }
    return {
      bubbles: [...keys].sort(compareBubbles),
      folded: foldedKeys,
      members: members.map((node) => ({ id: node.host.id, bubble: node.bandKey })),
      joints,
      links: [...pairs.values()],
      reaches: [...carriers].map((id) => ({ id, bubble: EXTERNAL_BUBBLE })),
    }
  }

  /** Bring the layout and the list of bubbles in line with the nodes held. */
  function syncBubbles(): void {
    if (!layout) return
    const input = layoutInput()
    layout.sync(input)

    const byCidr = new Map(networks.value.map((n) => [n.cidr, n]))
    const known = bubblesByKey.value
    let changed = input.bubbles.length !== bubbles.value.length
    const next = input.bubbles.map((key, index) => {
      const fold = hasInside.value ? foldOf(key, collapseExternal.value) : null
      const { title, also, color } = bubbleLabel(key, byCidr, fold)
      let bubble = known.get(key)
      if (!bubble) {
        const network = bubbleNetwork(key)
        bubble = { key, title, also, network, color, fold, x: 0, y: 0, r: 0 }
        changed = true
      } else if (
        bubble.title !== title ||
        bubble.color !== color ||
        bubble.fold !== fold ||
        !sameItems(bubble.also, also)
      ) {
        // A new name or colour is taken by the bubble that is there: it
        // stays where it is, and the canvas keeps what it drew for it.
        bubble.title = title
        bubble.also = also
        bubble.color = color
        bubble.fold = fold
        changed = true
      }
      if (bubbles.value[index] !== bubble) changed = true
      return bubble
    })
    if (changed) bubbles.value = next
    readLayout()
    noteRest()
  }

  /** Copy where the layout has put things onto the nodes and bubbles the
   *  canvas draws, and collect which of them moved. */
  function readLayout(): LayoutChanges {
    changes.nodes.length = 0
    changes.bubbles.length = 0
    changes.moving = false
    if (!layout) return changes
    const byKey = bubblesByKey.value
    const byId = nodesByHostId.value
    for (const b of layout.bubbles) {
      const carried = b.moved
      b.moved = false
      const bubble = byKey.get(b.key)
      if (bubble && (carried || bubble.r === 0)) {
        bubble.x = b.x
        bubble.y = b.y
        bubble.r = b.r
        changes.bubbles.push(bubble)
      }
      for (const d of b.devices) {
        if (!carried && !d.moved) continue
        d.moved = false
        const node = byId.get(d.id)
        if (!node) continue
        node.x = b.x + d.x
        node.y = b.y + d.y
        changes.nodes.push(node)
      }
    }
    for (const j of layout.joints) {
      if (!j.moved) continue
      j.moved = false
      const node = byId.get(j.id)
      if (!node) continue
      node.x = j.x
      node.y = j.y
      changes.nodes.push(node)
    }
    changes.moving = !layout.resting
    return changes
  }

  /** The layout came to rest somewhere new: write it down, a moment later. */
  function noteRest(): void {
    if (!layout || layout.revision === seenRevision) return
    seenRevision = layout.revision
    if (saveTimer !== null) clearTimeout(saveTimer)
    saveTimer = setTimeout(() => {
      saveTimer = null
      void saveLayout()
    }, SAVE_DELAY)
  }

  /** Write where the bubbles and their devices belong, as far as it differs
   *  from what the project holds. Positions are a convenience, not critical
   *  state: a write that fails leaves a trace and is tried again with the
   *  next one. */
  async function saveLayout(): Promise<void> {
    if (!layout) return
    const snapshot = layout.snapshot()
    const bubbleRows = snapshot.bubbles.filter(([key, x, y]) => {
      const at = `${x},${y}`
      if (savedBubbles.get(key) === at) return false
      savedBubbles.set(key, at)
      return true
    })
    const nodeRows = snapshot.nodes.filter(([id, x, y]) => {
      const at = `${x},${y}`
      if (savedNodes.get(id) === at) return false
      savedNodes.set(id, at)
      return true
    })
    // Both writes are sent before either is waited for: by the time one
    // answers, another project may be the open one.
    const writes: Promise<void>[] = []
    if (bubbleRows.length > 0) {
      writes.push(
        saveBubblePositions(bubbleRows).catch((e: unknown) => {
          console.warn('failed to save bubble positions', e)
          for (const [key] of bubbleRows) savedBubbles.delete(key)
        }),
      )
    }
    if (nodeRows.length > 0) {
      writes.push(
        saveNodePositions('network', nodeRows).catch((e: unknown) => {
          console.warn('failed to save node positions', e)
          for (const [id] of nodeRows) savedNodes.delete(id)
        }),
      )
    }
    await Promise.all(writes)
  }

  /** Write a pending save now, before what it belongs to goes away. */
  async function flushLayout(): Promise<void> {
    if (saveTimer === null) return
    clearTimeout(saveTimer)
    saveTimer = null
    await saveLayout()
  }

  function dropLayout(): void {
    if (saveTimer !== null) clearTimeout(saveTimer)
    saveTimer = null
    layout = null
    seenRevision = 0
    savedBubbles.clear()
    savedNodes.clear()
    bubbles.value = []
  }

  /**
   * Lay the network view out for the nodes held: everything that was saved
   * exactly where it was, and whatever was not, settled before it is first
   * seen. Nothing moves on the canvas when a project opens.
   */
  function startLayout(positions: SavedPosition[], bubblePositions: SavedBubble[]): void {
    dropLayout()
    layout = new BubbleLayout()
    layout.restore({ bubbles: bubblePositions, nodes: positions })
    for (const [key, x, y] of bubblePositions) savedBubbles.set(key, `${x},${y}`)
    for (const [id, x, y] of positions) savedNodes.set(id, `${x},${y}`)
    syncBubbles()
    layout.settle()
    readLayout()
    noteRest()
  }

  /** Advance the bubble layout a sixtieth of a second. Says what moved and
   *  whether there is more to come; the lists are reused by the next call. */
  function advanceLayout(): LayoutChanges {
    if (!layout) return readLayout()
    layout.step()
    const changes = readLayout()
    noteRest()
    return changes
  }

  /** Run the bubble layout to rest in one go, for when motion is unwanted. */
  function settleLayout(): LayoutChanges {
    if (!layout) return readLayout()
    layout.settle()
    const changes = readLayout()
    noteRest()
    return changes
  }

  /** Carry a bubble to a place on the canvas; its devices come along. */
  function dragBubble(key: string, x: number, y: number): LayoutChanges {
    layout?.dragBubble(key, x, y)
    layoutWake.value++
    return readLayout()
  }

  /** Let go of the bubble or device being carried: it stays where it is. */
  function dropBubble(): void {
    layout?.release()
    layoutWake.value++
  }

  /** Let the physics panel work on the bubble layout (bring it in line with
   *  changed numbers, shake it up), and set the canvas's loop going for
   *  whatever that stirred. Nothing happens while there is no layout. */
  function disturbLayout(work: (layout: BubbleLayout) => void): void {
    if (!layout) return
    work(layout)
    layoutWake.value++
  }

  // ── Search ────────────────────────────────────────────────────────────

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

    // Host matches (skipped for a pure transport query, which is about
    // traffic). An address folded into the Outside node matches like any
    // device: the node lights up for it.
    const matches = (h: Host): boolean => {
      if (cidr) {
        return (
          (h.ip_address !== null && ipInCidr(h.ip_address, cidr)) ||
          h.addresses.some((a) => ipInCidr(a, cidr))
        )
      }
      if (transport) return false
      return (
        (h.ip_address ?? '').toLowerCase().includes(q) ||
        (h.hostname ?? '').toLowerCase().includes(q) ||
        h.mac_address.toLowerCase().includes(q) ||
        effectiveRole(h).toLowerCase().includes(q) ||
        (h.vendor ?? '').toLowerCase().includes(q) ||
        h.protocols.toLowerCase().includes(q) ||
        h.services.toLowerCase().includes(q) ||
        h.addresses.some((a) => a.toLowerCase().includes(q))
      )
    }
    for (const node of nodes.value) if (matches(node.host)) nodeIds.add(node.host.id)
    for (const host of outsideHosts.value) if (matches(host)) nodeIds.add(host.id)

    // Protocol / transport matches highlight the link and both its endpoints
    if (!cidr) {
      const said = (e: { connection: Connection; family: ProtoFamily }) =>
        transport
          ? e.connection.protocol.toUpperCase() === transport
          : e.family === q ||
            e.connection.app_protocol?.toLowerCase() === q ||
            e.connection.protocol.toLowerCase() === q
      for (const link of links.value) {
        if (link.edges.some(said)) {
          linkKeys.add(link.key)
          nodeIds.add(link.source.host.id)
          nodeIds.add(link.target.host.id)
        }
      }
      // A line to the Outside node stands for many pairs: it lights up with
      // the device it starts at, and the pairs that said it with it.
      for (const link of outsideLinks.value) {
        for (const edge of link.edges) {
          if (!said(edge)) continue
          linkKeys.add(link.key)
          nodeIds.add(link.carrier.host.id)
          nodeIds.add(edge.inside.host.id)
          nodeIds.add(edge.outside.id)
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
      for (const link of outsideLinks.value) {
        if (link.edges.some((e) => nodeIds.has(e.inside.host.id) && nodeIds.has(e.outside.id))) {
          linkKeys.add(link.key)
        }
      }
    }

    return { nodeIds, linkKeys }
  })

  const matchedNodeIds = computed(() => searchMatch.value.nodeIds)
  const matchedLinkKeys = computed(() => searchMatch.value.linkKeys)

  // ── Building the graph ────────────────────────────────────────────────

  /** The band or bubble a host is drawn in; null for one that is not drawn:
   *  broadcast noise, anything hidden, and an address folded into the
   *  Outside node. */
  function groupOf(host: Host): string | null {
    return host.display === 'hidden' || inOutside(host) ? null : grouping.value.bandKey(host)
  }

  /** Set everything about a node that follows from its host and the view. */
  function describe(node: CanvasNode, host: Host, bandKey: string): void {
    node.host = host
    node.bandKey = bandKey
    node.color = grouping.value.nodeColor(host)
    node.label = host.ip_address ? shortAddress(host.ip_address) : hostLabel(host)
    node.sublabel = nodeSublabel(host)
    node.shape = nodeShape(host)
    node.dashed = host.is_external
    node.hollow = nodeHollow(host)
    node.dimmed = host.display === 'dimmed'
    node.ties = viewMode.value === 'network' ? hostLegs(host, bandKey) : null
  }

  function newNode(host: Host, bandKey: string): CanvasNode {
    const node: CanvasNode = {
      host,
      x: 0,
      y: 0,
      bandKey,
      color: '',
      label: '',
      sublabel: null,
      shape: 'circle',
      dashed: false,
      hollow: false,
      dimmed: false,
      ties: null,
    }
    describe(node, host, bandKey)
    return node
  }

  /**
   * The conversations to draw, between nodes that are drawn. A conversation
   * known only from hidden files is not one of them. Edges that exist keep
   * their objects, so link widths follow the byte counts in place.
   */
  function buildEdges(
    connections: Iterable<Connection>,
    nodeMap: Map<number, CanvasNode>,
    previous: Map<number, CanvasEdge>,
    adjacency: Map<number, number[]>,
  ): CanvasEdge[] {
    const view = grouping.value
    const built: CanvasEdge[] = []
    for (const conn of connections) {
      if (conn.display === 'hidden') continue
      const source = nodeMap.get(conn.src_host_id)
      const target = nodeMap.get(conn.dst_host_id)
      if (!source || !target || source === target) continue
      const family = protoFamily(conn.app_protocol)
      const crossZone = view.crossZone(source.host, target.host)
      const color = crossZone ? UI.alert : PROTO_COLORS[family]
      const edge = previous.get(conn.id)
      if (edge) {
        edge.connection = conn
        edge.source = source
        edge.target = target
        edge.family = family
        edge.crossZone = crossZone
        edge.color = color
        built.push(edge)
      } else {
        built.push({ connection: conn, source, target, color, family, crossZone })
      }
      addAdjacency(adjacency, conn.src_host_id, conn.dst_host_id)
      addAdjacency(adjacency, conn.dst_host_id, conn.src_host_id)
    }
    return built
  }

  /** Take a snapshot of the session and lay it out from scratch. `positions`
   *  and `bubblePositions` are the ones saved for the active view. */
  function buildGraph(
    hosts: Host[],
    connections: Connection[],
    known: NetworkInfo[],
    positions: SavedPosition[] = [],
    traced: RouteLink[] = [],
    bubblePositions: SavedBubble[] = [],
  ) {
    routeLinks.value = traced
    networks.value = known
    hostsById.value = new Map(hosts.map((h) => [h.id, h]))
    connectionsById.value = new Map(connections.map((c) => [c.id, c]))
    layoutGraph(positions, bubblePositions)
  }

  /**
   * Group, colour and lay out the session the store holds for the active
   * view, then re-fit the canvas. Everything it needs is already here, so a
   * view switch rebuilds the graph without importing anything again.
   */
  function layoutGraph(
    positions: SavedPosition[],
    bubblePositions: SavedBubble[] = [],
    keepLayout = false,
  ) {
    const nodeMap = new Map<number, CanvasNode>()
    const built: CanvasNode[] = []
    for (const host of hostsById.value.values()) {
      const bandKey = groupOf(host)
      if (!bandKey) continue
      const node = newNode(host, bandKey)
      nodeMap.set(host.id, node)
      built.push(node)
    }

    const adjacency = new Map<number, number[]>()
    const builtEdges = buildEdges(connectionsById.value.values(), nodeMap, new Map(), adjacency)
    if (!keepLayout) parked.clear()
    nodes.value = built
    nodesByHostId.value = nodeMap
    edges.value = builtEdges

    if (viewMode.value === 'network') {
      bands.value = []
      if (keepLayout && layout) {
        // The layout remembers where things that left the canvas were.
        syncBubbles()
        layout.settle()
        readLayout()
        noteRest()
      } else {
        startLayout(positions, bubblePositions)
      }
    } else {
      dropLayout()
      // Routes pull devices together the way conversations do: a router sits
      // above what is reached through it even when nothing was seen talking.
      for (const link of routeLinks.value) {
        if (nodeMap.has(link.from_host_id) && nodeMap.has(link.to_host_id)) {
          addAdjacency(adjacency, link.from_host_id, link.to_host_id)
          addAdjacency(adjacency, link.to_host_id, link.from_host_id)
        }
      }
      const layouts = layoutBands(built, adjacency)
      applySavedPositions(built, positions, layouts)
      bands.value = layouts
    }
    layoutVersion.value++
  }

  /**
   * Restack the bands for where the nodes now sit. When a band appeared or
   * emptied, every node drops onto its band's new centre line, keeping its
   * x; otherwise only `moved`, the nodes that changed band, do.
   */
  function restack(all: CanvasNode[], moved: CanvasNode[]) {
    const next = stackBands(all)
    const sameStack =
      next.length === bands.value.length && next.every((b, i) => b.key === bands.value[i].key)
    bands.value = next
    centreInBands(sameStack ? moved : all, next)
  }

  // Where devices that left the Purdue view's canvas last sat (hidden, say),
  // so one that comes back returns to its place.
  const parked = new Map<number, { x: number; y: number }>()

  function parkedPositions(): SavedPosition[] {
    return [...parked].map(([id, at]) => [id, at.x, at.y])
  }

  /**
   * Fold a newer snapshot of the session into the graph in place: live
   * traffic has added hosts and conversations, a file was added, or a
   * device or a file was greyed out or hidden. Nodes and edges keep their
   * objects (so the canvas keeps what it drew and the user keeps pan, zoom
   * and positions), new ones are placed beside what is already there, and
   * `layoutVersion` is untouched: nothing re-fits.
   *
   * Called once a second during a capture, so a snapshot that says nothing
   * new changes nothing here and nothing is redrawn. `traced` are the
   * routes, where they may have changed too.
   */
  function mergeGraph(
    hosts: Host[],
    connections: Connection[],
    known: NetworkInfo[],
    traced?: RouteLink[],
  ) {
    const hostsSame = sameRows(hosts, hostsById.value)
    const connectionsSame = sameRows(connections, connectionsById.value)
    const networksSame = sameList(known, networks.value)
    const routesSame = traced === undefined || sameList(traced, routeLinks.value)
    if (hostsSame && connectionsSame && networksSame && routesSame) return

    if (!networksSame) networks.value = known
    if (traced && !routesSame) routeLinks.value = traced
    if (!connectionsSame) connectionsById.value = new Map(connections.map((c) => [c.id, c]))
    if (!hostsSame) hostsById.value = new Map(hosts.map((h) => [h.id, h]))

    if (nodes.value.length === 0 && bubbles.value.length === 0) {
      // Nothing is on the canvas, so there is nothing to fold into: the
      // first devices of a live session, or the first shown again after
      // everything was hidden. Lay out what there is and fit the view once,
      // as opening it would.
      layoutGraph(parkedPositions(), [], true)
      return
    }
    regroup(!hostsSame, !hostsSame || !connectionsSame)
  }

  /**
   * Bring the nodes and edges in line with the hosts and conversations
   * held, in place: what `mergeGraph` does with a newer snapshot, and what
   * folding or unfolding the outside does with the same one.
   */
  function regroup(hostsChanged: boolean, edgesChanged: boolean) {
    let nodeMap = nodesByHostId.value
    let all = nodes.value
    const added: CanvasNode[] = []
    const moved: CanvasNode[] = []
    if (hostsChanged) {
      const previous = nodeMap
      nodeMap = new Map()
      all = []
      for (const host of hostsById.value.values()) {
        const bandKey = groupOf(host)
        if (!bandKey) continue
        let node = previous.get(host.id)
        if (node) {
          if (node.bandKey !== bandKey) moved.push(node)
          describe(node, host, bandKey)
        } else {
          node = newNode(host, bandKey)
          added.push(node)
        }
        nodeMap.set(host.id, node)
        all.push(node)
      }
      // The bubble layout keeps its own memory of what left it.
      if (!layout) {
        for (const [id, node] of previous) {
          if (!nodeMap.has(id)) parked.set(id, { x: node.x, y: node.y })
        }
      }
    }

    let nextEdges = edges.value
    const adjacency = new Map<number, number[]>()
    if (edgesChanged) {
      const previousEdges = new Map(edges.value.map((e) => [e.connection.id, e]))
      nextEdges = buildEdges(connectionsById.value.values(), nodeMap, previousEdges, adjacency)
    }

    if (hostsChanged) {
      nodes.value = all
      nodesByHostId.value = nodeMap
      pruneSelection()
    }
    edges.value = nextEdges

    if (viewMode.value === 'network') {
      syncBubbles()
      if (layout && !layout.resting) layoutWake.value++
    } else if (hostsChanged) {
      placeInBands(all, added, moved, adjacency)
    }
  }

  /**
   * Draw everything outside the site as one node, or as a bubble of every
   * address. The devices and the arrangement stay as they are: the bubble
   * opens where the node was, and the node sits where the bubble was.
   */
  function setCollapseExternal(collapse: boolean) {
    if (collapseExternal.value === collapse) return
    collapseExternal.value = collapse
    if (viewMode.value !== 'network') return
    // Its panel is about the node, and the node is gone or only now there.
    selectedOutside.value = null
    regroup(true, true)
    // Opened, a node has become a bubble of every address and the networks
    // around it give way; folded, that bubble is a node again. Either way
    // the picture has another shape, and is framed whole again once it has
    // settled.
    if (bubblesByKey.value.has(EXTERNAL_BUBBLE)) fitRequest.value++
  }

  /** The Purdue view's part of a merge: restack the bands, and give the
   *  nodes that are new or changed band a place among those already there. */
  function placeInBands(
    all: CanvasNode[],
    added: CanvasNode[],
    moved: CanvasNode[],
    adjacency: Map<number, number[]>,
  ) {
    restack(all, moved)

    // A node that changed band (reclassified) keeps its x in its new band,
    // nudged clear of the nodes already there (a new PLC must not land on
    // an existing one), in address order so the same traffic lands the
    // same way.
    const byAddress = (a: CanvasNode, b: CanvasNode) =>
      compareAddresses(a.host.ip_address ?? '', b.host.ip_address ?? '')
    moved.sort(byAddress)
    const settled = new Set(all)
    for (const node of moved) settled.delete(node)
    for (const node of added) settled.delete(node)
    const placed = [...settled]
    for (const node of moved) {
      clearInBand(node, placed)
      placed.push(node)
    }

    // New nodes are placed one at a time, each beside what is placed so far;
    // one that was here before goes back where it was.
    added.sort(byAddress)
    const byKey = new Map(bands.value.map((b) => [b.key, b]))
    for (const node of added) {
      const band = byKey.get(node.bandKey)
      if (!band) continue
      const was = parked.get(node.host.id)
      if (was) {
        parked.delete(node.host.id)
        node.x = was.x
        node.y = was.y === clampToBand(band, was.y) ? was.y : band.y + band.height / 2
        clearInBand(node, placed)
      } else {
        const peers = (adjacency.get(node.host.id) ?? [])
          .map((id) => nodesByHostId.value.get(id))
          .filter((n): n is CanvasNode => !!n && placed.includes(n))
        placeNewNode(node, placed, peers, band)
      }
      placed.push(node)
    }
  }

  /**
   * Re-derive band, color, and shape after a role/level override - without
   * disturbing the layout the user has arranged. Only the changed node moves
   * (to its new band); everyone keeps their horizontal position, and the view
   * is not re-fit. Bands are restacked vertically only when the override adds
   * or empties one. In the network view an override moves nothing: a device's
   * bubble is its network.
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
    const newBand = groupOf(updated) ?? node.bandKey
    const rehomed = newBand !== node.bandKey
    describe(node, updated, newBand)
    if (rehomed && viewMode.value === 'purdue') {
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

  /**
   * Carry a device toward a place on the canvas. In the Purdue view it moves
   * freely along its band and no further than the band's edges; in the
   * network view one inside a bubble cannot leave it, and one between
   * bubbles goes anywhere. The node then says where it ended up.
   */
  function moveNode(hostId: number, x: number, y: number): LayoutChanges | null {
    const node = nodesByHostId.value.get(hostId)
    if (!node) return null
    if (layout) {
      // A bubble with one device in it has no room to grab beside the
      // device, so carrying the device carries its bubble.
      const bubble = node.ties ? undefined : bubblesByKey.value.get(node.bandKey)
      if (bubble && bubbleCounts.value.get(bubble.key) === 1) {
        return dragBubble(bubble.key, x - (node.x - bubble.x), y - (node.y - bubble.y))
      }
      const at = layout.dragNode(hostId, x, y)
      if (!at) return null
      node.x = at.x
      node.y = at.y
      layoutWake.value++
      return null
    }
    const band = bands.value.find((b) => b.key === node.bandKey)
    node.x = x
    node.y = band ? clampToBand(band, y) : y
    return null
  }

  /** Let go of a device: it stays where it was dropped, and that is
   *  remembered for the view it was arranged in. */
  function dropNode(hostId: number) {
    if (layout) {
      dropBubble()
      return
    }
    const node = nodesByHostId.value.get(hostId)
    if (!node) return
    // Position saving is a convenience, not critical state - don't interrupt
    // the user over it, but leave a trace for debugging.
    saveNodePosition(hostId, viewMode.value, node.x, node.y).catch((e: unknown) =>
      console.warn('failed to save node position', e),
    )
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
   * and bubbles and the cross-zone filter name things of the view being left,
   * so they are cleared. Asking for the active view only cancels a pending
   * switch.
   */
  async function setViewMode(mode: ViewMode) {
    const request = ++viewRequest
    if (mode === viewMode.value) return
    // Where the bubbles came to rest is written before it is read back.
    await flushLayout()
    // Saved positions are a convenience: without them the view still opens,
    // in its computed arrangement.
    const [positions, bubblePositions] = await Promise.all([
      getNodePositions(mode).catch((e: unknown): SavedPosition[] => {
        console.warn('failed to load node positions', e)
        return []
      }),
      mode === 'network'
        ? getBubblePositions().catch((e: unknown): SavedBubble[] => {
            console.warn('failed to load bubble positions', e)
            return []
          })
        : Promise.resolve<SavedBubble[]>([]),
    ])
    if (request !== viewRequest) return
    viewMode.value = mode
    hiddenBands.value = new Set()
    crossZoneOnly.value = false
    // The Outside node is the network view's.
    selectedOutside.value = null
    layoutGraph(positions, bubblePositions)
  }

  function toggleFamily(family: ProtoFamily) {
    const s = new Set(hiddenFamilies.value)
    if (s.has(family)) s.delete(family)
    else s.add(family)
    hiddenFamilies.value = s
  }

  /** Hide or show a band or a bubble, from the legend. */
  function toggleBand(key: string) {
    const s = new Set(hiddenBands.value)
    if (s.has(key)) s.delete(key)
    else s.add(key)
    hiddenBands.value = s
  }

  /** Select one device and nothing else, or with `null` let the devices go. */
  function selectNode(hostId: number | null) {
    selectedNodeIds.value = new Set(hostId === null ? [] : [hostId])
    if (hostId !== null) {
      selectedLinkKeys.value = new Set()
      selectedEdgeId.value = null
      selectedOutside.value = null
    }
  }

  /** Select a single conversation. The parent link stays selected so closing
   *  the conversation panel returns to its list; so does the Outside node. */
  function selectEdge(edgeId: number | null) {
    selectedEdgeId.value = edgeId
    if (edgeId === null) return
    selectedNodeIds.value = new Set()
    // One link is the list it was opened from; several are not.
    if (selectedLinkKeys.value.size > 1) selectedLinkKeys.value = new Set()
  }

  /** Select one link and nothing else, or with `null` let the links go. */
  function selectLink(key: string | null) {
    selectedLinkKeys.value = new Set(key === null ? [] : [key])
    if (key !== null) {
      selectedNodeIds.value = new Set()
      selectedEdgeId.value = null
      selectedOutside.value = null
    }
  }

  /** Let go of the selected devices that are not on the canvas. */
  function dropUndrawn() {
    const drawn = nodesByHostId.value
    const ids = [...selectedNodeIds.value]
    if (ids.some((id) => !drawn.has(id))) {
      selectedNodeIds.value = new Set(ids.filter((id) => drawn.has(id)))
    }
  }

  /**
   * A toggle builds on the devices and links selected on the canvas.
   * Whatever else a panel was open on is let go first: a conversation, the
   * Outside node, a device that is not drawn.
   */
  function beginToggle() {
    selectedEdgeId.value = null
    selectedOutside.value = null
    dropUndrawn()
  }

  /** Add a device to the selection, or take it out if it is in. */
  function toggleNode(hostId: number) {
    beginToggle()
    const next = new Set(selectedNodeIds.value)
    if (!next.delete(hostId)) next.add(hostId)
    selectedNodeIds.value = next
  }

  /** Add a link to the selection, or take it out if it is in. */
  function toggleLink(key: string) {
    beginToggle()
    const next = new Set(selectedLinkKeys.value)
    if (!next.delete(key)) next.add(key)
    selectedLinkKeys.value = next
  }

  /** Select the Outside node (`all`) or the line of one device to it, and
   *  nothing else; `null` lets it go. */
  function selectOutside(what: OutsideSelection | null) {
    selectedOutside.value = what
    if (what !== null) {
      selectedNodeIds.value = new Set()
      selectedLinkKeys.value = new Set()
      selectedEdgeId.value = null
    }
  }

  /** Open the device panel of an address from the Outside node's list. The
   *  node stays selected, so closing that panel returns to the list. */
  function openOutsideAddress(hostId: number) {
    selectedNodeIds.value = new Set([hostId])
    selectedLinkKeys.value = new Set()
    selectedEdgeId.value = null
  }

  /** A device that left the canvas leaves a selection of several with it,
   *  and so does a link that ended at it. One thing selected stays: its
   *  panel can still say what it was. */
  function pruneSelection() {
    if (!selectedSeveral.value) return
    dropUndrawn()
    const drawn = nodesByHostId.value
    const ends = (key: string) => pairEnds(key).every((id) => drawn.has(id))
    const keys = [...selectedLinkKeys.value]
    if (!keys.every(ends)) selectedLinkKeys.value = new Set(keys.filter(ends))
  }

  function clearSelection() {
    selectedNodeIds.value = new Set()
    selectedLinkKeys.value = new Set()
    selectedEdgeId.value = null
    selectedOutside.value = null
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

  // Counts the times the whole picture was asked to be framed again. The
  // canvas answers once the layout has come to rest: at the moment of asking
  // the bubbles are still where they were.
  const fitRequest = ref(0)

  /** Forget the session. The view mode and whether the outside is folded
   *  are choices about the project, not about what is loaded, so they stay. */
  function reset() {
    dropLayout()
    parked.clear()
    networks.value = []
    nodes.value = []
    edges.value = []
    bands.value = []
    nodesByHostId.value = new Map()
    hostsById.value = new Map()
    connectionsById.value = new Map()
    selectedNodeIds.value = new Set()
    selectedLinkKeys.value = new Set()
    selectedEdgeId.value = null
    selectedOutside.value = null
    searchQuery.value = ''
    hiddenFamilies.value = new Set()
    hiddenBands.value = new Set()
    crossZoneOnly.value = false
    findings.value = []
    activeFindingKey.value = null
    routeLinks.value = []
    questions.value = []
    focusTarget.value = null
  }

  return {
    viewMode,
    setViewMode,
    networks,
    hostColor,
    nodes,
    edges,
    conversationCount,
    bands,
    bubbles,
    shownBubbles,
    bubbleCounts,
    collapseExternal,
    setCollapseExternal,
    outside,
    outsideHosts,
    outsideHostIds,
    outsideInView,
    filteredOutsideEdges,
    outsideLinks,
    outsideLinkByCarrier,
    legs,
    legsByHostId,
    legsByBubble,
    legend,
    nodesByHostId,
    hostsById,
    connectionsById,
    layoutVersion,
    layoutWake,
    advanceLayout,
    settleLayout,
    disturbLayout,
    flushLayout,
    dragBubble,
    dropBubble,
    selectedNodeIds,
    selectedLinkKeys,
    selectedNodeId,
    selectedEdgeId,
    selectedLinkKey,
    selectedOutside,
    selectionCount,
    selectedSeveral,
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
    dropNode,
    toggleFamily,
    toggleBand,
    selectNode,
    selectEdge,
    selectLink,
    toggleNode,
    toggleLink,
    selectOutside,
    openOutsideAddress,
    clearSelection,
    reset,
    focusTarget,
    focus,
    fitRequest,
  }
})
