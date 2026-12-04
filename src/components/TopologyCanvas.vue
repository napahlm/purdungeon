<script setup lang="ts">
import { ref, computed, watch, nextTick, onMounted, onUnmounted } from 'vue'
import Konva from 'konva'
import { useCanvas } from '@/composables/useCanvas'
import { pairKey, useTopologyStore, type OutsideSelection } from '@/stores/topology'
import { useHighlightsStore } from '@/stores/highlights'
import { useBubbleEditStore } from '@/stores/bubbleEdit'
import { useAppStore } from '@/stores/app'
import { useTimelineStore } from '@/stores/timeline'
import { FINDINGS_PANEL_WIDTH, FINDINGS_RAIL_WIDTH, LEGEND_WIDTH } from '@/ui/layout'
import { createNodeGroup, updateNodeGroup, type NodeEmphasis } from '@/canvas/CanvasNode'
import {
  badgeOpacity,
  createLinkLine,
  updateLinkLine,
  createLinkBadge,
  updateLinkBadge,
  moveLinkBadge,
  type LinkEmphasis,
} from '@/canvas/CanvasLink'
import { createRouteLine, updateRouteLine } from '@/canvas/CanvasRoute'
import { createBubbleGroup, moveBubbleGroup, updateBubbleGroup } from '@/canvas/CanvasBubble'
import { createLeg, updateLeg } from '@/canvas/CanvasLeg'
import { createOutsideGroup, updateOutsideGroup } from '@/canvas/CanvasOutside'
import { onPress } from '@/canvas/press'
import { bowedCurve, changedBows, computeBows, type BowLink, type BowObstacle } from '@/canvas/bows'
import type {
  CanvasLeg,
  CanvasLink,
  CanvasNode,
  CanvasRoute,
  DrawnLink,
  LayoutChanges,
  OutsideLink,
} from '@/types/canvas'
import { UI, FONTS } from '@/ui/tokens'
import BubbleEditor from './BubbleEditor.vue'

const containerRef = ref<HTMLDivElement | null>(null)
const {
  stage,
  backLayer,
  mainLayer,
  scale,
  fitToContent,
  isAsFitted,
  bringIntoView,
  zoomBy,
  reducedMotion,
} = useCanvas(containerRef, { fit: () => fitView() })

const topology = useTopologyStore()
const highlights = useHighlightsStore()
const bubbleEdit = useBubbleEditStore()
const appStore = useAppStore()
const timelineStore = useTimelineStore()

// Filters or the time window can hide the whole graph - say so instead of
// showing an unexplained blank canvas.
const allHidden = computed(() => topology.nodes.length > 0 && topology.filteredNodes.length === 0)

function showEverything() {
  topology.hiddenFamilies = new Set()
  topology.hiddenBands = new Set()
  topology.crossZoneOnly = false
  timelineStore.resetFilter()
}

const nodeGroups = new Map<number, Konva.Group>()
// Links between devices and the lines to the Outside node, by their keys.
const linkLines = new Map<string, Konva.Line>()
const linkBadges = new Map<string, Konva.Label>()
const routeLines = new Map<string, Konva.Line>()
const bubbleGroups = new Map<string, Konva.Group>()
const legGroups = new Map<string, Konva.Group>()
// Everything outside the site, while it is folded into one node. It is a
// bubble to the layout and drawn among the devices: lines end under it.
let outsideGroup: Konva.Group | null = null

// Sub-groups keep z-order stable while the diff adds and removes children.
// Behind everything, the Purdue view's bands or the network view's bubbles;
// above them traced routes under links under legs under badges under nodes.
// A leg lies over the links: the traffic between two networks runs through
// the gap their router sits in, and must not bury what ties it to them.
let bandsGroup: Konva.Group | null = null
let bubblesGroup: Konva.Group | null = null
let routesGroup: Konva.Group | null = null
let linksGroup: Konva.Group | null = null
let legsGroup: Konva.Group | null = null
let badgesGroup: Konva.Group | null = null
let nodesGroup: Konva.Group | null = null

function ensureGroups(main: Konva.Layer, back: Konva.Layer) {
  if (linksGroup) return
  bandsGroup = new Konva.Group({ listening: false })
  bubblesGroup = new Konva.Group()
  back.add(bandsGroup, bubblesGroup)
  routesGroup = new Konva.Group({ listening: false })
  linksGroup = new Konva.Group()
  legsGroup = new Konva.Group({ listening: false })
  badgesGroup = new Konva.Group({ listening: false })
  nodesGroup = new Konva.Group()
  main.add(routesGroup, linksGroup, legsGroup, badgesGroup, nodesGroup)
}

// Labels are unreadable when zoomed far out; hiding them keeps the far view
// clean and skips rasterizing hundreds of tiny text nodes.
const LABEL_MIN_SCALE = 0.45
let labelsVisible = true

// A bubble's label is the landmark of the far view, so it is drawn larger
// as the view zooms out: at a steady size on screen down to half scale, and
// shrinking with the view from there. In steps, so that a pinch does not
// lay every label out again on every event.
const BUBBLE_LABEL_MAX_SCALE = 2
function bubbleLabelScale(viewScale: number): number {
  const wanted = Math.max(1, Math.min(BUBBLE_LABEL_MAX_SCALE, 1 / viewScale))
  return Math.round(wanted * 10) / 10
}
let labelScale = 1

// Bands run well past the outermost device so panning never finds their edge;
// the band labels sit a fixed distance left of the devices, inside the fitted
// view.
const BAND_OVERHANG = 2400
const BAND_LABEL_INSET = 130

// ── How far lines bow ────────────────────────────────────────────────────

// A line between two devices is straight unless a device sits in its way or
// other lines leave one of its devices on top of it (`canvas/bows.ts`). What
// is in a line's way changes when any device moves, not only its own, so the
// bows are worked out for the whole picture whenever it has moved, and the
// lines whose bow changed are drawn again.
let bows: Map<string, number> = new Map()
// What each key is the line of. A route and a link between the same two
// devices share a key, and a bow.
const bowLinks = new Map<string, CanvasLink>()
const bowOutside = new Map<string, OutsideLink>()
const bowRoutes = new Map<string, CanvasRoute>()

/** The id the Outside node goes by among the devices lines keep clear of. */
const OUTSIDE_ID = -1
/** How far a line that is not its own keeps from the Outside node's centre:
 *  its globe and the name under it. */
const OUTSIDE_CLEARANCE = 46

/** The two devices of a link or a route, lower id first: its line bows the
 *  same way whichever conversation it was built from. */
function endsOf(ends: { source: CanvasNode; target: CanvasNode }): [CanvasNode, CanvasNode] {
  return ends.source.host.id < ends.target.host.id
    ? [ends.source, ends.target]
    : [ends.target, ends.source]
}

/** Work the bows out anew. Returns the keys of the lines whose bow changed
 *  by enough to see. */
function refreshBows(): string[] {
  const lines: BowLink[] = []
  bowLinks.clear()
  bowOutside.clear()
  bowRoutes.clear()
  const between = (key: string, pair: { source: CanvasNode; target: CanvasNode }) => {
    const [from, to] = endsOf(pair)
    lines.push({
      key,
      a: { id: from.host.id, x: from.x, y: from.y },
      b: { id: to.host.id, x: to.x, y: to.y },
    })
  }
  for (const link of topology.links) {
    bowLinks.set(link.key, link)
    between(link.key, link)
  }
  for (const route of topology.routes) {
    if (!bowLinks.has(route.key)) between(route.key, route)
    bowRoutes.set(route.key, route)
  }
  const obstacles: BowObstacle[] = []
  for (const node of topology.filteredNodes) {
    obstacles.push({ id: node.host.id, x: node.x, y: node.y })
  }
  const outside = topology.outside
  if (outside) {
    obstacles.push({ id: OUTSIDE_ID, x: outside.x, y: outside.y, r: OUTSIDE_CLEARANCE })
    for (const link of topology.outsideLinks) {
      bowOutside.set(link.key, link)
      lines.push({
        key: link.key,
        a: { id: link.carrier.host.id, x: link.carrier.x, y: link.carrier.y },
        b: { id: OUTSIDE_ID, x: outside.x, y: outside.y },
      })
    }
  }
  const next = computeBows(lines, obstacles, bows)
  const changed = changedBows(bows, next)
  bows = next
  return changed
}

/** Draw again every line whose bow changed, wherever its own devices are. */
function settleBows() {
  for (const key of refreshBows()) {
    const link = bowLinks.get(key)
    if (link) repointLink(link)
    const out = bowOutside.get(key)
    if (out) repointOutsideLink(out)
    const route = bowRoutes.get(key)
    if (route) repointRoute(route)
  }
}

/** The curve a link or a route takes between its two devices. */
function curveOf(ends: { key: string; source: CanvasNode; target: CanvasNode }): number[] {
  const [from, to] = endsOf(ends)
  return bowedCurve(from, to, bows.get(ends.key) ?? 0)
}

/** The curve of a line to the Outside node. Its lines are only in view
 *  while the node is. */
function outsideCurveOf(link: OutsideLink): number[] {
  return bowedCurve(link.carrier, topology.outside ?? link.carrier, bows.get(link.key) ?? 0)
}

function bandBounds() {
  let minX = Infinity
  let maxX = -Infinity
  for (const node of topology.nodes) {
    if (node.x < minX) minX = node.x
    if (node.x > maxX) maxX = node.x
  }
  if (!Number.isFinite(minX)) {
    minX = 0
    maxX = 0
  }
  const height = topology.bands.length * (topology.bands[0]?.height ?? 220)
  return { minX, maxX, height }
}

/** The rect that holds everything drawn, for fitting the view to. */
function contentBounds(): { x: number; y: number; width: number; height: number } {
  if (topology.bubbles.length === 0) {
    const { minX, maxX, height } = bandBounds()
    return {
      x: minX - BAND_LABEL_INSET - 24,
      y: -40,
      width: maxX - minX + BAND_LABEL_INSET + 24 + 80,
      height: height + 80,
    }
  }
  let minX = Infinity
  let minY = Infinity
  let maxX = -Infinity
  let maxY = -Infinity
  const take = (x: number, y: number, reach: number) => {
    minX = Math.min(minX, x - reach)
    minY = Math.min(minY, y - reach)
    maxX = Math.max(maxX, x + reach)
    maxY = Math.max(maxY, y + reach)
  }
  // A bubble's label rides on top of its rim.
  for (const bubble of topology.shownBubbles) take(bubble.x, bubble.y, bubble.r + 12)
  for (const node of topology.filteredNodes) if (node.ties) take(node.x, node.y, 60)
  if (!Number.isFinite(minX)) return { x: 0, y: 0, width: 0, height: 0 }
  return { x: minX, y: minY, width: maxX - minX, height: maxY - minY }
}

function renderBands() {
  const group = bandsGroup
  if (!group) return
  group.destroyChildren()
  if (topology.bands.length === 0) return

  const { minX, maxX } = bandBounds()
  const x = minX - BAND_OVERHANG
  const width = maxX - minX + BAND_OVERHANG * 2
  const labelX = minX - BAND_LABEL_INSET

  const counts = new Map<string, number>()
  for (const node of topology.filteredNodes) {
    counts.set(node.bandKey, (counts.get(node.bandKey) ?? 0) + 1)
  }

  for (const band of topology.bands) {
    // A faint wash of the band's colour, so the bands read as zones even where
    // no device sits, alternating so neighbouring bands stay distinct.
    group.add(
      new Konva.Rect({
        x,
        y: band.y,
        width,
        height: band.height,
        fill: band.color,
        opacity: band.index % 2 === 1 ? 0.06 : 0.035,
      }),
    )

    // The control/IT boundary is the line a consultant draws first; mark it
    // instead of a plain band edge.
    if (band.boundaryAbove) {
      group.add(
        new Konva.Line({
          points: [x, band.y, x + width, band.y],
          stroke: UI.warn,
          strokeWidth: 1.2,
          dash: [7, 5],
          opacity: 0.6,
        }),
      )
      group.add(
        new Konva.Text({
          x: labelX,
          y: band.y - 16,
          text: 'IT / OT BOUNDARY',
          fontSize: 9,
          letterSpacing: 1.2,
          fontFamily: FONTS.sans,
          fill: UI.warn,
          opacity: 0.85,
        }),
      )
    } else {
      group.add(
        new Konva.Line({
          points: [x, band.y, x + width, band.y],
          stroke: UI.bandLine,
          strokeWidth: 1,
        }),
      )
    }

    // Accent bar, name and device count at the label edge. A zone heading is
    // set in spaced capitals.
    group.add(
      new Konva.Rect({
        x: labelX - 12,
        y: band.y + 16,
        width: 3,
        height: band.height - 32,
        cornerRadius: 1.5,
        fill: band.color,
        opacity: 0.85,
      }),
    )
    group.add(
      new Konva.Text({
        x: labelX,
        y: band.y + 16,
        text: band.label.toUpperCase(),
        fontSize: 10,
        letterSpacing: 1.2,
        fontFamily: FONTS.sans,
        fill: band.color,
      }),
    )
    const n = counts.get(band.key) ?? 0
    group.add(
      new Konva.Text({
        x: labelX,
        y: band.y + 32,
        text: `${n} ${n === 1 ? 'device' : 'devices'}`,
        fontSize: 10,
        fontFamily: FONTS.sans,
        fill: UI.textMuted,
      }),
    )
  }
}

/** A failed write of a highlight is the highlights store's to recover from
 *  (it reads the list back); here it only must not go unhandled. */
function noteFailure(e: unknown) {
  console.warn('failed to change the highlight', e)
}

const nodeCallbacks = {
  onDragMove(hostId: number, x: number, y: number) {
    // Carrying the only device of a bubble carries the bubble, which moves
    // more than the one node.
    const carried = topology.moveNode(hostId, x, y)
    if (carried) {
      applyChanges(carried)
    } else {
      // Carried across other lines, it is in their way while it is there.
      settleBows()
      repointAround(hostId)
    }
    const node = topology.nodesByHostId.get(hostId)
    return node ? { x: node.x, y: node.y } : { x, y }
  },
  onDragEnd(hostId: number) {
    topology.dropNode(hostId)
  },
  onClick(hostId: number, toggle: boolean) {
    // While a highlight is being put together, a click puts the device in
    // it or takes it out, whatever keys are held.
    const editing = highlights.editingId
    if (editing !== null) {
      highlights.toggleHost(editing, hostId).catch(noteFailure)
      return
    }
    if (toggle) topology.toggleNode(hostId)
    else topology.selectNode(hostId === topology.selectedNodeId ? null : hostId)
  },
}

function onLinkClick(key: string, toggle: boolean) {
  const editing = highlights.editingId
  if (editing !== null) {
    const link = topology.links.find((l) => l.key === key)
    if (link) {
      highlights.toggleLink(editing, link.source.host.id, link.target.host.id).catch(noteFailure)
    }
    return
  }
  if (toggle) topology.toggleLink(key)
  else topology.selectLink(key === topology.selectedLinkKey ? null : key)
}

/**
 * A click on the Outside node (`all`) or on the line of one device to it.
 * Neither can be part of a selection of several or of a highlight, so a
 * click that would add to the devices and links selected leaves them be; any
 * other opens the node's panel, also while a highlight is being added to.
 */
function onOutsideClick(what: OutsideSelection, toggle: boolean) {
  if (toggle && topology.selectionCount > 0) return
  topology.selectOutside(what === topology.selectedOutside ? null : what)
}

function onOutsideLinkClick(key: string, toggle: boolean) {
  const link = topology.outsideLinks.find((l) => l.key === key)
  if (link) onOutsideClick(link.carrier.host.id, toggle)
}

const outsideCallbacks = {
  onDragMove(x: number, y: number) {
    const outside = topology.outside
    if (outside) applyChanges(topology.dragBubble(outside.key, x, y))
  },
  onDragEnd() {
    topology.dropBubble()
  },
  onClick(toggle: boolean) {
    onOutsideClick('all', toggle)
  },
}

/** A plain click on empty canvas clears the selection. One with a key held
 *  that adds to it was aimed at something and missed: what was collected so
 *  far stays. */
function onEmptyClick(toggle: boolean) {
  if (!toggle) topology.clearSelection()
}

const bubbleCallbacks = {
  onDragStart() {
    // Nothing under the pointer matters while a bubble is carried, and
    // without its hit graph the layer above redraws in half the time.
    mainLayer.value?.listening(false)
  },
  onDragMove(key: string, x: number, y: number) {
    applyChanges(topology.dragBubble(key, x, y))
  },
  onDragEnd() {
    mainLayer.value?.listening(true)
    topology.dropBubble()
  },
  // A click on a bubble's disc is a click on empty canvas.
  onClick: onEmptyClick,
  onCollapse() {
    topology.setCollapseExternal(true)
  },
  // A click on a network's title names and colours it, right there.
  onEdit(key: string) {
    bubbleEdit.begin(key, 'title')
  },
}

/**
 * Reconcile the Konva scene with the store: create what's new, keep what
 * stayed, destroy what's gone. Filter and timeline changes, and the
 * once-a-second refresh of a live capture, touch only the delta - never a
 * full teardown, which would flash the scene.
 */
function syncGraph() {
  const main = mainLayer.value
  const back = backLayer.value
  if (!main || !back) return
  ensureGroups(main, back)

  const liveBubbles = new Set<string>()
  for (const bubble of topology.shownBubbles) {
    // Folded, the outside is drawn as a node, below.
    if (bubble.fold === 'folded') continue
    liveBubbles.add(bubble.key)
    if (!bubbleGroups.has(bubble.key)) {
      const group = createBubbleGroup(bubble, bubbleCallbacks)
      bubblesGroup!.add(group)
      bubbleGroups.set(bubble.key, group)
    }
  }
  for (const [key, group] of bubbleGroups) {
    if (!liveBubbles.has(key)) {
      retire(group)
      bubbleGroups.delete(key)
    }
  }

  const liveLegs = new Set<string>()
  for (const leg of topology.legs) {
    liveLegs.add(leg.key)
    // A leg is solid or dashed by its kind, which can change as more is
    // learnt about a device: then it is drawn anew.
    const existing = legGroups.get(leg.key)
    if (existing && existing.getAttr('kind') !== leg.kind) {
      existing.destroy()
      legGroups.delete(leg.key)
    }
    if (!legGroups.has(leg.key)) {
      const group = createLeg(leg)
      group.setAttr('kind', leg.kind)
      legsGroup!.add(group)
      legGroups.set(leg.key, group)
    }
  }
  for (const [key, group] of legGroups) {
    if (!liveLegs.has(key)) {
      group.destroy()
      legGroups.delete(key)
    }
  }

  // The lines are drawn by their bows, and those are of this picture.
  refreshBows()
  const liveLinks = new Set<string>()
  const drawLink = (link: DrawnLink, points: () => number[], onClick: typeof onLinkClick) => {
    liveLinks.add(link.key)
    if (!linkLines.has(link.key)) {
      const line = createLinkLine(link, points(), { onClick })
      linksGroup!.add(line)
      linkLines.set(link.key, line)
    }
    const badge = linkBadges.get(link.key)
    if (link.conversationCount > 1 && !badge) {
      const created = createLinkBadge(link, points())
      badgesGroup!.add(created)
      linkBadges.set(link.key, created)
    } else if (link.conversationCount <= 1 && badge) {
      badge.destroy()
      linkBadges.delete(link.key)
    }
  }
  for (const link of topology.links) drawLink(link, () => curveOf(link), onLinkClick)
  for (const link of topology.outsideLinks) {
    drawLink(link, () => outsideCurveOf(link), onOutsideLinkClick)
  }
  for (const [key, line] of linkLines) {
    if (!liveLinks.has(key)) {
      line.destroy()
      linkLines.delete(key)
    }
  }
  for (const [key, badge] of linkBadges) {
    if (!liveLinks.has(key)) {
      badge.destroy()
      linkBadges.delete(key)
    }
  }

  const liveRoutes = new Set<string>()
  for (const route of topology.routes) {
    liveRoutes.add(route.key)
    if (!routeLines.has(route.key)) {
      const line = createRouteLine(route, curveOf(route))
      routesGroup!.add(line)
      routeLines.set(route.key, line)
    }
  }
  for (const [key, line] of routeLines) {
    if (!liveRoutes.has(key)) {
      line.destroy()
      routeLines.delete(key)
    }
  }

  const liveNodes = new Set<number>()
  for (const node of topology.filteredNodes) {
    liveNodes.add(node.host.id)
    // A changed shape kind, outline style (external, or scanned-only until a
    // capture sees it), color (a role/level override, or a switch of view) or
    // label (a name learnt from a stitched file) rebuilds the group; position
    // and highlight changes update in place.
    const visual = `${node.shape}|${node.dashed}|${node.hollow}|${node.color}|${node.label}|${node.sublabel ?? ''}`
    const existing = nodeGroups.get(node.host.id)
    if (existing && existing.getAttr('visualKey') !== visual) {
      retire(existing)
      nodeGroups.delete(node.host.id)
    }
    if (!nodeGroups.has(node.host.id)) {
      const group = createNodeGroup(node, nodeCallbacks)
      group.setAttr('visualKey', visual)
      group.findOne('.node-label')?.visible(labelsVisible)
      nodesGroup!.add(group)
      nodeGroups.set(node.host.id, group)
    }
  }
  for (const [id, group] of nodeGroups) {
    if (!liveNodes.has(id)) {
      retire(group)
      nodeGroups.delete(id)
    }
  }

  const outside = topology.outside
  if (outside && !outsideGroup) {
    outsideGroup = createOutsideGroup(outside, outsideCallbacks)
    nodesGroup!.add(outsideGroup)
  } else if (!outside && outsideGroup) {
    retire(outsideGroup)
    outsideGroup = null
  }

  renderBands()
  updateStyles()
}

/** Take a bubble or a device off the canvas. If it is being carried, the
 *  drag is ended first, so the layout is told it was let go. */
function retire(group: Konva.Group) {
  if (group.isDragging()) group.stopDrag()
  group.destroy()
}

// What follows moves things without restyling them: it runs for every device
// the layout moves in every frame, and how a link or a leg looks does not
// change with where it is.

function repoint(key: string, points: () => number[]) {
  const line = linkLines.get(key)
  const badge = linkBadges.get(key)
  if (!line && !badge) return
  const at = points()
  line?.points(at)
  if (badge) moveLinkBadge(badge, at)
}

function repointLink(link: CanvasLink) {
  repoint(link.key, () => curveOf(link))
}

function repointOutsideLink(link: OutsideLink) {
  repoint(link.key, () => outsideCurveOf(link))
}

function repointRoute(route: CanvasRoute) {
  routeLines.get(route.key)?.points(curveOf(route))
}

function repointLeg(leg: CanvasLeg) {
  const group = legGroups.get(leg.key)
  if (group) updateLeg(group, leg, group.getAttr('dimmed') === true)
}

/** Re-point what hangs off one device that moved. */
function repointAround(hostId: number) {
  for (const link of topology.linksByHostId.get(hostId) ?? []) repointLink(link)
  const out = topology.outsideLinkByCarrier.get(hostId)
  if (out) repointOutsideLink(out)
  for (const route of topology.routesByHostId.get(hostId) ?? []) repointRoute(route)
  for (const leg of topology.legsByHostId.get(hostId) ?? []) repointLeg(leg)
}

// The links and routes re-pointed in the pass under way: one between two
// devices that both moved is done once, not twice.
const repointed = new Set<string>()

/**
 * Move what the bubble layout moved, and nothing else: the bubbles and
 * devices it names, and the links, routes and legs that end at them. Konva
 * redraws once per frame however many of them there are.
 */
function applyChanges(changes: LayoutChanges, settle = true) {
  if (changes.bubbles.length === 0 && changes.nodes.length === 0) return
  const linksOf = topology.linksByHostId
  const outsideLinkOf = topology.outsideLinkByCarrier
  const routesOf = topology.routesByHostId
  const legsOf = topology.legsByHostId
  const legsAt = topology.legsByBubble
  repointed.clear()
  for (const bubble of changes.bubbles) {
    if (bubble.fold === 'folded') {
      // The Outside node moved: so does the far end of every line to it.
      outsideGroup?.position({ x: bubble.x, y: bubble.y })
      for (const link of topology.outsideLinks) {
        repointed.add(link.key)
        repointOutsideLink(link)
      }
    } else {
      const group = bubbleGroups.get(bubble.key)
      if (group) moveBubbleGroup(group, bubble)
    }
    for (const leg of legsAt.get(bubble.key) ?? []) repointLeg(leg)
  }
  for (const node of changes.nodes) {
    const id = node.host.id
    nodeGroups.get(id)?.position({ x: node.x, y: node.y })
    for (const link of linksOf.get(id) ?? []) {
      if (repointed.has(link.key)) continue
      repointed.add(link.key)
      repointLink(link)
    }
    const out = outsideLinkOf.get(id)
    if (out && !repointed.has(out.key)) repointOutsideLink(out)
    for (const route of routesOf.get(id) ?? []) {
      // A route and a link between the same two devices share a key.
      const key = `route ${route.key}`
      if (repointed.has(key)) continue
      repointed.add(key)
      repointRoute(route)
    }
    for (const leg of legsOf.get(id) ?? []) repointLeg(leg)
  }
  // A device that moved may have moved into another line's way, or out of it.
  if (settle) settleBows()
}

// ── The bubble layout's loop ─────────────────────────────────────────────

// The layout steps at a fixed sixty a second whatever the display's rate:
// time owed is paid off in whole steps, a few a frame at most.
const STEP_MS = 1000 / 60
const MAX_STEPS_PER_FRAME = 3
let frame = 0
let lastFrame = 0
let owed = 0

/** Start the loop if it is not running. It stops by itself when the layout
 *  comes to rest, and then does no work at all until it is woken again. */
function runLayout() {
  if (frame !== 0) return
  if (reducedMotion()) {
    applyChanges(topology.settleLayout())
    layoutRested()
    return
  }
  lastFrame = performance.now()
  owed = 0
  frame = requestAnimationFrame(tick)
}

function tick(now: number) {
  frame = 0
  owed = Math.min(owed + Math.max(0, now - lastFrame), STEP_MS * MAX_STEPS_PER_FRAME)
  lastFrame = now
  let moving = true
  while (moving && owed >= STEP_MS) {
    owed -= STEP_MS
    const changes = topology.advanceLayout()
    // The bows are worked out once for the frame, below, not once a step.
    applyChanges(changes, false)
    moving = changes.moving
  }
  settleBows()
  if (moving) frame = requestAnimationFrame(tick)
  else layoutRested()
}

/** A bubble that changed size has a different width for its label. And a
 *  picture that changed shape is framed now that it has its shape. */
function layoutRested() {
  updateBubbles()
  if (fitOwed) {
    fitOwed = false
    fitView()
  }
}

// The whole picture was asked to be framed again (the outside opened into a
// bubble). Not before the layout has made room for it: framed at once, the
// view would hold the bubbles where they no longer are.
let fitOwed = false

// ── Emphasis ─────────────────────────────────────────────────────────────

/** How each drawn device stands, kept for what follows it: its legs, and
 *  the routes that end at it. */
const emphasisOf = new Map<number, NodeEmphasis>()

function isLit(hostId: number): boolean {
  const emphasis = emphasisOf.get(hostId)
  return emphasis === 'highlight' || emphasis === 'match'
}

/** Restyle one line and the badge on it. */
function styleLink(
  link: DrawnLink,
  points: number[],
  selected: boolean,
  emphasis: LinkEmphasis,
  carrying: boolean,
) {
  const line = linkLines.get(link.key)
  if (line) updateLinkLine(line, link, points, selected, emphasis, carrying)
  const badge = linkBadges.get(link.key)
  if (badge) {
    updateLinkBadge(badge, link, points)
    badge.opacity(badgeOpacity(emphasis))
  }
}

/**
 * Restyle everything for the highlight, search, finding and selection in
 * force. They compose, the strongest winning where several apply to one
 * thing: in the highlight being shown, then matching the search, then
 * named by the finding, then greyed out. Anything none of them is about
 * steps back while one of them is on. (What is hidden is not here at all.)
 */
function updateStyles() {
  const searching = topology.searchQuery.trim().length > 0
  const matched = topology.matchedNodeIds
  const matchedLinks = topology.matchedLinkKeys
  const finding = topology.activeFinding
  const findingHosts = new Set(finding?.host_ids ?? [])
  const findingConns = new Set(finding?.connection_ids ?? [])
  const highlighting = highlights.active !== null
  const inHighlight = highlights.activeHostIds
  const linksInHighlight = highlights.activeLinkKeys
  const selectedNodes = topology.selectedNodeIds
  const selectedLinks = topology.selectedLinkKeys
  const outsideLinks = topology.outsideLinks

  // A pair of a highlighted connection may be a device and an address
  // folded into the Outside node: then the line that carries it is the
  // connection's.
  const outsideInHighlight = (link: OutsideLink) =>
    link.edges.filter((e) => linksInHighlight.has(pairKey(e.inside.host.id, e.outside.id)))

  // The two ends of a highlighted connection are part of the picture, also
  // when the devices themselves were not picked.
  const highlightEnds = new Set<number>()
  let outsideIsEnd = false
  if (highlighting) {
    for (const link of topology.links) {
      if (!linksInHighlight.has(link.key)) continue
      highlightEnds.add(link.source.host.id)
      highlightEnds.add(link.target.host.id)
    }
    for (const link of outsideLinks) {
      for (const edge of outsideInHighlight(link)) {
        highlightEnds.add(edge.inside.host.id)
        highlightEnds.add(link.carrier.host.id)
        outsideIsEnd = true
      }
    }
  }

  // What the one device selected said travels over its links, and to the
  // outside over the line of whichever device carries it there. Those lines
  // stand out, and the device they leave the site through is marked. The
  // same goes for an outside address whose panel is open.
  const own = topology.selectedNodeId
  const carrying = new Set<string>()
  const waysOut = new Set<number>()
  if (own !== null) {
    for (const link of topology.linksByHostId.get(own) ?? []) carrying.add(link.key)
    for (const link of outsideLinks) {
      if (!link.edges.some((e) => e.inside.host.id === own || e.outside.id === own)) continue
      carrying.add(link.key)
      if (link.carrier.host.id !== own) waysOut.add(link.carrier.host.id)
    }
  }

  const nodesFocused = highlighting || searching || findingHosts.size > 0
  const bubblesInPicture = new Set<string>()
  emphasisOf.clear()
  for (const node of topology.filteredNodes) {
    const id = node.host.id
    let emphasis: NodeEmphasis = 'none'
    if (highlighting && inHighlight.has(id)) emphasis = 'highlight'
    else if (searching && matched.has(id)) emphasis = 'match'
    else if (findingHosts.has(id)) emphasis = 'match'
    else if (highlightEnds.has(id)) emphasis = 'none'
    else if (nodesFocused) emphasis = 'dim'
    else if (waysOut.has(id)) emphasis = 'match'
    else if (node.dimmed) emphasis = 'greyed'
    emphasisOf.set(id, emphasis)
    if (emphasis === 'highlight' || highlightEnds.has(id)) {
      if (!node.ties) bubblesInPicture.add(node.bandKey)
      else for (const tie of node.ties) if (tie.kind === 'member') bubblesInPicture.add(tie.bubble)
    }
    const group = nodeGroups.get(id)
    if (group) updateNodeGroup(group, node, selectedNodes.has(id), emphasis)
  }

  const linksFocused = highlighting || searching || findingConns.size > 0
  for (const link of topology.links) {
    let emphasis: LinkEmphasis = 'none'
    if (highlighting && linksInHighlight.has(link.key)) emphasis = 'highlight'
    else if (searching && matchedLinks.has(link.key)) emphasis = 'lit'
    else if (link.edges.some((e) => findingConns.has(e.connection.id))) emphasis = 'lit'
    else if (linksFocused) emphasis = 'faded'
    else if (link.dimmed) emphasis = 'greyed'
    styleLink(link, curveOf(link), selectedLinks.has(link.key), emphasis, carrying.has(link.key))
  }

  for (const link of outsideLinks) {
    let emphasis: LinkEmphasis = 'none'
    if (highlighting && outsideInHighlight(link).length > 0) emphasis = 'highlight'
    else if (searching && matchedLinks.has(link.key)) emphasis = 'lit'
    else if (link.edges.some((e) => findingConns.has(e.connection.id))) emphasis = 'lit'
    else if (linksFocused) emphasis = 'faded'
    else if (link.dimmed) emphasis = 'greyed'
    const selected = topology.selectedOutside === link.carrier.host.id
    styleLink(link, outsideCurveOf(link), selected, emphasis, carrying.has(link.key))
  }

  // The Outside node stands the way a device would for any one of the
  // addresses folded into it: in the highlight, matched, named by the
  // finding. It is greyed only when every one of them is.
  let anyHighlighted = false
  let anyMatched = false
  let allGreyed = topology.outsideHosts.length > 0
  for (const host of topology.outsideHosts) {
    if (highlighting && inHighlight.has(host.id)) anyHighlighted = true
    if ((searching && matched.has(host.id)) || findingHosts.has(host.id)) anyMatched = true
    if (host.display !== 'dimmed') allGreyed = false
  }
  let standing: NodeEmphasis = 'none'
  if (anyHighlighted) standing = 'highlight'
  else if (anyMatched) standing = 'match'
  else if (outsideIsEnd) standing = 'none'
  else if (nodesFocused) standing = 'dim'
  else if (allGreyed) standing = 'greyed'
  outsideStanding = {
    emphasis: standing,
    // Selected itself, or standing for the address whose panel is open.
    selected:
      topology.selectedOutside === 'all' || (own !== null && topology.outsideHostIds.has(own)),
  }
  updateOutside()

  // A route stays lit only between two devices the highlight, search or
  // finding is about; otherwise it steps back with everything else. With
  // none of them on, it steps back with a greyed-out device.
  for (const route of topology.routes) {
    const line = routeLines.get(route.key)
    if (!line) continue
    const dimmed = nodesFocused
      ? !(isLit(route.source.host.id) && isLit(route.target.host.id))
      : route.dimmed
    line.setAttr('dimmed', dimmed)
    updateRouteLine(line, route, curveOf(route), dimmed)
  }

  // A leg follows its device.
  for (const leg of topology.legs) {
    const group = legGroups.get(leg.key)
    if (!group) continue
    const emphasis = emphasisOf.get(leg.node.host.id)
    const dimmed = emphasis === 'dim' || emphasis === 'greyed'
    group.setAttr('dimmed', dimmed)
    updateLeg(group, leg, dimmed)
  }

  updateBubbles(highlighting ? bubblesInPicture : null)
}

// The bubbles a showing highlight has devices in; null while none is showing.
let pictured: Set<string> | null = null

/** Set each bubble's label and colour, and step back those a highlight has
 *  nothing in. A bubble being edited shows the colour tried on it, and
 *  gives the place of its label to the editor when that is where it is. */
function updateBubbles(inPicture: Set<string> | null = pictured) {
  pictured = inPicture
  const edit = bubbleEdit.open
  for (const bubble of topology.shownBubbles) {
    const group = bubbleGroups.get(bubble.key)
    if (!group) continue
    const count = topology.bubbleCounts.get(bubble.key) ?? 0
    const dimmed = inPicture !== null && !inPicture.has(bubble.key)
    const renamed = edit?.place === 'title' && edit.key === bubble.key
    const color = bubbleEdit.colorOf(bubble)
    updateBubbleGroup(group, bubble, count, dimmed, labelScale, color, renamed)
  }
}

// How the Outside node stands, as `updateStyles` last worked it out: its
// label is laid out again when the view zooms, which changes none of this.
let outsideStanding: { emphasis: NodeEmphasis; selected: boolean } = {
  emphasis: 'none',
  selected: false,
}

/** Set what the Outside node says and how it stands. */
function updateOutside() {
  const outside = topology.outside
  if (!outside || !outsideGroup) return
  const count = topology.bubbleCounts.get(outside.key) ?? 0
  const { emphasis, selected } = outsideStanding
  updateOutsideGroup(outsideGroup, outside, count, selected, emphasis, labelScale)
}

// ── Naming and colouring a bubble ────────────────────────────────────────

// The editor opens over the title it edits: its field stands where the name
// is, and the swatches hang below, inside the bubble. It is HTML over the
// canvas, so it is put there in the window's pixels, and kept there: the
// view pans and zooms under it, and during a live capture the bubble moves
// and grows.
const editorBox = ref<HTMLElement | null>(null)
const editorAt = ref<{ x: number; y: number } | null>(null)
// The editor's size before it has been measured, and from its top edge to
// the middle of its field (its border, its padding, half the field).
const EDITOR_WIDTH = 226
const EDITOR_HEIGHT = 66
const EDITOR_FIELD_CENTRE = 23
// It keeps this far from the edges of the canvas, where it stays when the
// title it belongs to is out of view: what was typed is not lost to a pan.
const EDITOR_MARGIN = 8
let editorFrame = 0

function placeEditor() {
  const edit = bubbleEdit.open
  const s = stage.value
  const el = containerRef.value
  if (!edit || edit.place !== 'title' || !s || !el) return
  const bubble = topology.bubbles.find((b) => b.key === edit.key)
  if (!bubble) return
  const zoom = s.scaleX()
  const titleX = s.x() + bubble.x * zoom
  const titleY = s.y() + (bubble.y - bubble.r) * zoom
  const width = editorBox.value?.offsetWidth || EDITOR_WIDTH
  const height = editorBox.value?.offsetHeight || EDITOR_HEIGHT
  // Whole pixels, or its text would blur. Clear of the sidebar, which lies
  // over the canvas on the left, unless that would put it past the canvas's
  // other edge: there it would be cut off, and over the sidebar it is not.
  const within = (value: number, min: number, max: number) =>
    Math.round(Math.max(EDITOR_MARGIN, Math.min(max, Math.max(min, value))))
  const x = within(
    titleX - width / 2,
    insetLeft() + EDITOR_MARGIN,
    el.clientWidth - width - EDITOR_MARGIN,
  )
  const y = within(
    titleY - EDITOR_FIELD_CENTRE,
    EDITOR_MARGIN,
    el.clientHeight - height - EDITOR_MARGIN,
  )
  if (editorAt.value?.x !== x || editorAt.value?.y !== y) editorAt.value = { x, y }
}

/** Keep the editor on its title for as long as it is open. Everything that
 *  moves the title (a pan, a zoom, a fit, the layout, the window) is seen
 *  here, a frame at a time, and nothing is written while it stays put. */
function followEditor() {
  placeEditor()
  editorFrame = requestAnimationFrame(followEditor)
}

watch(
  () => bubbleEdit.open,
  (edit) => {
    if (editorFrame !== 0) cancelAnimationFrame(editorFrame)
    editorFrame = 0
    editorAt.value = null
    if (edit?.place === 'title') followEditor()
    // The bubble gives up its label and shows the colour being tried, and
    // is itself again after.
    updateBubbles()
  },
)

watch(
  () => bubbleEdit.color,
  () => updateBubbles(),
)

// ── Framing ──────────────────────────────────────────────────────────────

// The findings panel overlays the canvas on the left; frame content into
// the clear area beside it (narrower when it's collapsed to the rail).
function insetLeft(): number {
  return appStore.findingsCollapsed ? FINDINGS_RAIL_WIDTH : FINDINGS_PANEL_WIDTH
}

// The canvas stays mounted behind the capture tab (v-show), where it has no
// size: a fit or a focus requested then would frame nothing. Hold it until
// the canvas is visible again.
let pendingView: (() => void) | null = null
let viewObserver: ResizeObserver | null = null

/** Run a change of view now, or when the canvas next has a size. */
function whenVisible(change: () => void) {
  const el = containerRef.value
  const s = stage.value
  if (!el || !s) return
  if (el.clientWidth === 0 || el.clientHeight === 0) {
    pendingView = change
    return
  }
  pendingView = null
  // useCanvas resizes the stage from its own observer; make sure the change
  // sees the current size whichever observer ran first.
  s.width(el.clientWidth)
  s.height(el.clientHeight)
  change()
}

// The legend floats over the top right corner. Content is framed clear of
// it: beside it or below it, whichever shows the content larger. Before the
// legend has been measured, beside it.
function clearOfLegend(): { right: number; top: number }[] {
  const beside = { right: LEGEND_WIDTH + 24, top: 0 }
  const below = { right: 0, top: appStore.legendHeight + 24 }
  return appStore.legendHeight > 0 ? [beside, below] : [beside]
}

function fitView() {
  whenVisible(() => {
    fitToContent(contentBounds(), insetLeft(), clearOfLegend())
    fittedAt = performance.now()
  })
}

// The legend is measured a moment after what it lists has changed, which
// is a moment after the view was framed for it. So a fit is done once more
// when the legend turns out another size right after one, as long as the
// view is still where the fit put it. Later (a capture finds a network and
// the legend grows a line) the view is left alone, as it is for everything
// a capture finds.
const LEGEND_SETTLES_MS = 600
let fittedAt = -Infinity
watch(
  () => appStore.legendHeight,
  () => {
    if (performance.now() - fittedAt > LEGEND_SETTLES_MS || !isAsFitted()) return
    whenVisible(() => fitToContent(contentBounds(), insetLeft(), clearOfLegend()))
  },
)

/** Room left around devices brought into view, so they do not sit at the
 *  very edge of it. */
const FOCUS_MARGIN = 150

/** Pan and zoom so that these devices are comfortably in view. */
function focusOn(hostIds: number[]) {
  whenVisible(() => {
    let minX = Infinity
    let minY = Infinity
    let maxX = -Infinity
    let maxY = -Infinity
    for (const id of hostIds) {
      // An address folded into the Outside node is where that node is.
      const at =
        topology.nodesByHostId.get(id) ??
        (topology.outsideHostIds.has(id) ? topology.outside : null)
      if (!at) continue
      minX = Math.min(minX, at.x)
      minY = Math.min(minY, at.y)
      maxX = Math.max(maxX, at.x)
      maxY = Math.max(maxY, at.y)
    }
    if (!Number.isFinite(minX)) return
    bringIntoView(
      {
        x: minX - FOCUS_MARGIN,
        y: minY - FOCUS_MARGIN,
        width: maxX - minX + FOCUS_MARGIN * 2,
        height: maxY - minY + FOCUS_MARGIN * 2,
      },
      insetLeft(),
    )
  })
}

// Which layout generation the scene currently shows. Lets the graph watcher
// stand down when a fresh import is about to trigger the layoutVersion
// watcher anyway - without this, every import rendered twice.
let renderedVersion = 0

// The canvas mounts after the capture is imported (v-if in App.vue), so the
// store is already populated and no watcher fires for that initial state -
// draw it now. useCanvas registered its onMounted first, so the stage exists.
onMounted(() => {
  renderedVersion = topology.layoutVersion
  labelScale = bubbleLabelScale(scale.value)
  syncGraph()
  fitView()
  // A layout woken while the canvas was away still has its way to go.
  runLayout()
  viewObserver = new ResizeObserver(() => {
    if (pendingView) whenVisible(pendingView)
  })
  if (containerRef.value) viewObserver.observe(containerRef.value)
})

onUnmounted(() => {
  if (frame !== 0) cancelAnimationFrame(frame)
  frame = 0
  if (editorFrame !== 0) cancelAnimationFrame(editorFrame)
  editorFrame = 0
  viewObserver?.disconnect()
  viewObserver = null
})

// Reconcile when the visible graph changes (filters, timeline, overrides,
// live traffic, a device or a file greyed out or hidden)
watch(
  () => [
    topology.filteredNodes,
    topology.links,
    topology.outsideLinks,
    topology.routes,
    topology.shownBubbles,
    topology.legs,
    topology.bubbleCounts,
  ],
  () => {
    if (topology.layoutVersion !== renderedVersion) return
    syncGraph()
  },
)

// New layout (a session opened, a switch of view): reconcile and fit the view
watch(
  () => topology.layoutVersion,
  async (version) => {
    await nextTick()
    renderedVersion = version
    syncGraph()
    fitView()
  },
)

// The bubble layout was given something to do: new devices, a drag.
watch(
  () => topology.layoutWake,
  () => runLayout(),
)

watch(
  () => topology.fitRequest,
  async () => {
    fitOwed = true
    // Every watcher of this change has run by the next tick: if none of
    // them set the layout going, nothing will move and it is framed now.
    await nextTick()
    if (fitOwed && frame === 0) {
      fitOwed = false
      fitView()
    }
  },
)

// Re-frame when the findings panel opens or collapses, so content settles
// into the newly available space.
watch(
  () => appStore.findingsCollapsed,
  () => fitView(),
)

watch(
  () => topology.focusTarget,
  (hostIds) => {
    if (hostIds && hostIds.length > 0) focusOn(hostIds)
  },
)

// Zoomed far out, device labels become noise - toggle them with the zoom
// level - while the bubbles' labels grow to stay readable.
watch(scale, (s) => {
  const wanted = bubbleLabelScale(s)
  if (wanted !== labelScale) {
    labelScale = wanted
    updateBubbles()
    updateOutside()
  }
  const show = s >= LABEL_MIN_SCALE
  if (show === labelsVisible) return
  labelsVisible = show
  for (const group of nodeGroups.values()) {
    group.findOne('.node-label')?.visible(show)
  }
})

watch(
  () => [
    topology.selectedNodeIds,
    topology.selectedLinkKeys,
    topology.selectedEdgeId,
    topology.selectedOutside,
    topology.searchQuery,
    topology.activeFindingKey,
    highlights.active,
  ],
  () => updateStyles(),
)

// Everything that can be clicked answers its own clicks and keeps them:
// what reaches the stage is a click on empty canvas.
watch(stage, (s) => {
  if (s) onPress(s, onEmptyClick)
})
</script>

<template>
  <!-- min-w-0: the Konva stage sets a fixed pixel width on its content div,
       which would otherwise act as a min-width and stop this flex item from
       shrinking when a detail panel opens - pushing the panel out of view. -->
  <div class="relative h-full min-w-0 flex-1 overflow-hidden">
    <div ref="containerRef" class="h-full w-full bg-bg-primary" />

    <!-- View controls -->
    <div
      class="absolute right-3 bottom-3 z-10 flex flex-col overflow-hidden rounded-lg border border-border bg-bg-secondary/90 backdrop-blur"
    >
      <button
        class="p-1.5 text-text-secondary transition-colors hover:bg-bg-elevated hover:text-text-primary"
        title="Zoom in"
        @click="zoomBy(1.3)"
      >
        <svg
          viewBox="0 0 16 16"
          class="h-4 w-4"
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
        >
          <path d="M8 3.5v9M3.5 8h9" stroke-linecap="round" />
        </svg>
      </button>
      <button
        class="p-1.5 text-text-secondary transition-colors hover:bg-bg-elevated hover:text-text-primary"
        title="Zoom out"
        @click="zoomBy(1 / 1.3)"
      >
        <svg
          viewBox="0 0 16 16"
          class="h-4 w-4"
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
        >
          <path d="M3.5 8h9" stroke-linecap="round" />
        </svg>
      </button>
      <button
        class="p-1.5 text-text-secondary transition-colors hover:bg-bg-elevated hover:text-text-primary"
        title="Fit the network in view"
        @click="fitView"
      >
        <svg
          viewBox="0 0 16 16"
          class="h-4 w-4"
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
        >
          <path
            d="M6 2.5H2.5V6M10 2.5h3.5V6M6 13.5H2.5V10M10 13.5h3.5V10"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
        </svg>
      </button>
    </div>

    <!-- The name and colour of a network's bubble, edited over its title:
         above the legend and the view controls, which a title may lie
         under. -->
    <div
      v-if="bubbleEdit.open?.place === 'title' && editorAt"
      ref="editorBox"
      class="absolute z-20"
      :style="{ left: `${editorAt.x}px`, top: `${editorAt.y}px` }"
    >
      <BubbleEditor />
    </div>

    <!-- Everything filtered out -->
    <div
      v-if="allHidden"
      class="pointer-events-none absolute inset-0 z-10 flex items-center justify-center"
    >
      <div
        class="pointer-events-auto flex flex-col items-center gap-3 rounded-xl border border-border bg-bg-secondary/95 px-8 py-6 text-center backdrop-blur"
      >
        <p class="text-sm text-text-primary">
          {{
            timelineStore.filtering ? 'Nothing in this time window' : 'Everything is filtered out'
          }}
        </p>
        <p class="max-w-60 text-xs text-text-muted">
          Everything is still loaded - the current filters just hide all of it.
        </p>
        <button
          class="rounded-md bg-bg-elevated px-3 py-1.5 text-xs text-text-primary transition-colors hover:bg-border"
          @click="showEverything"
        >
          Show everything
        </button>
      </div>
    </div>
  </div>
</template>
