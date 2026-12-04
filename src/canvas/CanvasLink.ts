import Konva from 'konva'
import type { CanvasNode, DrawnLink } from '@/types/canvas'
import { UI, FONTS } from '@/ui/tokens'
import { onPress } from './press'

const BASE_OPACITY = 0.72
const CROSS_ZONE_OPACITY = 0.92
const FADED_OPACITY = 0.06
const GREYED_OPACITY = 0.28
const EMPHASIS_WIDTH = 1.5

/** How far a link between bubbles bows off the straight line, as a share
 *  of its length and at most. */
const BOW = 0.1
const BOW_MAX = 34

/**
 * How a link stands against the rest, strongest first: it is in the
 * highlight that is showing, it is lit by the search or the finding being
 * looked at, it is faded because something else is, it was greyed out, or
 * none of these.
 */
export type LinkEmphasis = 'highlight' | 'lit' | 'faded' | 'greyed' | 'none'

interface Ends {
  source: CanvasNode
  target: CanvasNode
}

/**
 * Control points of the cubic curve that draws a link in the Purdue view. A
 * link between bands leaves and enters its devices vertically, so the links
 * fanning into one device converge there instead of crossing each other; a
 * link inside a band arcs over the band, clear of the devices and labels
 * between its endpoints.
 */
export function bandCurve(link: Ends): number[] {
  const { x: x0, y: y0 } = link.source
  const { x: x1, y: y1 } = link.target
  if (link.source.bandKey === link.target.bandKey) {
    const dx = x1 - x0
    const lift = Math.min(64, Math.max(28, Math.abs(dx) * 0.22))
    return [x0, y0, x0 + dx * 0.25, y0 - lift, x0 + dx * 0.75, y1 - lift, x1, y1]
  }
  const ym = (y0 + y1) / 2
  return [x0, y0, x0, ym, x1, ym, x1, y1]
}

/**
 * Control points of the curve that draws a link in the network view, where
 * devices sit anywhere: nearly straight, with a slight bow. Devices in a
 * bubble sit in rows, and a straight link between the ends of a row would
 * run through the device in the middle and read as two links; the bow
 * carries it past. It is measured from the lower device id, so a pair's
 * link bows the same way whichever conversation it was built from.
 */
export function bubbleCurve(link: Ends): number[] {
  const forward = link.source.host.id < link.target.host.id
  return bowed(forward ? link.source : link.target, forward ? link.target : link.source)
}

/** The curve of the line from a device to the Outside node: the same slight
 *  bow, measured from the device. It ends at the node's centre, under it. */
export function outsideCurve(carrier: Point, outside: Point): number[] {
  return bowed(carrier, outside)
}

interface Point {
  x: number
  y: number
}

function bowed(from: Point, to: Point): number[] {
  const dx = to.x - from.x
  const dy = to.y - from.y
  const length = Math.hypot(dx, dy) || 1
  const bow = Math.min(BOW_MAX, length * BOW)
  const ox = (-dy / length) * bow
  const oy = (dx / length) * bow
  return [
    from.x,
    from.y,
    from.x + dx / 3 + ox,
    from.y + dy / 3 + oy,
    from.x + (dx * 2) / 3 + ox,
    from.y + (dy * 2) / 3 + oy,
    to.x,
    to.y,
  ]
}

/** The point halfway along the curve (t = 0.5), where the badge sits. */
function curveMidpoint(p: number[]): { x: number; y: number } {
  return {
    x: (p[0] + 3 * p[2] + 3 * p[4] + p[6]) / 8,
    y: (p[1] + 3 * p[3] + 3 * p[5] + p[7]) / 8,
  }
}

function baseOpacity(link: DrawnLink): number {
  return link.crossZone ? CROSS_ZONE_OPACITY : BASE_OPACITY
}

/** Selection, hover and emphasis are stored on the shape, so each can be
 *  restyled without the others' caller having to know about it. */
function applyLinkStyle(line: Konva.Line, link: DrawnLink) {
  const selected = line.getAttr('selected') === true
  // A link that carries what the one selected device said stands out the
  // way one under the pointer does: in its own colour, at full strength.
  const raised = line.getAttr('hovered') === true || line.getAttr('carrying') === true
  const emphasis = (line.getAttr('emphasis') as LinkEmphasis | undefined) ?? 'none'
  const highlighted = emphasis === 'highlight'

  let stroke = link.color
  if (selected) stroke = UI.selection
  else if (highlighted) stroke = UI.accent
  else if (emphasis === 'greyed') stroke = UI.textMuted
  line.stroke(stroke)
  line.strokeWidth(selected || raised || highlighted ? link.width + EMPHASIS_WIDTH : link.width)

  let opacity = baseOpacity(link)
  if (selected || raised || highlighted || emphasis === 'lit') opacity = 1
  else if (emphasis === 'faded') opacity = FADED_OPACITY
  else if (emphasis === 'greyed') opacity = GREYED_OPACITY
  line.opacity(opacity)
}

/** How visible a link's badge is beside it. */
export function badgeOpacity(emphasis: LinkEmphasis): number {
  if (emphasis === 'faded') return FADED_OPACITY
  return emphasis === 'greyed' ? GREYED_OPACITY : 1
}

export function createLinkLine(
  link: DrawnLink,
  points: number[],
  callbacks?: {
    /** `toggle` when the click adds to the selection or takes out of it. */
    onClick?: (key: string, toggle: boolean) => void
  },
): Konva.Line {
  const line = new Konva.Line({
    points,
    bezier: true,
    lineCap: 'round',
    stroke: link.color,
    strokeWidth: link.width,
    opacity: baseOpacity(link),
    hitStrokeWidth: 14,
    id: `link-${link.key}`,
    perfectDrawEnabled: false,
  })
  // The current link lives on the shape: the store derives a fresh link
  // object on every change, and the hover handlers must restyle from the
  // newest one, not the one this line was created with.
  line.setAttr('link', link)

  if (callbacks?.onClick) {
    const cb = callbacks.onClick
    onPress(line, (toggle) => cb(link.key, toggle))
    line.on('mouseenter', () => {
      const stage = line.getStage()
      if (stage) stage.container().style.cursor = 'pointer'
      line.setAttr('hovered', true)
      applyLinkStyle(line, line.getAttr('link') as DrawnLink)
      line.getLayer()?.batchDraw()
    })
    line.on('mouseleave', () => {
      const stage = line.getStage()
      if (stage) stage.container().style.cursor = 'default'
      line.setAttr('hovered', false)
      applyLinkStyle(line, line.getAttr('link') as DrawnLink)
      line.getLayer()?.batchDraw()
    })
  }

  return line
}

/**
 * Re-point and restyle a link. `emphasis` is what a highlight, a search, an
 * active finding or a greyed-out device wants; `carrying` says that the one
 * selected device talks over it.
 */
export function updateLinkLine(
  line: Konva.Line,
  link: DrawnLink,
  points: number[],
  selected: boolean,
  emphasis: LinkEmphasis,
  carrying: boolean,
) {
  line.points(points)
  line.setAttr('link', link)
  line.setAttr('selected', selected)
  line.setAttr('emphasis', emphasis)
  line.setAttr('carrying', carrying)
  applyLinkStyle(line, link)
}

/** A small pill at the link midpoint showing how many conversations it carries.
 *  Only created for links with more than one conversation. */
export function createLinkBadge(link: DrawnLink, points: number[]): Konva.Label {
  const label = new Konva.Label({ id: `badge-${link.key}`, listening: false })
  label.add(
    new Konva.Tag({
      fill: UI.badgeBg,
      stroke: link.color,
      strokeWidth: 1,
      cornerRadius: 8,
    }),
  )
  label.add(
    new Konva.Text({
      text: String(link.conversationCount),
      fontSize: 10,
      fontFamily: FONTS.sans,
      fill: UI.textSecondary,
      padding: 3,
    }),
  )
  positionBadge(label, points)
  return label
}

export function updateLinkBadge(label: Konva.Label, link: DrawnLink, points: number[]) {
  // A stitched capture can change how many conversations a pair carries.
  const text = label.getText() as Konva.Text | undefined
  if (text && text.text() !== String(link.conversationCount)) {
    text.text(String(link.conversationCount))
  }
  const tag = label.getTag() as Konva.Tag | undefined
  if (tag) tag.stroke(link.color)
  positionBadge(label, points)
}

function positionBadge(label: Konva.Label, points: number[]) {
  label.offsetX(label.width() / 2)
  label.offsetY(label.height() / 2)
  moveLinkBadge(label, points)
}

/** Keep a badge on the middle of its link as the link moves. */
export function moveLinkBadge(label: Konva.Label, points: number[]) {
  label.position(curveMidpoint(points))
}
