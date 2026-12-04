import Konva from 'konva'
import type { CanvasBubble } from '@/types/canvas'
import { UI, FONTS } from '@/ui/tokens'
import { DIM_OPACITY, GREYED_OPACITY, showStanding, type NodeEmphasis } from './CanvasNode'
import { onPress } from './press'

/** The globe is larger than a device: it stands for many. */
export const OUTSIDE_RADIUS = 20
const LABEL_GAP = 9
const LABEL_PAD_X = 6
const LABEL_PAD_Y = 3
/** How far from the equator the two parallels are drawn, as a share of the
 *  radius, and how wide the meridian is. */
const PARALLEL = 0.5
const MERIDIAN = 0.45

function countText(count: number): string {
  return `${count} ${count === 1 ? 'address' : 'addresses'}`
}

/** The lines of the globe that take its colour. */
function strokes(group: Konva.Group): Konva.Shape[] {
  return group.find('.outside-line') as Konva.Shape[]
}

/**
 * The visual for everything outside the site, folded into one node: a globe
 * with the dashed outline an outside address has, and under it what it is
 * and how many addresses it stands for. It sits where the bubble of those
 * addresses would, is carried like a bubble, and is clicked like a device.
 */
export function createOutsideGroup(
  outside: CanvasBubble,
  callbacks: {
    onDragMove: (x: number, y: number) => void
    onDragEnd: () => void
    /** `toggle` when the click was one that adds to a selection. */
    onClick: (toggle: boolean) => void
  },
): Konva.Group {
  const group = new Konva.Group({ x: outside.x, y: outside.y, draggable: true, id: 'outside' })

  const r = OUTSIDE_RADIUS
  const line = { strokeWidth: 1, name: 'outside-line', listening: false, perfectDrawEnabled: false }
  // Where a parallel meets the outline.
  const reach = r * Math.sqrt(1 - PARALLEL * PARALLEL)
  group.add(
    new Konva.Circle({
      radius: r + 11,
      fill: UI.accent,
      opacity: 0.2,
      visible: false,
      name: 'node-halo',
      listening: false,
      perfectDrawEnabled: false,
    }),
    new Konva.Circle({
      radius: r + 6,
      stroke: UI.selection,
      strokeWidth: 1.5,
      visible: false,
      name: 'node-ring',
      listening: false,
      perfectDrawEnabled: false,
    }),
    // The disc hides the lines that end under it, as a device's shape does.
    new Konva.Circle({
      radius: r,
      fill: UI.bgPrimary,
      strokeWidth: 1.5,
      dash: [4, 3],
      name: 'outside-line',
      perfectDrawEnabled: false,
    }),
    new Konva.Ellipse({ ...line, radiusX: r * MERIDIAN, radiusY: r }),
    new Konva.Line({ ...line, points: [-r, 0, r, 0] }),
    new Konva.Line({ ...line, points: [-reach, -r * PARALLEL, reach, -r * PARALLEL] }),
    new Konva.Line({ ...line, points: [-reach, r * PARALLEL, reach, r * PARALLEL] }),
  )

  const label = new Konva.Group({ y: r + LABEL_GAP, name: 'outside-label', listening: false })
  label.add(
    new Konva.Rect({ fill: UI.badgeBg, cornerRadius: 4, name: 'outside-plate' }),
    new Konva.Text({
      text: outside.title,
      fontSize: 11,
      fontFamily: FONTS.sans,
      fill: UI.textPrimary,
      name: 'outside-title',
      perfectDrawEnabled: false,
    }),
    new Konva.Text({
      fontSize: 9.5,
      fontFamily: FONTS.sans,
      fill: UI.textMuted,
      name: 'outside-count',
      perfectDrawEnabled: false,
    }),
  )
  group.add(label)

  const cursor = (value: string) => {
    const stage = group.getStage()
    if (stage) stage.container().style.cursor = value
  }
  group.on('dragstart', () => cursor('grabbing'))
  group.on('dragmove', () => callbacks.onDragMove(group.x(), group.y()))
  group.on('dragend', () => {
    cursor('pointer')
    callbacks.onDragEnd()
  })
  onPress(group, callbacks.onClick)
  group.on('mouseenter', () => cursor('pointer'))
  group.on('mouseleave', () => cursor('default'))
  return group
}

/**
 * Set how many addresses the node stands for and how it stands. `labelScale`
 * keeps its label readable when the view is zoomed out, as a bubble's is: it
 * is the landmark for everything that is not the site.
 */
export function updateOutsideGroup(
  group: Konva.Group,
  outside: CanvasBubble,
  count: number,
  selected: boolean,
  emphasis: NodeEmphasis,
  labelScale: number,
) {
  group.position({ x: outside.x, y: outside.y })
  showStanding(group, selected, emphasis)

  // Greyed out, it gives up its colour as well as its weight, like a device.
  const greyed = emphasis === 'greyed'
  const color = greyed ? UI.textMuted : UI.textSecondary
  for (const shape of strokes(group)) shape.stroke(color)
  group.opacity(emphasis === 'dim' ? DIM_OPACITY : greyed ? GREYED_OPACITY : 1)

  // Laying the label out measures text, so only when what it shows changed.
  const shown = `${count}|${labelScale}`
  if (group.getAttr('shown') === shown) return
  group.setAttr('shown', shown)

  const label = group.findOne('.outside-label') as Konva.Group
  const plate = label.findOne('.outside-plate') as Konva.Rect
  const title = label.findOne('.outside-title') as Konva.Text
  const tally = label.findOne('.outside-count') as Konva.Text
  label.scale({ x: labelScale, y: labelScale })

  tally.text(countText(count))
  const width = Math.max(title.width(), tally.width())
  title.position({ x: -title.width() / 2, y: LABEL_PAD_Y })
  tally.position({ x: -tally.width() / 2, y: LABEL_PAD_Y + title.height() + 1 })
  plate.setAttrs({
    x: -width / 2 - LABEL_PAD_X,
    y: 0,
    width: width + LABEL_PAD_X * 2,
    height: tally.y() + tally.height() + LABEL_PAD_Y,
  })
}
