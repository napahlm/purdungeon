import Konva from 'konva'
import type { CanvasBubble } from '@/types/canvas'
import { UI, FONTS } from '@/ui/tokens'

const LABEL_PAD_X = 8
const LABEL_PAD_Y = 3
const LABEL_GAP = 7
/** A bubble steps back this far when a highlight is showing and none of its
 *  devices is in it. */
const DIMMED_OPACITY = 0.3
/** A title is cut short rather than run wider than its bubble, but never
 *  shorter than this. */
const MIN_TITLE_WIDTH = 110

function countText(count: number): string {
  return `${count} ${count === 1 ? 'device' : 'devices'}`
}

/**
 * The visual for one bubble: a faint disc with a hairline rim, and on top of
 * the rim a label with the network's name and how many devices are in view.
 * The group sits at the bubble's centre and is dragged as a whole, by the
 * disc or by the label. Its devices are drawn by the layer above, so links
 * pass over the disc and under the devices.
 */
export function createBubbleGroup(
  bubble: CanvasBubble,
  callbacks: {
    onDragStart: (key: string) => void
    onDragMove: (key: string, x: number, y: number) => void
    onDragEnd: (key: string) => void
    onClick: () => void
  },
): Konva.Group {
  const group = new Konva.Group({
    x: bubble.x,
    y: bubble.y,
    draggable: true,
    id: `bubble-${bubble.key}`,
  })
  group.add(
    new Konva.Circle({
      radius: bubble.r,
      fill: UI.bandFill,
      stroke: UI.border,
      strokeWidth: 1,
      // One pixel on screen at any zoom: a rim that thinned out with the
      // view would vanish just when the bubbles are all there is to see.
      strokeScaleEnabled: false,
      name: 'bubble-disc',
      perfectDrawEnabled: false,
    }),
  )

  const label = new Konva.Group({ y: -bubble.r, name: 'bubble-label' })
  label.add(
    // The plate interrupts the rim behind the text.
    new Konva.Rect({ fill: UI.bgPrimary, cornerRadius: 4, name: 'bubble-plate' }),
    new Konva.Text({
      fontSize: 11,
      fontFamily: FONTS.sans,
      fill: UI.textSecondary,
      wrap: 'none',
      ellipsis: true,
      name: 'bubble-title',
      listening: false,
      perfectDrawEnabled: false,
    }),
    new Konva.Text({
      fontSize: 10,
      fontFamily: FONTS.sans,
      fill: UI.textMuted,
      name: 'bubble-count',
      listening: false,
      perfectDrawEnabled: false,
    }),
  )
  group.add(label)

  // Only the key is captured: the store's bubble for it may be replaced.
  const key = bubble.key
  const disc = () => group.findOne('.bubble-disc') as Konva.Circle
  const cursor = (value: string) => {
    const stage = group.getStage()
    if (stage) stage.container().style.cursor = value
  }
  group.on('dragstart', () => {
    cursor('grabbing')
    callbacks.onDragStart(key)
  })
  group.on('dragmove', () => callbacks.onDragMove(key, group.x(), group.y()))
  group.on('dragend', () => {
    cursor('grab')
    callbacks.onDragEnd(key)
  })
  group.on('click tap', (e) => {
    e.cancelBubble = true
    callbacks.onClick()
  })
  group.on('mouseenter', () => {
    cursor('grab')
    disc().stroke(UI.textMuted)
  })
  group.on('mouseleave', () => {
    cursor('default')
    disc().stroke(UI.border)
  })
  return group
}

/** Follow the bubble as the layout moves and resizes it. */
export function moveBubbleGroup(group: Konva.Group, bubble: CanvasBubble) {
  group.position({ x: bubble.x, y: bubble.y })
  const disc = group.findOne('.bubble-disc') as Konva.Circle
  if (disc.radius() !== bubble.r) {
    disc.radius(bubble.r)
    group.findOne('.bubble-label')?.y(-bubble.r)
  }
}

/**
 * Set what the label says and how the bubble stands. `labelScale` keeps the
 * label readable when the view is zoomed out: it is drawn that much larger
 * than the rest.
 */
export function updateBubbleGroup(
  group: Konva.Group,
  bubble: CanvasBubble,
  count: number,
  dimmed: boolean,
  labelScale: number,
) {
  moveBubbleGroup(group, bubble)
  group.opacity(dimmed ? DIMMED_OPACITY : 1)

  // Laying the label out measures text, so only when what it shows changed.
  const shown = `${bubble.title}|${count}|${Math.round(bubble.r)}|${labelScale}`
  if (group.getAttr('shown') === shown) return
  group.setAttr('shown', shown)

  const label = group.findOne('.bubble-label') as Konva.Group
  const plate = label.findOne('.bubble-plate') as Konva.Rect
  const title = label.findOne('.bubble-title') as Konva.Text
  const tally = label.findOne('.bubble-count') as Konva.Text
  label.scale({ x: labelScale, y: labelScale })

  tally.text(countText(count))
  title.text(bubble.title)
  // As wide as its text, up to the room the bubble has for it: past that
  // the name is cut short with an ellipsis.
  const natural = Math.ceil(title.measureSize(bubble.title).width) + 1
  const room = (bubble.r * 2) / labelScale - tally.width() - LABEL_GAP - 40
  title.width(Math.min(natural, Math.max(MIN_TITLE_WIDTH, room)))

  const width = title.width() + LABEL_GAP + tally.width()
  const height = Math.max(title.height(), tally.height())
  title.position({ x: -width / 2, y: -title.height() / 2 })
  tally.position({ x: width / 2 - tally.width(), y: -tally.height() / 2 + 0.5 })
  plate.setAttrs({
    x: -width / 2 - LABEL_PAD_X,
    y: -height / 2 - LABEL_PAD_Y,
    width: width + LABEL_PAD_X * 2,
    height: height + LABEL_PAD_Y * 2,
  })
}
