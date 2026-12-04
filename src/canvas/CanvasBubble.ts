import Konva from 'konva'
import type { CanvasBubble } from '@/types/canvas'
import { UI, FONTS } from '@/ui/tokens'
import { onPress } from './press'

const LABEL_PAD_X = 8
const LABEL_PAD_Y = 3
const LABEL_GAP = 7
/** A bubble steps back this far when a highlight is showing and none of its
 *  devices is in it. */
const DIMMED_OPACITY = 0.3
/** A title is cut short rather than run wider than its bubble, but never
 *  shorter than this. */
const MIN_TITLE_WIDTH = 110
/** The other ranges of a network are said only where the bubble has at
 *  least this much room left for them beside its title. */
const MIN_ALSO_WIDTH = 60
/** What the control in the title of the bubble of outside addresses says. */
const COLLAPSE = 'Collapse'

function countText(count: number): string {
  return `${count} ${count === 1 ? 'device' : 'devices'}`
}

/**
 * The visual for one bubble: a faint disc with a hairline rim, and on top of
 * the rim a label with the network's name and how many devices are in view.
 * The group sits at the bubble's centre and is dragged as a whole, by the
 * disc or by the label. Its devices are drawn by the layer above, so links
 * pass over the disc and under the devices.
 *
 * The bubble of outside addresses also carries, at the end of its label, the
 * way back to drawing them as one node.
 */
export function createBubbleGroup(
  bubble: CanvasBubble,
  callbacks: {
    onDragStart: (key: string) => void
    onDragMove: (key: string, x: number, y: number) => void
    onDragEnd: (key: string) => void
    /** `toggle` when the click was one that adds to a selection. */
    onClick: (toggle: boolean) => void
    onCollapse: () => void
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

  const text = { fontFamily: FONTS.sans, wrap: 'none', ellipsis: true, perfectDrawEnabled: false }
  const label = new Konva.Group({ y: -bubble.r, name: 'bubble-label' })
  label.add(
    // The plate interrupts the rim behind the text.
    new Konva.Rect({ fill: UI.bgPrimary, cornerRadius: 4, name: 'bubble-plate' }),
    new Konva.Text({
      ...text,
      fontSize: 11,
      fill: UI.textSecondary,
      name: 'bubble-title',
      listening: false,
    }),
    new Konva.Text({
      ...text,
      fontSize: 10,
      fill: UI.textMuted,
      name: 'bubble-also',
      listening: false,
    }),
    new Konva.Text({
      ...text,
      fontSize: 10,
      fill: UI.textMuted,
      name: 'bubble-count',
      listening: false,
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
  onPress(group, callbacks.onClick)
  group.on('mouseenter', () => {
    cursor('grab')
    disc().stroke(UI.textMuted)
  })
  group.on('mouseleave', () => {
    cursor('default')
    disc().stroke(UI.border)
  })

  if (bubble.fold === 'open') {
    const collapse = new Konva.Text({
      ...text,
      text: COLLAPSE,
      fontSize: 10,
      fill: UI.accent,
      name: 'bubble-collapse',
    })
    // A press on it is its own, not a press on the bubble behind it.
    onPress(collapse, callbacks.onCollapse)
    collapse.on('mouseenter', () => {
      cursor('pointer')
      collapse.fill(UI.textPrimary)
    })
    collapse.on('mouseleave', () => {
      cursor('grab')
      collapse.fill(UI.accent)
    })
    label.add(collapse)
  }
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
  const also = bubble.also.join(' · ')
  const shown = `${bubble.title}|${also}|${count}|${Math.round(bubble.r)}|${labelScale}`
  if (group.getAttr('shown') === shown) return
  group.setAttr('shown', shown)

  const label = group.findOne('.bubble-label') as Konva.Group
  const plate = label.findOne('.bubble-plate') as Konva.Rect
  const title = label.findOne('.bubble-title') as Konva.Text
  const quiet = label.findOne('.bubble-also') as Konva.Text
  const tally = label.findOne('.bubble-count') as Konva.Text
  const collapse = label.findOne('.bubble-collapse') as Konva.Text | undefined
  label.scale({ x: labelScale, y: labelScale })

  tally.text(countText(count))
  title.text(bubble.title)
  // What always shows after the name: the count, and the way to collapse.
  const fixed = [tally, ...(collapse ? [collapse] : [])]
  let taken = 0
  for (const part of fixed) taken += LABEL_GAP + part.width()
  // As wide as its text, up to the room the bubble has for it: past that
  // the name is cut short with an ellipsis.
  const natural = (part: Konva.Text, said: string) => Math.ceil(part.measureSize(said).width) + 1
  const room = (bubble.r * 2) / labelScale - taken - 40
  title.width(Math.min(natural(title, bubble.title), Math.max(MIN_TITLE_WIDTH, room)))
  // The other ranges take what room the name leaves, or go unsaid here: the
  // legend has them in full.
  const left = room - title.width() - LABEL_GAP
  const parts = [title]
  quiet.visible(also !== '' && left >= MIN_ALSO_WIDTH)
  if (quiet.visible()) {
    quiet.text(also)
    quiet.width(Math.min(natural(quiet, also), left))
    parts.push(quiet)
  }
  parts.push(...fixed)

  let width = -LABEL_GAP
  let height = 0
  for (const part of parts) {
    width += LABEL_GAP + part.width()
    height = Math.max(height, part.height())
  }
  let x = -width / 2
  for (const part of parts) {
    // The smaller type sits half a pixel low to share the name's baseline.
    part.position({ x, y: -part.height() / 2 + (part === title ? 0 : 0.5) })
    x += part.width() + LABEL_GAP
  }
  plate.setAttrs({
    x: -width / 2 - LABEL_PAD_X,
    y: -height / 2 - LABEL_PAD_Y,
    width: width + LABEL_PAD_X * 2,
    height: height + LABEL_PAD_Y * 2,
  })
}
