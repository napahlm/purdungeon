import Konva from 'konva'
import type { CanvasBubble } from '@/types/canvas'
import { UI, FONTS } from '@/ui/tokens'
import { SWATCH_PAINT, type Swatch } from '@/ui/swatches'
import { onPress } from './press'

const LABEL_PAD_X = 8
// Room enough above and below the title for the plate to read as something
// to click when it lights up under the pointer.
const LABEL_PAD_Y = 4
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
 * Colour a bubble for the swatch it has and for where the pointer is. A
 * coloured bubble says so calmly: its rim and its title in the colour, and
 * a faint wash of it inside, on which the devices, links and labels drawn
 * above read as they do on any other bubble. With no swatch it is the
 * neutral it always was.
 */
function paint(group: Konva.Group) {
  const swatch = (group.getAttr('swatch') as Swatch | undefined) ?? null
  const colors = swatch ? SWATCH_PAINT[swatch] : null
  // Under the pointer the rim comes forward, and the title of a network
  // lights up as the button it is.
  const hovered = group.getAttr('hovered') === true
  const invited = group.getAttr('invited') === true
  const disc = group.findOne('.bubble-disc') as Konva.Circle
  const plate = group.findOne('.bubble-plate') as Konva.Rect
  const title = group.findOne('.bubble-title') as Konva.Text
  if (colors) {
    disc.fill(colors.tint)
    disc.stroke(hovered ? colors.color : colors.rim)
    title.fill(colors.color)
  } else {
    disc.fill(UI.bandFill)
    disc.stroke(hovered ? UI.textMuted : UI.border)
    title.fill(invited ? UI.textPrimary : UI.textSecondary)
  }
  plate.fill(invited ? UI.bgElevated : UI.bgPrimary)
  plate.strokeEnabled(invited)
}

/**
 * The visual for one bubble: a faint disc with a hairline rim, and on top of
 * the rim a label with the network's name and how many devices are in view.
 * The group sits at the bubble's centre and is dragged as a whole, by the
 * disc or by the label. Its devices are drawn by the layer above, so links
 * pass over the disc and under the devices.
 *
 * A network's label is also the way to name and colour it: a click on it
 * asks for the editor, where a press that turns into a drag carries the
 * bubble like any other. The bubble of outside addresses carries instead,
 * at the end of its label, the way back to drawing them as one node.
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
    /** The title of a network's bubble was clicked. */
    onEdit: (key: string) => void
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
  // The plate interrupts the rim behind the text. Its outline shows only
  // while a network's title is under the pointer.
  const plate = new Konva.Rect({
    fill: UI.bgPrimary,
    stroke: UI.borderStrong,
    strokeWidth: 1,
    strokeScaleEnabled: false,
    strokeEnabled: false,
    cornerRadius: 4,
    name: 'bubble-plate',
    perfectDrawEnabled: false,
  })
  label.add(
    plate,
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
  const cursor = (value: string) => {
    const stage = group.getStage()
    if (stage) stage.container().style.cursor = value
  }
  // What the pointer says over the bubble when nothing is being carried:
  // its title can be clicked, the rest of it can only be moved.
  const atRest = () => (group.getAttr('invited') === true ? 'pointer' : 'grab')
  group.on('dragstart', () => {
    cursor('grabbing')
    callbacks.onDragStart(key)
  })
  group.on('dragmove', () => callbacks.onDragMove(key, group.x(), group.y()))
  group.on('dragend', () => {
    cursor(atRest())
    callbacks.onDragEnd(key)
  })
  onPress(group, callbacks.onClick)
  group.on('mouseenter', () => {
    cursor(atRest())
    group.setAttr('hovered', true)
    paint(group)
  })
  group.on('mouseleave', () => {
    cursor('default')
    group.setAttr('hovered', false)
    paint(group)
  })

  if (bubble.network !== null) {
    // The whole label is the way in, not the name alone: a bubble with no
    // name yet is as easy to name as a named one is to rename. A press on
    // it is its own, not a press on the bubble behind it; one made with a
    // key held to add to a selection was aimed at a device and missed.
    onPress(plate, (toggle) => {
      if (!toggle) callbacks.onEdit(key)
    })
    plate.on('mouseenter', () => {
      group.setAttr('invited', true)
      cursor('pointer')
      paint(group)
    })
    plate.on('mouseleave', () => {
      group.setAttr('invited', false)
      cursor('grab')
      paint(group)
    })
  }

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
 * Set what the label says, the colour the bubble is drawn in and how it
 * stands. `labelScale` keeps the label readable when the view is zoomed
 * out: it is drawn that much larger than the rest. `color` is the bubble's
 * own unless another is being tried on it. While the bubble is `renamed`
 * the editor stands where its label is, and the label is not drawn: one
 * wider than the editor would show at both ends of it.
 */
export function updateBubbleGroup(
  group: Konva.Group,
  bubble: CanvasBubble,
  count: number,
  dimmed: boolean,
  labelScale: number,
  color: Swatch = bubble.color,
  renamed = false,
) {
  moveBubbleGroup(group, bubble)
  // Stepped back, a coloured bubble fades whole, its colour with it.
  group.opacity(dimmed ? DIMMED_OPACITY : 1)
  if (group.getAttr('swatch') !== color) {
    group.setAttr('swatch', color)
    paint(group)
  }
  group.findOne('.bubble-label')?.visible(!renamed)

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
  // What always shows after the name: the count, and the way to collapse.
  const fixed = [tally, ...(collapse ? [collapse] : [])]
  let taken = 0
  for (const part of fixed) taken += LABEL_GAP + part.width()
  // As wide as its text, up to the room the bubble has for it: past that
  // the name is cut short with an ellipsis.
  const natural = (part: Konva.Text, said: string) => Math.ceil(part.measureSize(said).width) + 1
  const room = (bubble.r * 2) / labelScale - taken - 40
  // A named network says its range after its name where both fit. Where
  // they do not, the range goes whole before the name loses a letter: half
  // a range says nothing, and the legend has it in full.
  const range = bubble.network === null ? '' : ` · ${bubble.network}`
  const named = range !== '' && bubble.title.endsWith(range) && bubble.title !== bubble.network
  const said =
    named && natural(title, bubble.title) > room
      ? bubble.title.slice(0, -range.length)
      : bubble.title
  title.text(said)
  title.width(Math.min(natural(title, said), Math.max(MIN_TITLE_WIDTH, room)))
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
