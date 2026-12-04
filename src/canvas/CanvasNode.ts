import Konva from 'konva'
import type { CanvasNode } from '@/types/canvas'
import { effectiveRole, type Role } from '@/types/network'
import { UI, FONTS, MOTION } from '@/ui/tokens'
import { onPress } from './press'

export const NODE_RADIUS = 14
const LABEL_GAP = 9
const LABEL_PAD_X = 5
const LABEL_PAD_Y = 2

/**
 * How a device stands against the rest, strongest first: it is in the
 * highlight that is showing, it matches the search or the finding being
 * looked at, it steps back because something else is being looked at, it
 * was greyed out, or none of these.
 */
export type NodeEmphasis = 'highlight' | 'match' | 'dim' | 'greyed' | 'none'

export const DIM_OPACITY = 0.18
export const GREYED_OPACITY = 0.45

/** Three letters inside the shape, so a role reads at a glance without the
 *  legend. Empty for a device the analysis could not place. */
const ROLE_GLYPH: Record<Role, string> = {
  plc: 'PLC',
  scada: 'SCA',
  hmi: 'HMI',
  'engineering-workstation': 'EWS',
  historian: 'HIS',
  'field-device': 'I/O',
  'network-gear': 'NET',
  server: 'SRV',
  workstation: 'WKS',
  external: 'EXT',
  broadcast: '',
  unknown: '',
  subnet: 'NET',
}

/**
 * The visual for one device. Groups are centered on the node's position with
 * the shape child named 'node-shape' - future pixel-art sprites swap in here
 * as a `Konva.Image` with `offsetX/Y` at half its size, keeping the same
 * centered-origin contract; the ring, glyph, label, drag, and hit behavior on
 * the parent group stay untouched.
 */
function makeShape(node: CanvasNode): Konva.Shape {
  const common = {
    strokeWidth: node.dashed ? 1.5 : 2,
    dash: node.dashed ? [4, 3] : undefined,
    name: 'node-shape',
    // Skip Konva's buffer-canvas pass; these simple fills don't need it.
    perfectDrawEnabled: false,
  }
  if (node.shape === 'square') {
    return new Konva.Rect({
      ...common,
      x: -NODE_RADIUS,
      y: -NODE_RADIUS,
      width: NODE_RADIUS * 2,
      height: NODE_RADIUS * 2,
      cornerRadius: 4,
    })
  }
  if (node.shape === 'diamond') {
    return new Konva.Rect({
      ...common,
      width: NODE_RADIUS * 1.85,
      height: NODE_RADIUS * 1.85,
      offsetX: NODE_RADIUS * 0.925,
      offsetY: NODE_RADIUS * 0.925,
      rotation: 45,
      cornerRadius: 3,
    })
  }
  return new Konva.Circle({ ...common, radius: NODE_RADIUS })
}

function makeGlyph(node: CanvasNode): Konva.Text | null {
  const glyph = ROLE_GLYPH[effectiveRole(node.host)]
  if (!glyph) return null
  return new Konva.Text({
    text: glyph,
    fontSize: 8,
    fontStyle: 'bold',
    fontFamily: FONTS.sans,
    letterSpacing: 0.2,
    align: 'center',
    verticalAlign: 'middle',
    x: -NODE_RADIUS,
    y: -NODE_RADIUS,
    width: NODE_RADIUS * 2,
    height: NODE_RADIUS * 2,
    name: 'node-glyph',
    listening: false,
    perfectDrawEnabled: false,
  })
}

/**
 * Colour the shape and its glyph. Two kinds of device are drawn as an
 * outline instead of a filled shape: an external host (dashed), and one
 * known from scans alone (solid), which fills in as soon as a capture sees
 * it talk.
 */
function paint(group: Konva.Group, node: CanvasNode, color: string) {
  const outlined = node.dashed || node.hollow
  const shape = group.findOne('.node-shape') as Konva.Shape
  shape.fill(outlined ? UI.bgPrimary : color)
  // On a filled shape, a halo in the background colour separates it from
  // the links passing under it; an outlined one is its own outline.
  shape.stroke(outlined ? color : UI.bgPrimary)
  // Dark on a filled shape; the node's own colour on an outlined one.
  const glyph = group.findOne('.node-glyph') as Konva.Text | undefined
  glyph?.fill(outlined ? color : UI.bgPrimary)
}

/** Address on the first line, name or role on the second, on a plate so the
 *  text stays readable over band tints and the links passing beneath. */
function makeLabel(node: CanvasNode): Konva.Group {
  const group = new Konva.Group({
    y: NODE_RADIUS + LABEL_GAP,
    name: 'node-label',
    listening: false,
  })
  const lines = [
    new Konva.Text({
      text: node.label,
      fontSize: 10.5,
      fontFamily: FONTS.mono,
      fill: UI.textPrimary,
      perfectDrawEnabled: false,
    }),
  ]
  if (node.sublabel) {
    lines.push(
      new Konva.Text({
        text: node.sublabel,
        fontSize: 9.5,
        fontFamily: FONTS.sans,
        fill: UI.textMuted,
        perfectDrawEnabled: false,
      }),
    )
  }
  let width = 0
  for (const line of lines) width = Math.max(width, line.width())
  let y = LABEL_PAD_Y
  for (const line of lines) {
    line.x(-line.width() / 2)
    line.y(y)
    y += line.height() + 1
  }
  const plate = new Konva.Rect({
    x: -width / 2 - LABEL_PAD_X,
    y: 0,
    width: width + LABEL_PAD_X * 2,
    height: y + LABEL_PAD_Y - 1,
    cornerRadius: 4,
    fill: UI.badgeBg,
    perfectDrawEnabled: false,
  })
  group.add(plate, ...lines)
  return group
}

/** Where the two scan marks sit: on the shoulder and the hip of the shape,
 *  clear of the ring, the glyph and the label below. */
const MARK_OFFSET = NODE_RADIUS * 0.74
const FINDING_RADIUS = 4.5
const PORTS_HEIGHT = 10

/** How many of each a device has, as a sentence for its tooltip. */
function counted(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`
}

/**
 * What scans found on a device, in a line: what its marks stand for, said on
 * hover. The lists themselves are in the device's panel.
 */
export function scanSummary(node: CanvasNode): string {
  const host = node.host
  const parts: string[] = []
  if (host.findings_critical > 0) {
    parts.push(counted(host.findings_critical, 'critical finding', 'critical findings'))
  }
  if (host.findings_high > 0) {
    parts.push(counted(host.findings_high, 'high finding', 'high findings'))
  }
  if (host.open_ports > 0) {
    const named = host.services ? ` (${host.services.split(',').join(', ')})` : ''
    parts.push(`${counted(host.open_ports, 'open port', 'open ports')}${named}`)
  }
  return parts.join(' · ')
}

/**
 * The marks a scan leaves on a device.
 *
 * A dot on its shoulder says a vulnerability scan has critical findings on
 * it (the alert colour) or, failing that, high ones (the warning colour):
 * the two colours kept for findings, which is what it is. It is a dot and
 * not a number so that it reads at any zoom.
 *
 * A small plate on its hip counts the ports scans found open. It is drawn
 * in the neutral colours of a label and carries a number, so it cannot be
 * taken for a finding, and it is part of the label group: it comes and goes
 * with the label when the view zooms out to where neither could be read.
 * It sits above the label's plate and moves nothing in it.
 *
 * Both are rebuilt only when what they say changes.
 */
function syncMarks(group: Konva.Group, node: CanvasNode, greyed: boolean) {
  const host = node.host
  const severe = host.findings_critical > 0 ? 'critical' : host.findings_high > 0 ? 'high' : ''
  const key = [
    severe,
    host.findings_display,
    host.open_ports,
    host.open_ports_display,
    greyed,
    host.findings_critical,
    host.findings_high,
    host.services,
  ].join('|')
  if (group.getAttr('marksKey') === key) return
  group.setAttr('marksKey', key)
  group.setAttr('scanSummary', scanSummary(node))

  group.findOne('.node-finding')?.destroy()
  if (severe) {
    const quiet = greyed || host.findings_display === 'dimmed'
    group.add(
      new Konva.Circle({
        x: MARK_OFFSET,
        y: -MARK_OFFSET,
        radius: FINDING_RADIUS,
        fill: quiet ? UI.textMuted : severe === 'critical' ? UI.alert : UI.warn,
        // The halo that lifts it off the shape it sits on.
        stroke: UI.bgPrimary,
        strokeWidth: 1.5,
        name: 'node-finding',
        listening: false,
        perfectDrawEnabled: false,
      }),
    )
  }

  const label = group.findOne('.node-label') as Konva.Group | undefined
  label?.findOne('.node-ports')?.destroy()
  if (label && host.open_ports > 0) {
    const text = new Konva.Text({
      text: host.open_ports > 99 ? '99+' : String(host.open_ports),
      fontSize: 7.5,
      fontFamily: FONTS.mono,
      fill: UI.textSecondary,
      perfectDrawEnabled: false,
    })
    const width = Math.max(PORTS_HEIGHT, text.width() + 6)
    text.x((width - text.width()) / 2)
    text.y((PORTS_HEIGHT - text.height()) / 2 + 0.5)
    const plate = new Konva.Group({
      // The label group hangs below the shape; this sits back up beside it.
      x: MARK_OFFSET - width / 2,
      y: MARK_OFFSET - PORTS_HEIGHT / 2 - label.y(),
      opacity: host.open_ports_display === 'dimmed' && !greyed ? GREYED_OPACITY : 1,
      name: 'node-ports',
      listening: false,
    })
    plate.add(
      new Konva.Rect({
        width,
        height: PORTS_HEIGHT,
        cornerRadius: PORTS_HEIGHT / 2,
        fill: UI.bgPrimary,
        stroke: UI.textMuted,
        strokeWidth: 1,
        perfectDrawEnabled: false,
      }),
      text,
    )
    label.add(plate)
  }
}

export function createNodeGroup(
  node: CanvasNode,
  callbacks: {
    /** Returns where the node ended up, which the store may have held back. */
    onDragMove: (hostId: number, x: number, y: number) => { x: number; y: number }
    onDragEnd: (hostId: number) => void
    /** `toggle` when the click adds to the selection or takes out of it. */
    onClick: (hostId: number, toggle: boolean) => void
  },
): Konva.Group {
  const group = new Konva.Group({
    x: node.x,
    y: node.y,
    draggable: true,
    id: `node-${node.host.id}`,
  })

  // A soft disc behind a device that is in the highlight being shown.
  const halo = new Konva.Circle({
    radius: NODE_RADIUS + 11,
    fill: UI.accent,
    opacity: 0.2,
    visible: false,
    name: 'node-halo',
    listening: false,
    perfectDrawEnabled: false,
  })
  // Selection ring, hidden until selected
  const ring = new Konva.Circle({
    radius: NODE_RADIUS + 6,
    stroke: UI.selection,
    strokeWidth: 1.5,
    visible: false,
    name: 'node-ring',
    listening: false,
    perfectDrawEnabled: false,
  })

  group.add(halo, ring)
  group.add(makeShape(node))
  const glyph = makeGlyph(node)
  if (glyph) group.add(glyph)
  group.add(makeLabel(node))
  paint(group, node, node.color)
  syncMarks(group, node, false)

  // Only the id is captured: the store's node object for this host can be
  // replaced by a later import, and reading a stale one here would snap the
  // group back to wherever that object last was.
  const hostId = node.host.id
  group.on('dragmove', () => {
    // The store may keep it inside its band or bubble; reflect it immediately
    const held = callbacks.onDragMove(hostId, group.x(), group.y())
    group.x(held.x)
    group.y(held.y)
  })

  group.on('dragend', () => {
    callbacks.onDragEnd(hostId)
  })

  onPress(group, (toggle) => callbacks.onClick(hostId, toggle))

  group.on('mouseenter', () => {
    const stage = group.getStage()
    if (!stage) return
    stage.container().style.cursor = 'pointer'
    // What the marks stand for, as the tooltip of whatever is under the
    // pointer: read off the group, which is kept current.
    stage.container().title = (group.getAttr('scanSummary') as string | undefined) ?? ''
  })
  group.on('mouseleave', () => {
    const stage = group.getStage()
    if (!stage) return
    stage.container().style.cursor = 'default'
    stage.container().title = ''
  })

  return group
}

/**
 * Show the ring and the halo that say how a device stands: selected, lit
 * by a search or a finding, or in the highlight that is showing. Shared with
 * the Outside node, which stands the same ways.
 */
export function showStanding(group: Konva.Group, selected: boolean, emphasis: NodeEmphasis) {
  const lit = emphasis === 'highlight' || emphasis === 'match'
  const ring = group.findOne('.node-ring') as Konva.Circle | undefined
  if (ring) {
    const show = selected || lit
    const appearing = show && !ring.visible()
    ring.visible(show)
    ring.stroke(lit ? UI.accent : UI.selection)
    ring.strokeWidth(emphasis === 'highlight' ? 2 : 1.5)
    if (appearing) {
      // A quick settle-in so selection feels acknowledged, not switched.
      ring.scale({ x: 0.6, y: 0.6 })
      ring.opacity(0)
      new Konva.Tween({
        node: ring,
        duration: MOTION.fast / 1000,
        easing: Konva.Easings.EaseOut,
        scaleX: 1,
        scaleY: 1,
        opacity: 1,
      }).play()
    }
  }
  group.findOne('.node-halo')?.visible(emphasis === 'highlight')
}

export function updateNodeGroup(
  group: Konva.Group,
  node: CanvasNode,
  selected: boolean,
  emphasis: NodeEmphasis = 'none',
) {
  group.x(node.x)
  group.y(node.y)

  showStanding(group, selected, emphasis)

  // Greyed out, a device gives up its colour as well as its weight.
  const greyed = emphasis === 'greyed'
  if (group.getAttr('greyed') !== greyed) {
    group.setAttr('greyed', greyed)
    paint(group, node, greyed ? UI.textMuted : node.color)
  }
  syncMarks(group, node, greyed)
  group.opacity(emphasis === 'dim' ? DIM_OPACITY : greyed ? GREYED_OPACITY : 1)
}
