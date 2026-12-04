import Konva from 'konva'
import type { CanvasLeg } from '@/types/canvas'
import { UI } from '@/ui/tokens'
import { OUTSIDE_RADIUS } from './CanvasOutside'

const LEG_OPACITY = 0.9
const DIMMED_OPACITY = 0.12
const PORT_RADIUS = 2.75

/**
 * The visual for one leg: a line from a device that sits between networks
 * to the rim of one of them, ending in a small port on the rim. Solid with
 * a filled port where the device has an address in that network; dashed
 * with an open port where it only forwards to it. Neutral and thin: it
 * says where a device belongs, not that anything was said.
 */
export function createLeg(leg: CanvasLeg): Konva.Group {
  const gateway = leg.kind === 'gateway'
  const group = new Konva.Group({ id: `leg-${leg.key}`, listening: false })
  group.add(
    new Konva.Line({
      stroke: UI.textSecondary,
      strokeWidth: 1.5,
      lineCap: 'round',
      dash: gateway ? [5, 5] : undefined,
      name: 'leg-line',
      perfectDrawEnabled: false,
    }),
    new Konva.Circle({
      radius: PORT_RADIUS,
      fill: gateway ? UI.bgPrimary : UI.textSecondary,
      stroke: UI.textSecondary,
      strokeWidth: 1.5,
      name: 'leg-port',
      perfectDrawEnabled: false,
    }),
  )
  updateLeg(group, leg, false)
  return group
}

/** Re-point a leg at where its device and its bubble are now. `dimmed`
 *  makes it step back with its device. */
export function updateLeg(group: Konva.Group, leg: CanvasLeg, dimmed: boolean) {
  const { node, bubble } = leg
  const dx = node.x - bubble.x
  const dy = node.y - bubble.y
  const distance = Math.hypot(dx, dy) || 1
  // The point of the rim that faces the device. Folded into a node, a
  // bubble's rim is the node's, not that of the room kept around it.
  const rim = bubble.fold === 'folded' ? OUTSIDE_RADIUS : bubble.r
  const x = bubble.x + (dx / distance) * rim
  const y = bubble.y + (dy / distance) * rim
  ;(group.findOne('.leg-line') as Konva.Line).points([node.x, node.y, x, y])
  ;(group.findOne('.leg-port') as Konva.Circle).position({ x, y })
  group.opacity(dimmed ? DIMMED_OPACITY : LEG_OPACITY)
}
