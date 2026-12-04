import Konva from 'konva'
import type { CanvasRoute } from '@/types/canvas'
import { UI } from '@/ui/tokens'
import { linkCurve } from './CanvasLink'

const ROUTE_OPACITY = 0.75

/**
 * The visual for a traced route between two neighbouring devices: thin,
 * neutral and dotted, so it can never be mistaken for a conversation. It
 * follows the same curve a link would, and sits under the links. A hop that
 * did not answer in between loosens the dots.
 *
 * Not interactive for now: the route to a device is listed in its panel.
 */
export function createRouteLine(route: CanvasRoute): Konva.Line {
  return new Konva.Line({
    points: linkCurve(route),
    bezier: true,
    lineCap: 'round',
    stroke: UI.textSecondary,
    strokeWidth: 1.25,
    dash: route.silentHops > 0 ? [1, 9] : [1, 5],
    opacity: ROUTE_OPACITY,
    id: `route-${route.key}`,
    listening: false,
    perfectDrawEnabled: false,
  })
}

/** Re-point a route line. `dimmed` is what a search or finding wants. */
export function updateRouteLine(line: Konva.Line, route: CanvasRoute, dimmed: boolean) {
  line.points(linkCurve(route))
  line.dash(route.silentHops > 0 ? [1, 9] : [1, 5])
  line.opacity(dimmed ? 0.12 : ROUTE_OPACITY)
}
