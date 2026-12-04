import type Konva from 'konva'
import { isMac } from '@/ui/platform'

type Keys = Pick<MouseEvent, 'metaKey' | 'ctrlKey' | 'shiftKey'>

/**
 * Whether a click with these keys held adds the thing clicked to the
 * selection, or takes it out, instead of selecting it alone: Shift and Ctrl
 * anywhere, and Cmd on macOS. Ctrl counts on macOS too, where the system
 * would have it ask for a context menu: it is the name the gesture goes by.
 */
export function addsToSelection(keys: Keys, mac = isMac): boolean {
  return keys.shiftKey || keys.ctrlKey || (mac && keys.metaKey)
}

/**
 * Call `handler` when something on the canvas is clicked or tapped, saying
 * whether the press toggles.
 *
 * On macOS a Ctrl-click asks for the context menu, and whether a click
 * follows is the engine's choice. So the menu is suppressed and the press
 * answered from that event; a click that does follow belongs to the same
 * press and is not answered a second time.
 */
export function onPress(node: Konva.Node, handler: (toggle: boolean) => void): void {
  let answered = false
  node.on('mousedown touchstart', () => {
    answered = false
  })
  node.on('contextmenu', (e: Konva.KonvaEventObject<MouseEvent>) => {
    if (!isMac || !e.evt.ctrlKey) return
    e.evt.preventDefault()
    e.cancelBubble = true
    answered = true
    handler(true)
  })
  node.on('click tap', (e: Konva.KonvaEventObject<MouseEvent | TouchEvent>) => {
    e.cancelBubble = true
    if (answered) {
      answered = false
      return
    }
    handler(addsToSelection(e.evt))
  })
}
