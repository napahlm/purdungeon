/**
 * Keeps the page itself from zooming.
 *
 * On Windows the webview hands a touchpad pinch to the page only when its
 * own zooming is switched on (`tauri.windows.conf.json`), and with that on
 * it would also scale the whole window, header and panels and all, for a
 * Ctrl+wheel or a pinch anywhere and for Ctrl with plus, minus or zero.
 * Only the canvas zooms in this app. So every such wheel event is cancelled
 * here unless it lands on something that reads it itself, and so are the
 * keys. The other webviews never zoom the page; there this changes nothing.
 */

/** The attribute of an element that reads Ctrl+wheel itself and cancels it:
 *  the canvas. Events on it, or inside it, are left to it. */
export const OWNS_ZOOM = 'data-owns-zoom'

/** The keys that zoom a page with Ctrl or Cmd held, as characters and, for
 *  layouts where the character sits elsewhere, as places on the keyboard. */
const ZOOM_KEYS = new Set(['=', '+', '-', '_', '0'])
const ZOOM_CODES = new Set(['Equal', 'Minus', 'Digit0', 'NumpadAdd', 'NumpadSubtract', 'Numpad0'])

/** Whether these keys would zoom the page. */
export function zoomsPage(
  event: Pick<KeyboardEvent, 'key' | 'code' | 'ctrlKey' | 'metaKey'>,
): boolean {
  return (
    (event.ctrlKey || event.metaKey) && (ZOOM_KEYS.has(event.key) || ZOOM_CODES.has(event.code))
  )
}

/**
 * Start guarding `target`, and return what stops it. The listeners run
 * before any other (capture) and may cancel (not passive); they keep
 * nothing from reaching whoever else listens.
 */
export function guardPageZoom(target: Window = window): () => void {
  const onWheel = (event: WheelEvent) => {
    if (!event.ctrlKey) return
    const on = event.target
    if (on instanceof Element && on.closest(`[${OWNS_ZOOM}]`)) return
    event.preventDefault()
  }
  const onKeydown = (event: KeyboardEvent) => {
    if (zoomsPage(event)) event.preventDefault()
  }
  target.addEventListener('wheel', onWheel, { capture: true, passive: false })
  target.addEventListener('keydown', onKeydown, { capture: true })
  return () => {
    target.removeEventListener('wheel', onWheel, { capture: true })
    target.removeEventListener('keydown', onKeydown, { capture: true })
  }
}
