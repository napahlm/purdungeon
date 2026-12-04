import { ref, shallowRef, markRaw, onMounted, onUnmounted, type Ref } from 'vue'
import Konva from 'konva'
import { MOTION } from '@/ui/tokens'
import { readWheel, type WheelMemory } from '@/canvas/wheel'
import { inputWatched, noteGesture, noteWheel } from '@/canvas/inputLog'
import { KeyMotion, keyAction, takesKeys } from '@/canvas/keys'
import { OWNS_ZOOM } from '@/ui/zoomGuard'
import { useAppStore } from '@/stores/app'
import { usePreferencesStore } from '@/stores/preferences'

interface Bounds {
  x: number
  y: number
  width: number
  height: number
}

/** WebKit's pinch event, which the DOM typings do not know. `scale` is
 *  relative to where the gesture started. */
interface GestureEvent extends UIEvent {
  scale: number
  clientX: number
  clientY: number
}

export interface CanvasOptions {
  /** Frame everything that is drawn, which the `0` key asks for. What is
   *  drawn, and beside which panels, is known to whoever draws it. */
  fit?: () => void
}

const MIN_SCALE = 0.1
const MAX_SCALE = 5
/** A fit never zooms in past this: a handful of devices should not fill
 *  the window. */
const FIT_MAX_SCALE = 1.4
/** Bringing devices into view zooms in only as far as this, where their
 *  labels read comfortably. */
const FOCUS_SCALE = 0.9
const FIT_PAD = 70
/** How quickly a pan that came as one coarse step is caught up with: after
 *  this many milliseconds, about a third of it is left to go. */
const GLIDE_MS = 60

function clampScale(scale: number): number {
  return Math.max(MIN_SCALE, Math.min(MAX_SCALE, scale))
}

export function useCanvas(containerRef: Ref<HTMLDivElement | null>, options: CanvasOptions = {}) {
  // Konva objects must never be wrapped in Vue's reactive proxies: a proxied
  // scene graph pays proxy traps on every draw, and a proxied stage breaks
  // identity checks against raw event targets (e.target === stage).
  const stage = shallowRef<Konva.Stage | null>(null)
  // What lies behind the devices and their links: the Purdue view's bands,
  // the network view's bubbles.
  const backLayer = shallowRef<Konva.Layer | null>(null)
  const mainLayer = shallowRef<Konva.Layer | null>(null)
  const scale = ref(1)

  const preferences = usePreferencesStore()
  const appStore = useAppStore()

  // Animation is skipped altogether for someone who asked for less motion,
  // of the system or of the app; everything simply appears where it would
  // have ended up.
  function reducedMotion(): boolean {
    return preferences.calm
  }

  const wheelMemory: WheelMemory = { trackpadUntil: 0 }
  // The scale a pinch started from; its events give the scale relative to it.
  let pinchFrom = 1
  let removeListeners: (() => void) | null = null

  /** Zoom to a scale, keeping the point of the viewport under `point` where
   *  it is. Manual zoom takes over from any running fit or zoom animation. */
  function zoomAt(point: { x: number; y: number }, target: number) {
    const s = stage.value
    if (!s) return
    stopTween()
    const from = s.scaleX()
    const to = clampScale(target)
    if (to === from) return
    const anchor = { x: (point.x - s.x()) / from, y: (point.y - s.y()) / from }
    s.scale({ x: to, y: to })
    s.position({ x: point.x - anchor.x * to, y: point.y - anchor.y * to })
    scale.value = to
  }

  /** Move the view at once. A pan by hand takes over from a running fit. */
  function panBy(dx: number, dy: number) {
    const s = stage.value
    if (!s) return
    stopTween()
    s.position({ x: s.x() + dx, y: s.y() + dy })
  }

  // ── A coarse pan, eased ────────────────────────────────────────────────

  // Two fingers on a trackpad report every few pixels of their way, and the
  // view follows them exactly. A wheel that pans (Shift held, or a touchpad
  // whose driver speaks in wheel notches) reports a hundred pixels at once:
  // made in one jump that looks stiff, so what such a step still has to
  // travel is kept here and covered over the next few frames.
  let glideX = 0
  let glideY = 0
  let glideFrame = 0
  let glideAt = 0

  function glide(dx: number, dy: number) {
    stopTween()
    glideX += dx
    glideY += dy
    if (glideFrame !== 0) return
    glideAt = performance.now()
    glideFrame = requestAnimationFrame(glideTick)
  }

  function glideTick() {
    glideFrame = 0
    const s = stage.value
    if (!s) return
    const now = performance.now()
    // The share of what is left that this stretch of time covers, whatever
    // the display's rate.
    const share = 1 - Math.exp(-(now - glideAt) / GLIDE_MS)
    glideAt = now
    let stepX = glideX * share
    let stepY = glideY * share
    // The last half pixel is not worth another frame.
    if (Math.abs(glideX - stepX) < 0.5 && Math.abs(glideY - stepY) < 0.5) {
      stepX = glideX
      stepY = glideY
    }
    glideX -= stepX
    glideY -= stepY
    s.position({ x: s.x() + stepX, y: s.y() + stepY })
    if (glideX !== 0 || glideY !== 0) glideFrame = requestAnimationFrame(glideTick)
  }

  function stopGlide() {
    if (glideFrame !== 0) cancelAnimationFrame(glideFrame)
    glideFrame = 0
    glideX = 0
    glideY = 0
  }

  // ── The keyboard ───────────────────────────────────────────────────────

  const keys = new KeyMotion()
  let keyFrame = 0
  // Whether Shift is held, which the arrows go faster for.
  let fast = false
  let pointerOver = false

  /**
   * Whether a key pressed now is meant for the canvas: it has the keyboard,
   * or the pointer rests on it and nothing that uses the keys itself has
   * the keyboard. Never while the canvas is behind the capture tab or
   * behind a dialog.
   */
  function keysAreOurs(): boolean {
    const el = containerRef.value
    if (!el || appStore.activeView !== 'topology') return false
    if (appStore.showSettings || preferences.settingsOpen) return false
    const focused = document.activeElement
    if (focused && el.contains(focused)) return true
    return pointerOver && !takesKeys(focused)
  }

  function keyTick() {
    keyFrame = 0
    const s = stage.value
    if (!s) {
      keys.clear()
      return
    }
    const step = keys.advance(performance.now(), fast)
    if (step.dx !== 0 || step.dy !== 0) {
      panBy(step.dx * preferences.panSpeed, step.dy * preferences.panSpeed)
    }
    if (step.zoom !== 0) {
      zoomAt(
        { x: s.width() / 2, y: s.height() / 2 },
        s.scaleX() * Math.exp(step.zoom * preferences.zoomSpeed),
      )
    }
    if (keys.active) keyFrame = requestAnimationFrame(keyTick)
  }

  function onKeydown(e: KeyboardEvent) {
    fast = e.shiftKey
    // With Cmd held, macOS does not say when another key comes up: what is
    // held is let go now, or it would carry the view away for good.
    if (e.metaKey) keys.releaseAll(performance.now())
    // Something nearer to the key has already taken it.
    if (e.defaultPrevented) return
    const action = keyAction(e)
    if (!action || !keysAreOurs()) return
    e.preventDefault()
    // The keyboard's own repeat is not needed: a held key is followed
    // frame by frame until it comes up.
    if (e.repeat) return
    if (action === 'fit') {
      options.fit?.()
      return
    }
    keys.press(action, performance.now())
    if (keyFrame === 0) keyFrame = requestAnimationFrame(keyTick)
  }

  function onKeyup(e: KeyboardEvent) {
    fast = e.shiftKey
    // Whatever else is held by now, this key is let go.
    const action = keyAction({ key: e.key, ctrlKey: false, metaKey: false, altKey: false })
    if (action && action !== 'fit') keys.release(action, performance.now())
  }

  /** The window lost the keyboard: no key coming up will be heard. */
  function onBlur() {
    keys.releaseAll(performance.now())
    fast = false
  }

  function init() {
    const el = containerRef.value
    if (!el) return

    // A pixel of jitter during a click must stay a click, not become a
    // stage pan or node drag that swallows the click event.
    Konva.dragDistance = 3

    const s = new Konva.Stage({
      container: el,
      width: el.clientWidth,
      height: el.clientHeight,
      draggable: true,
    })

    const back = new Konva.Layer()
    const layer = new Konva.Layer()
    s.add(back)
    s.add(layer)

    // Taking hold of the canvas takes over from a fit or a zoom that is
    // still on its way: the view goes where the hand takes it.
    s.on('dragstart', (e) => {
      if (e.target !== s) return
      stopTween()
      stopGlide()
    })

    // A Ctrl+wheel or a pinch here is read below and cancelled; whatever
    // keeps the page from zooming leaves this element's events alone.
    el.setAttribute(OWNS_ZOOM, '')

    // `scroll-axis-lock: none` is a CSS property Chromium is about to ship.
    // It tells the browser not to lock a scroll gesture to one axis, which
    // is what a precision touchpad on Windows does to two fingers moving
    // almost straight. It is specified for scroll containers; whether it
    // also frees the wheel events an element handles itself, as this one
    // does, is not documented and has not been tried here. An engine that
    // does not know the property ignores it, so it costs nothing to say.
    el.style.setProperty('scroll-axis-lock', 'none')

    // Reachable with Tab, so the view can be moved with no pointer at all.
    // The focus ring is drawn inside the edge: outside it, the frame the
    // canvas sits in would clip it away.
    el.tabIndex = 0
    el.setAttribute('role', 'group')
    el.setAttribute(
      'aria-label',
      'Network map. Arrow keys pan, plus and minus zoom, zero fits it in view.',
    )
    el.style.outlineOffset = '-2px'

    // Two fingers on a trackpad pan, a pinch zooms, a mouse wheel zooms:
    // which of them an event is, `readWheel` works out, or the user's
    // setting says. Either way the page itself must neither scroll nor zoom.
    s.on('wheel', (e) => {
      e.evt.preventDefault()
      const intent = readWheel(e.evt, wheelMemory, preferences.wheel)
      if (inputWatched()) noteWheel(e.evt, intent)
      if (intent.kind === 'pan') {
        if (intent.coarse && !reducedMotion()) glide(intent.dx, intent.dy)
        else panBy(intent.dx, intent.dy)
        return
      }
      const pointer = s.getPointerPosition()
      if (pointer) zoomAt(pointer, s.scaleX() * intent.factor)
    })

    // WebKit (the macOS app) reports a pinch as gesture events rather than
    // as wheel events with Ctrl set.
    const pointOf = (e: GestureEvent) => {
      const box = el.getBoundingClientRect()
      return { x: e.clientX - box.left, y: e.clientY - box.top }
    }
    const onGestureStart = (e: Event) => {
      e.preventDefault()
      pinchFrom = s.scaleX()
      if (inputWatched()) noteGesture('gesturestart', (e as GestureEvent).scale, e.timeStamp)
    }
    const onGestureChange = (e: Event) => {
      e.preventDefault()
      const gesture = e as GestureEvent
      if (inputWatched()) noteGesture('gesturechange', gesture.scale, e.timeStamp)
      zoomAt(pointOf(gesture), pinchFrom * gesture.scale ** preferences.zoomSpeed)
    }
    const onGestureEnd = (e: Event) => {
      e.preventDefault()
      if (inputWatched()) noteGesture('gestureend', (e as GestureEvent).scale, e.timeStamp)
    }
    const onPointerEnter = () => (pointerOver = true)
    const onPointerLeave = () => (pointerOver = false)
    el.addEventListener('gesturestart', onGestureStart, { passive: false })
    el.addEventListener('gesturechange', onGestureChange, { passive: false })
    el.addEventListener('gestureend', onGestureEnd, { passive: false })
    el.addEventListener('pointerenter', onPointerEnter)
    el.addEventListener('pointerleave', onPointerLeave)
    // On the window, after everything nearer to the key has had its say.
    window.addEventListener('keydown', onKeydown)
    window.addEventListener('keyup', onKeyup)
    window.addEventListener('blur', onBlur)
    removeListeners = () => {
      el.removeEventListener('gesturestart', onGestureStart)
      el.removeEventListener('gesturechange', onGestureChange)
      el.removeEventListener('gestureend', onGestureEnd)
      el.removeEventListener('pointerenter', onPointerEnter)
      el.removeEventListener('pointerleave', onPointerLeave)
      window.removeEventListener('keydown', onKeydown)
      window.removeEventListener('keyup', onKeyup)
      window.removeEventListener('blur', onBlur)
    }

    stage.value = markRaw(s)
    backLayer.value = markRaw(back)
    mainLayer.value = markRaw(layer)
  }

  function resize() {
    const el = containerRef.value
    const s = stage.value
    if (!el || !s) return
    s.width(el.clientWidth)
    s.height(el.clientHeight)
  }

  // One viewport tween at a time; a new fit or zoom replaces the running one.
  let viewTween: Konva.Tween | null = null

  function stopTween() {
    viewTween?.destroy()
    viewTween = null
  }

  // Where the last fit sent the view, until something else sends it
  // elsewhere: how `isAsFitted` tells a view nobody has touched since.
  let fitTarget: { scale: number; x: number; y: number } | null = null

  function tweenViewport(
    s: Konva.Stage,
    newScale: number,
    x: number,
    y: number,
    animate: boolean,
    fitted = false,
  ) {
    stopTween()
    // Where the view is sent replaces whatever a pan still had to travel.
    stopGlide()
    fitTarget = fitted ? { scale: newScale, x, y } : null
    if (!animate || reducedMotion()) {
      s.scale({ x: newScale, y: newScale })
      s.position({ x, y })
    } else {
      const tween = new Konva.Tween({
        node: s,
        duration: MOTION.slow / 1000,
        easing: Konva.Easings.EaseInOut,
        scaleX: newScale,
        scaleY: newScale,
        x,
        y,
        onFinish: () => {
          if (viewTween === tween) viewTween = null
        },
      })
      viewTween = tween
      tween.play()
    }
    scale.value = newScale
  }

  /** Whether the view is still where the last fit put it, or on its way
   *  there: nobody has panned or zoomed since. */
  function isAsFitted(): boolean {
    const s = stage.value
    if (!s || !fitTarget) return false
    if (viewTween) return true
    return (
      Math.abs(s.scaleX() - fitTarget.scale) < 1e-4 &&
      Math.abs(s.x() - fitTarget.x) < 0.5 &&
      Math.abs(s.y() - fitTarget.y) < 0.5
    )
  }

  /** The scale at which a content rect fills the part of the viewport the
   *  insets leave clear, with a margin around it. */
  function fitScale(
    s: Konva.Stage,
    bounds: Bounds,
    insetLeft: number,
    insetRight = 0,
    insetTop = 0,
  ): number {
    const availWidth = Math.max(1, s.width() - insetLeft - insetRight)
    const availHeight = Math.max(1, s.height() - insetTop)
    return Math.min(
      (availWidth - FIT_PAD * 2) / bounds.width,
      (availHeight - FIT_PAD * 2) / bounds.height,
    )
  }

  /** Put the middle of a content rect in the middle of the clear part of
   *  the viewport, at a scale. */
  function centreOn(
    s: Konva.Stage,
    bounds: Bounds,
    insetLeft: number,
    newScale: number,
    animate: boolean,
    insetRight = 0,
    insetTop = 0,
    fitted = false,
  ) {
    const availWidth = Math.max(1, s.width() - insetLeft - insetRight)
    const availHeight = Math.max(1, s.height() - insetTop)
    tweenViewport(
      s,
      newScale,
      insetLeft + availWidth / 2 - (bounds.x + bounds.width / 2) * newScale,
      insetTop + availHeight / 2 - (bounds.y + bounds.height / 2) * newScale,
      animate,
      fitted,
    )
  }

  /**
   * Center the given content rect in the viewport, zoomed to fit. `insetLeft`
   * reserves space on the left for the sidebar, which overlays the canvas,
   * so content frames into the clear area beside it. What overlays the top
   * right corner (the legend) is one of `corners`: a strip to keep clear at
   * the right, or one at the top. The one that shows the content larger is
   * taken; with none given the whole of the rest is used.
   */
  function fitToContent(
    bounds: Bounds,
    insetLeft = 0,
    corners: { right: number; top: number }[] = [],
    animate = true,
  ) {
    const s = stage.value
    if (!s || bounds.width <= 0 || bounds.height <= 0) return
    let best = { right: 0, top: 0 }
    let fit = fitScale(s, bounds, insetLeft)
    corners.forEach((corner, i) => {
      const scale = fitScale(s, bounds, insetLeft, corner.right, corner.top)
      if (i === 0 || scale > fit) {
        best = corner
        fit = scale
      }
    })
    centreOn(
      s,
      bounds,
      insetLeft,
      clampScale(Math.min(fit, FIT_MAX_SCALE)),
      animate,
      best.right,
      best.top,
      true,
    )
  }

  /**
   * Bring a content rect comfortably into view: centred, and at the scale
   * the view already has when it fits at that. It zooms out only as far as
   * it takes to fit, and in only when the view is so far out that the
   * devices' labels cannot be read.
   */
  function bringIntoView(bounds: Bounds, insetLeft = 0) {
    const s = stage.value
    if (!s || bounds.width <= 0 || bounds.height <= 0) return
    const fit = fitScale(s, bounds, insetLeft)
    const wanted = Math.min(fit, Math.max(s.scaleX(), Math.min(FOCUS_SCALE, FIT_MAX_SCALE)))
    centreOn(s, bounds, insetLeft, clampScale(wanted), true)
  }

  /** Zoom by a factor around the viewport centre (the +/− buttons), as far
   *  as the user's zoom speed makes of it. */
  function zoomBy(factor: number) {
    const s = stage.value
    if (!s) return
    const oldScale = s.scaleX()
    const newScale = clampScale(oldScale * factor ** preferences.zoomSpeed)
    if (newScale === oldScale) return
    const center = { x: s.width() / 2, y: s.height() / 2 }
    const anchor = {
      x: (center.x - s.x()) / oldScale,
      y: (center.y - s.y()) / oldScale,
    }
    tweenViewport(s, newScale, center.x - anchor.x * newScale, center.y - anchor.y * newScale, true)
  }

  // The container resizes when sibling panels open and close, not just with
  // the window, so observe the element itself.
  let resizeObserver: ResizeObserver | null = null

  onMounted(() => {
    init()
    resizeObserver = new ResizeObserver(() => resize())
    if (containerRef.value) resizeObserver.observe(containerRef.value)
  })

  onUnmounted(() => {
    resizeObserver?.disconnect()
    resizeObserver = null
    removeListeners?.()
    removeListeners = null
    if (keyFrame !== 0) cancelAnimationFrame(keyFrame)
    keyFrame = 0
    keys.clear()
    stopGlide()
    stopTween()
    stage.value?.destroy()
    stage.value = null
    backLayer.value = null
    mainLayer.value = null
  })

  return {
    stage,
    backLayer,
    mainLayer,
    scale,
    fitToContent,
    isAsFitted,
    bringIntoView,
    zoomBy,
    reducedMotion,
  }
}
