import { ref, shallowRef, markRaw, onMounted, onUnmounted, type Ref } from 'vue'
import Konva from 'konva'
import { MOTION } from '@/ui/tokens'
import { readWheel, type WheelMemory } from '@/canvas/wheel'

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

const MIN_SCALE = 0.1
const MAX_SCALE = 5
/** A fit never zooms in past this: a handful of devices should not fill
 *  the window. */
const FIT_MAX_SCALE = 1.4
/** Bringing devices into view zooms in only as far as this, where their
 *  labels read comfortably. */
const FOCUS_SCALE = 0.9
const FIT_PAD = 70

function clampScale(scale: number): number {
  return Math.max(MIN_SCALE, Math.min(MAX_SCALE, scale))
}

export function useCanvas(containerRef: Ref<HTMLDivElement | null>) {
  // Konva objects must never be wrapped in Vue's reactive proxies: a proxied
  // scene graph pays proxy traps on every draw, and a proxied stage breaks
  // identity checks against raw event targets (e.target === stage).
  const stage = shallowRef<Konva.Stage | null>(null)
  // What lies behind the devices and their links: the Purdue view's bands,
  // the network view's bubbles.
  const backLayer = shallowRef<Konva.Layer | null>(null)
  const mainLayer = shallowRef<Konva.Layer | null>(null)
  const scale = ref(1)

  // Animation is skipped altogether for someone who asked the system for
  // less motion; everything simply appears where it would have ended up.
  const calm =
    typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)')
      : null
  function reducedMotion(): boolean {
    return calm?.matches ?? false
  }

  const wheelMemory: WheelMemory = { trackpadUntil: 0 }
  // The scale a pinch started from; its events give the scale relative to it.
  let pinchFrom = 1
  let removeGestures: (() => void) | null = null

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

    // Two fingers on a trackpad pan, a pinch zooms, a mouse wheel zooms:
    // which of them an event is, `readWheel` works out. Either way the page
    // itself must neither scroll nor zoom.
    s.on('wheel', (e) => {
      e.evt.preventDefault()
      const intent = readWheel(e.evt, wheelMemory)
      if (intent.kind === 'pan') {
        stopTween()
        s.position({ x: s.x() + intent.dx, y: s.y() + intent.dy })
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
    }
    const onGestureChange = (e: Event) => {
      e.preventDefault()
      const gesture = e as GestureEvent
      zoomAt(pointOf(gesture), pinchFrom * gesture.scale)
    }
    const onGestureEnd = (e: Event) => e.preventDefault()
    el.addEventListener('gesturestart', onGestureStart, { passive: false })
    el.addEventListener('gesturechange', onGestureChange, { passive: false })
    el.addEventListener('gestureend', onGestureEnd, { passive: false })
    removeGestures = () => {
      el.removeEventListener('gesturestart', onGestureStart)
      el.removeEventListener('gesturechange', onGestureChange)
      el.removeEventListener('gestureend', onGestureEnd)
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

  function tweenViewport(s: Konva.Stage, newScale: number, x: number, y: number, animate: boolean) {
    stopTween()
    if (!animate || reducedMotion()) {
      s.scale({ x: newScale, y: newScale })
      s.position({ x, y })
    } else {
      viewTween = new Konva.Tween({
        node: s,
        duration: MOTION.slow / 1000,
        easing: Konva.Easings.EaseInOut,
        scaleX: newScale,
        scaleY: newScale,
        x,
        y,
      })
      viewTween.play()
    }
    scale.value = newScale
  }

  /** The scale at which a content rect fills the viewport beside the panel
   *  on the left, with a margin around it. */
  function fitScale(s: Konva.Stage, bounds: Bounds, insetLeft: number, insetRight = 0): number {
    const availWidth = Math.max(1, s.width() - insetLeft - insetRight)
    return Math.min(
      (availWidth - FIT_PAD * 2) / bounds.width,
      (s.height() - FIT_PAD * 2) / bounds.height,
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
  ) {
    const availWidth = Math.max(1, s.width() - insetLeft - insetRight)
    tweenViewport(
      s,
      newScale,
      insetLeft + availWidth / 2 - (bounds.x + bounds.width / 2) * newScale,
      s.height() / 2 - (bounds.y + bounds.height / 2) * newScale,
      animate,
    )
  }

  /**
   * Center the given content rect in the viewport, zoomed to fit. `insetLeft`
   * reserves space on the left for the findings panel, which overlays the
   * canvas, so content frames into the clear area beside it.
   */
  function fitToContent(bounds: Bounds, insetLeft = 0, insetRight = 0, animate = true) {
    const s = stage.value
    if (!s || bounds.width <= 0 || bounds.height <= 0) return
    const fit = Math.min(fitScale(s, bounds, insetLeft, insetRight), FIT_MAX_SCALE)
    centreOn(s, bounds, insetLeft, clampScale(fit), animate, insetRight)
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

  /** Zoom by a factor around the viewport centre (the +/− buttons). */
  function zoomBy(factor: number) {
    const s = stage.value
    if (!s) return
    const oldScale = s.scaleX()
    const newScale = clampScale(oldScale * factor)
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
    removeGestures?.()
    removeGestures = null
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
    bringIntoView,
    zoomBy,
    reducedMotion,
  }
}
