import Konva from 'konva'
import { UI } from '@/ui/tokens'

/**
 * For tests that mount the canvas. There is nothing to draw on where they
 * run, and what Konva draws is not what they are about: the scene it is told
 * to hold is, and where the view stands. So the canvas gets a drawing
 * context that accepts every call, a size it is told instead of one laid
 * out, and the tests' own clock.
 */

const CONTEXT_CALLS = [
  'save',
  'restore',
  'scale',
  'rotate',
  'translate',
  'transform',
  'setTransform',
  'resetTransform',
  'beginPath',
  'closePath',
  'moveTo',
  'lineTo',
  'bezierCurveTo',
  'quadraticCurveTo',
  'arc',
  'arcTo',
  'ellipse',
  'rect',
  'roundRect',
  'fill',
  'stroke',
  'clip',
  'clearRect',
  'fillRect',
  'strokeRect',
  'fillText',
  'strokeText',
  'drawImage',
  'setLineDash',
  'putImageData',
]

function fakeContext(canvas: HTMLCanvasElement): Record<string, unknown> {
  const context: Record<string, unknown> = {
    canvas,
    measureText: (text: string) => ({ width: text.length * 6 }),
    getImageData: () => ({ data: new Uint8ClampedArray(4) }),
    getLineDash: () => [],
  }
  for (const name of CONTEXT_CALLS) context[name] = () => {}
  return context
}

/** Make a canvas of this size mountable. Call once, before any test. */
export function fakeCanvas(width: number, height: number): void {
  HTMLCanvasElement.prototype.getContext = function (this: HTMLCanvasElement) {
    return fakeContext(this)
  } as unknown as HTMLCanvasElement['getContext']
  Object.defineProperty(HTMLElement.prototype, 'clientWidth', {
    configurable: true,
    get: () => width,
  })
  Object.defineProperty(HTMLElement.prototype, 'clientHeight', {
    configurable: true,
    get: () => height,
  })
  // Konva keeps hold of the frame clock it found when it loaded. Give it the
  // one in force when it asks, so its tweens run on the tests' time.
  Konva.Util.requestAnimFrame = (callback: () => void) => {
    requestAnimationFrame(callback)
  }
  // The tokens come from the stylesheet in the app; here, names will do.
  for (const key of Object.keys(UI) as (keyof typeof UI)[]) UI[key] = `token-${key}`
}

/** The stage of the canvas mounted last. */
export function lastStage(): Konva.Stage {
  return Konva.stages[Konva.stages.length - 1]
}
