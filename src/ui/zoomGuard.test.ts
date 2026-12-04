import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { OWNS_ZOOM, guardPageZoom, zoomsPage } from './zoomGuard'

describe('keeping the page from zooming', () => {
  let stop: () => void
  let page: HTMLElement
  let canvas: HTMLElement
  let onCanvas: HTMLElement

  /** Send a wheel event to an element, as the webview would. */
  function wheel(target: Element, fields: WheelEventInit = {}): WheelEvent {
    const event = new WheelEvent('wheel', { bubbles: true, cancelable: true, ...fields })
    // The DOM the tests run in leaves the keys held out of its wheel events.
    Object.assign(event, {
      ctrlKey: fields.ctrlKey ?? false,
      metaKey: fields.metaKey ?? false,
      shiftKey: fields.shiftKey ?? false,
    })
    target.dispatchEvent(event)
    return event
  }

  function key(fields: KeyboardEventInit): KeyboardEvent {
    const event = new KeyboardEvent('keydown', { bubbles: true, cancelable: true, ...fields })
    page.dispatchEvent(event)
    return event
  }

  beforeEach(() => {
    page = document.createElement('div')
    page.innerHTML = `
      <header><button id="menu">Project</button></header>
      <aside id="list" style="overflow: auto"><p>Files</p></aside>
      <div id="canvas" ${OWNS_ZOOM}><div><canvas></canvas></div></div>`
    document.body.appendChild(page)
    canvas = page.querySelector('#canvas')!
    onCanvas = page.querySelector('canvas')!
    stop = guardPageZoom()
  })

  afterEach(() => {
    stop()
    page.remove()
  })

  it('cancels a Ctrl+wheel and a pinch anywhere but on the canvas', () => {
    // A mouse wheel with Ctrl over the header, and a touchpad pinch over a
    // list, which Chromium sends as a wheel event with Ctrl set.
    expect(
      wheel(page.querySelector('#menu')!, { deltaY: -100, ctrlKey: true }).defaultPrevented,
    ).toBe(true)
    expect(
      wheel(page.querySelector('#list p')!, { deltaY: 2.5, ctrlKey: true }).defaultPrevented,
    ).toBe(true)
    expect(wheel(document.body, { deltaY: 2.5, ctrlKey: true }).defaultPrevented).toBe(true)
  })

  it('leaves the canvas its own, to read and to cancel itself', () => {
    const heard = vi.fn((event: Event) => event.preventDefault())
    canvas.addEventListener('wheel', heard)
    // On the element, and on what Konva puts inside it.
    const direct = wheel(canvas, { deltaY: -3, ctrlKey: true })
    const inside = wheel(onCanvas, { deltaY: -3, ctrlKey: true })
    expect(heard).toHaveBeenCalledTimes(2)
    // Cancelled, but by the canvas: with nobody there to do it, the guard
    // would have left them alone.
    expect(direct.defaultPrevented && inside.defaultPrevented).toBe(true)
    canvas.removeEventListener('wheel', heard)
    expect(wheel(onCanvas, { deltaY: -3, ctrlKey: true }).defaultPrevented).toBe(false)
  })

  it('stops nothing from reaching whoever listens, and leaves plain scrolling alone', () => {
    const list = page.querySelector('#list')!
    const heard = vi.fn()
    list.addEventListener('wheel', heard)
    // Scrolling a list is not zooming.
    expect(wheel(list, { deltaY: 40 }).defaultPrevented).toBe(false)
    expect(wheel(list, { deltaY: 40, shiftKey: true }).defaultPrevented).toBe(false)
    // Cmd with the wheel zooms no page.
    expect(wheel(list, { deltaY: 40, metaKey: true }).defaultPrevented).toBe(false)
    // A cancelled one is still heard.
    expect(wheel(list, { deltaY: 40, ctrlKey: true }).defaultPrevented).toBe(true)
    expect(heard).toHaveBeenCalledTimes(4)
  })

  it('cancels the keys that zoom a page, with Ctrl or with Cmd', () => {
    for (const held of [{ ctrlKey: true }, { metaKey: true }]) {
      expect(key({ key: '=', code: 'Equal', ...held }).defaultPrevented).toBe(true)
      expect(key({ key: '+', code: 'Equal', shiftKey: true, ...held }).defaultPrevented).toBe(true)
      expect(key({ key: '-', code: 'Minus', ...held }).defaultPrevented).toBe(true)
      expect(key({ key: '0', code: 'Digit0', ...held }).defaultPrevented).toBe(true)
      // The number pad, and a layout whose plus is a key of its own.
      expect(key({ key: '+', code: 'NumpadAdd', ...held }).defaultPrevented).toBe(true)
      expect(key({ key: '-', code: 'NumpadSubtract', ...held }).defaultPrevented).toBe(true)
      expect(key({ key: '+', code: 'BracketRight', ...held }).defaultPrevented).toBe(true)
    }
  })

  it('leaves every other key, and the same keys without Ctrl or Cmd', () => {
    expect(key({ key: '=', code: 'Equal' }).defaultPrevented).toBe(false)
    expect(key({ key: '-', code: 'Minus' }).defaultPrevented).toBe(false)
    expect(key({ key: '0', code: 'Digit0' }).defaultPrevented).toBe(false)
    expect(key({ key: 'k', code: 'KeyK', ctrlKey: true }).defaultPrevented).toBe(false)
    expect(key({ key: ',', code: 'Comma', metaKey: true }).defaultPrevented).toBe(false)
    expect(key({ key: '1', code: 'Digit1', ctrlKey: true }).defaultPrevented).toBe(false)
    expect(zoomsPage({ key: 'ArrowUp', code: 'ArrowUp', ctrlKey: true, metaKey: false })).toBe(
      false,
    )
  })

  it('is gone when it is stopped', () => {
    stop()
    expect(wheel(page, { deltaY: -100, ctrlKey: true }).defaultPrevented).toBe(false)
    expect(key({ key: '=', code: 'Equal', ctrlKey: true }).defaultPrevented).toBe(false)
  })
})
