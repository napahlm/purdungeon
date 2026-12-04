import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { mount, type VueWrapper } from '@vue/test-utils'
import { nextTick } from 'vue'
import { host, PROJECT } from '@/components/sidebar/fixtures'

// The whole window, on a shell that holds one small project and a file of
// preferences. Everything the window asks is answered from here.
const backend = vi.hoisted(() => ({
  calls: [] as string[],
  preferences: {} as Record<string, unknown>,
  written: [] as Record<string, unknown>[],
  open: true,
}))

vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    backend.calls.push(command)
    switch (command) {
      case 'get_preferences':
        return JSON.parse(JSON.stringify(backend.preferences))
      case 'set_preferences':
        backend.preferences = JSON.parse(JSON.stringify(args.preferences))
        backend.written.push(backend.preferences)
        return null
      case 'get_project':
        return backend.open ? PROJECT : null
      case 'get_hosts':
        return [
          host(1),
          host(2),
          host(3),
          host(4, { ip_address: '10.0.2.4', network: '10.0.2.0/24', networks: ['10.0.2.0/24'] }),
        ]
      case 'get_time_range':
        return [0, 0]
      case 'capture_status':
        return null
      default:
        // Every list the window asks for is empty.
        return command.startsWith('save_') || command.startsWith('set_') ? null : []
    }
  },
}))
vi.mock('@tauri-apps/api/webviewWindow', () => ({
  getCurrentWebviewWindow: () => ({ onDragDropEvent: async () => () => {} }),
}))
vi.mock('@tauri-apps/api/event', () => ({ listen: async () => () => {} }))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: async () => null, save: async () => null }))

// Which key opens the settings depends on the platform, which the tests
// choose.
const platform = vi.hoisted(() => ({ mac: false }))
vi.mock('@/ui/platform', async (original) => ({
  ...(await original<typeof import('@/ui/platform')>()),
  get isMac() {
    return platform.mac
  },
}))

import App from './App.vue'
import { useAppStore } from '@/stores/app'
import { usePreferencesStore } from '@/stores/preferences'
import { useTopologyStore } from '@/stores/topology'
import { TUNING, resetTuning } from '@/canvas/bubbles/tuning'
import { fakeCanvas } from '@/canvas/testing'
import { DETAIL_PANEL_WIDTH, PHYSICS_PANEL_WIDTH, VIEW_CONTROLS_WIDTH } from '@/ui/layout'

beforeAll(() => fakeCanvas(1200, 800))

describe('the window', () => {
  let wrapper: VueWrapper

  /** Let what the window asked for arrive, and what it started run. */
  async function settle(ms = 1200) {
    for (let round = 0; round < 6; round++) {
      await nextTick()
      await vi.advanceTimersByTimeAsync(ms / 6)
    }
    await nextTick()
  }

  async function open() {
    wrapper = mount(App, { attachTo: document.body })
    await settle()
  }

  function press(fields: KeyboardEventInit): KeyboardEvent {
    const event = new KeyboardEvent('keydown', { bubbles: true, cancelable: true, ...fields })
    document.body.dispatchEvent(event)
    return event
  }

  const dialog = () => wrapper.find('[role="dialog"]')
  const panel = () => wrapper.find('section[aria-label="Canvas physics"]')
  const button = (label: string) =>
    wrapper.findAll('button').find((b) => b.text().startsWith(label))!

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.useFakeTimers({
      toFake: [
        'setTimeout',
        'clearTimeout',
        'setInterval',
        'clearInterval',
        'requestAnimationFrame',
        'cancelAnimationFrame',
        'performance',
        'Date',
      ],
    })
    backend.calls = []
    backend.preferences = {}
    backend.written = []
    backend.open = true
    platform.mac = false
  })

  afterEach(async () => {
    wrapper.unmount()
    await vi.advanceTimersByTimeAsync(1000)
    vi.useRealTimers()
    resetTuning()
    delete document.documentElement.dataset.motion
  })

  it('reads the preferences before it shows a project, which is laid out by them', async () => {
    backend.preferences = {
      scroll: 'trackpad',
      motion: 'calm',
      physics: { minRadius: 136, bubbleGap: 90 },
    }
    await open()
    expect(backend.calls.indexOf('get_preferences')).toBeGreaterThanOrEqual(0)
    expect(backend.calls.indexOf('get_preferences')).toBeLessThan(
      backend.calls.indexOf('get_project'),
    )
    const preferences = usePreferencesStore()
    expect(preferences.loaded).toBe(true)
    expect(preferences.wheel.mode).toBe('trackpad')
    expect(document.documentElement.dataset.motion).toBe('calm')

    // The canvas is up, and its first layout went by the saved numbers: no
    // bubble was ever drawn at the built-in size.
    expect(wrapper.find('canvas').exists()).toBe(true)
    const bubbles = useTopologyStore().bubbles
    expect(bubbles).toHaveLength(2)
    for (const bubble of bubbles) expect(bubble.r).toBeGreaterThanOrEqual(136)
    const apart = Math.hypot(bubbles[0].x - bubbles[1].x, bubbles[0].y - bubbles[1].y)
    expect(apart).toBeGreaterThanOrEqual(bubbles[0].r + bubbles[1].r + 90 - 0.1)
    // Nothing was written back for having been read.
    expect(backend.written).toEqual([])
  })

  it('opens the settings of the app from the project menu, apart from the project’s own', async () => {
    await open()
    expect(dialog().exists()).toBe(false)
    await button(PROJECT.name).trigger('click')
    // Two different things, named apart.
    expect(button('Project settings…').exists()).toBe(true)
    const entry = button('App settings…')
    expect(entry.text()).toContain('Ctrl ,')
    await entry.trigger('click')

    expect(dialog().exists()).toBe(true)
    expect(dialog().attributes('aria-modal')).toBe('true')
    expect(dialog().text()).toContain('App settings')
    expect(dialog().text()).toContain('Kept on this computer')
    expect(useAppStore().showSettings).toBe(false)
    // The menu it came from is closed.
    expect(wrapper.findAll('button').some((b) => b.text() === 'Close project')).toBe(false)
  })

  it('opens and closes them with Ctrl+, and on macOS with Cmd+,', async () => {
    await open()
    const comma = press({ key: ',', ctrlKey: true })
    await nextTick()
    expect(comma.defaultPrevented).toBe(true)
    expect(dialog().exists()).toBe(true)
    press({ key: ',', ctrlKey: true })
    await nextTick()
    expect(dialog().exists()).toBe(false)
    // Not the other platform's key, and not a bare comma.
    press({ key: ',', metaKey: true })
    press({ key: ',' })
    await nextTick()
    expect(dialog().exists()).toBe(false)

    platform.mac = true
    press({ key: ',', ctrlKey: true })
    await nextTick()
    expect(dialog().exists()).toBe(false)
    press({ key: ',', metaKey: true })
    await nextTick()
    expect(dialog().exists()).toBe(true)

    // Escape closes the dialog, and only the dialog.
    useTopologyStore().selectNode(1)
    press({ key: 'Escape' })
    await nextTick()
    expect(dialog().exists()).toBe(false)
    expect(useTopologyStore().selectedNodeId).toBe(1)
  })

  it('leaves the shortcut alone while the project’s settings are open', async () => {
    await open()
    useAppStore().showSettings = true
    await nextTick()
    press({ key: ',', ctrlKey: true })
    await nextTick()
    expect(dialog().exists()).toBe(false)
    expect(useAppStore().showSettings).toBe(true)
  })

  it('has them on the start screen too, where there is no menu to open them from', async () => {
    backend.open = false
    await open()
    expect(wrapper.find('canvas').exists()).toBe(false)
    press({ key: ',', ctrlKey: true })
    await nextTick()
    expect(dialog().exists()).toBe(true)
  })

  it('shows the physics panel on the canvas when asked, and remembers it', async () => {
    await open()
    expect(panel().exists()).toBe(false)
    press({ key: ',', ctrlKey: true })
    await nextTick()
    await button('Open the physics panel').trigger('click')
    await settle(600)
    expect(dialog().exists()).toBe(false)
    expect(panel().exists()).toBe(true)
    expect(backend.preferences).toMatchObject({ physics_panel: true })

    // A slider of it moves the layout that is on the canvas.
    const topology = useTopologyStore()
    const radius = topology.bubbles[0].r
    await panel().get('input[aria-label="Rim padding"]').setValue('100')
    await settle(3000)
    expect(TUNING.rimPad).toBe(100)
    expect(topology.bubbles[0].r).toBeCloseTo(radius + 44, 6)
    expect(backend.preferences).toMatchObject({ physics: { rimPad: 100 } })

    await panel().get('button[aria-label^="Close the physics panel"]').trigger('click')
    await settle(600)
    expect(panel().exists()).toBe(false)
    expect(backend.preferences).toMatchObject({ physics_panel: false })
  })

  it('opens with the physics panel where it was left open, clear of the legend above it', async () => {
    backend.preferences = { physics_panel: true }
    await open()
    expect(panel().exists()).toBe(true)
    // In the room it is given: under the legend, beside the view controls.
    const room = panel().element.parentElement!
    expect(room.style.right).toBe(`${12 + VIEW_CONTROLS_WIDTH + 8}px`)
    expect(room.style.bottom).toBe('12px')
    expect(Number.parseFloat(room.style.top)).toBeGreaterThanOrEqual(24)
    // It gives way to a detail panel as the legend does.
    useTopologyStore().selectNode(1)
    await nextTick()
    expect(room.style.right).toBe(`${DETAIL_PANEL_WIDTH + 12 + VIEW_CONTROLS_WIDTH + 8}px`)
    // And is as wide as the room it is given was worked out for.
    expect(panel().element.getAttribute('style')).toContain(`width: ${PHYSICS_PANEL_WIDTH}px`)
  })

  it('keeps the page from zooming, anywhere but on the canvas', async () => {
    await open()
    const send = (on: Element) => {
      const event = new WheelEvent('wheel', { bubbles: true, cancelable: true, deltaY: -100 })
      Object.assign(event, { ctrlKey: true, metaKey: false, shiftKey: false })
      on.dispatchEvent(event)
      return event
    }
    expect(send(wrapper.get('header').element).defaultPrevented).toBe(true)
    expect(press({ key: '=', code: 'Equal', ctrlKey: true }).defaultPrevented).toBe(true)
    expect(press({ key: '0', code: 'Digit0', metaKey: true }).defaultPrevented).toBe(true)
    // Gone with the window.
    const header = wrapper.get('header').element
    wrapper.unmount()
    expect(send(header).defaultPrevented).toBe(false)
    wrapper = mount(App, { attachTo: document.body })
    await settle()
  })
})
