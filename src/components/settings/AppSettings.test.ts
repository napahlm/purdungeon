import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { nextTick } from 'vue'

// The dialog reaches the shell only through the preferences it changes.
const backend = vi.hoisted(() => ({
  file: null as Record<string, unknown> | null,
  fail: false,
}))
vi.mock('@tauri-apps/api/core', () => ({
  invoke: async (command: string, args: Record<string, unknown> = {}) => {
    if (command === 'set_preferences') {
      if (backend.fail) throw new Error('io error: disk full')
      backend.file = JSON.parse(JSON.stringify(args.preferences)) as Record<string, unknown>
      return null
    }
    if (command === 'get_preferences') return backend.file ?? {}
    return null
  },
}))

const platform = vi.hoisted(() => ({ mac: false }))
vi.mock('@/ui/platform', async (original) => ({
  ...(await original<typeof import('@/ui/platform')>()),
  get isMac() {
    return platform.mac
  },
}))

import AppSettings from './AppSettings.vue'
import { useAppStore } from '@/stores/app'
import { usePreferencesStore } from '@/stores/preferences'
import { TUNING, TUNING_DEFAULTS, resetTuning } from '@/canvas/bubbles/tuning'

describe('the settings of the app', () => {
  let wrapper: VueWrapper
  let opener: HTMLButtonElement

  const radio = (value: string) =>
    wrapper.get<HTMLInputElement>(`input[type="radio"][value="${value}"]`)
  const slider = (label: string) =>
    wrapper.get<HTMLInputElement>(`input[type="range"][aria-label="${label}"]`)
  const button = (label: string) => wrapper.findAll('button').find((b) => b.text() === label)!
  const dialog = () => wrapper.get<HTMLElement>('[role="dialog"]')

  function press(key: string, fields: KeyboardEventInit = {}): KeyboardEvent {
    const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...fields })
    ;(document.activeElement ?? document.body).dispatchEvent(event)
    return event
  }

  /** Open the dialog the way the window does: while its flag is set. */
  function open() {
    usePreferencesStore().settingsOpen = true
    wrapper = mount(AppSettings, { attachTo: document.body })
  }

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.useFakeTimers()
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    backend.file = null
    backend.fail = false
    platform.mac = false
    // Something on the page had the focus when the dialog was asked for.
    opener = document.createElement('button')
    document.body.appendChild(opener)
    opener.focus()
  })

  afterEach(() => {
    wrapper.unmount()
    opener.remove()
    vi.useRealTimers()
    vi.restoreAllMocks()
    resetTuning()
    delete document.documentElement.dataset.motion
  })

  it('says whose settings these are, and shows them as they stand', () => {
    const preferences = usePreferencesStore()
    preferences.setScroll('mouse')
    preferences.setPanSpeed(1.6)
    preferences.setMotion('calm')
    open()
    expect(dialog().attributes('aria-modal')).toBe('true')
    expect(wrapper.get('#app-settings-title').text()).toBe('App settings')
    expect(wrapper.text()).toContain('Kept on this computer, and the same for every project.')
    // The three ways of reading a scroll, each with what it does.
    expect(wrapper.text()).toContain('Tells a trackpad from a mouse wheel')
    expect(wrapper.text()).toContain('Two fingers always pan, and a pinch zooms.')
    expect(wrapper.text()).toContain('The wheel always zooms. Hold Shift to pan sideways')
    expect(radio('mouse').element.checked).toBe(true)
    expect(radio('auto').element.checked).toBe(false)
    expect(radio('calm').element.checked).toBe(true)
    expect(slider('Pan speed').element.value).toBe('1.6')
    expect(slider('Pan speed').attributes('aria-valuetext')).toBe('1.6×')
    expect(slider('Zoom speed').element.value).toBe('1')
    expect(wrapper.text()).toContain('1.6×')
    // The keys that move the view, as a reference.
    const keys = wrapper.findAll('kbd').map((k) => k.text())
    expect(keys).toEqual(['←', '↑', '↓', '→', 'Shift', '+', '−', '0'])
    expect(wrapper.text()).toContain('Fit the network in view')
    expect(wrapper.text()).toContain('Holding Ctrl while scrolling zooms')
  })

  it('names the key that zooms on a Mac as a Mac does', () => {
    platform.mac = true
    open()
    expect(wrapper.text()).toContain('Holding Ctrl or ⌘ while scrolling zooms')
  })

  it('applies a change at once, and keeps it a moment later', async () => {
    open()
    const preferences = usePreferencesStore()
    await radio('trackpad').setValue(true)
    expect(preferences.scroll).toBe('trackpad')
    expect(preferences.wheel.mode).toBe('trackpad')
    await slider('Pan speed').setValue('2.5')
    expect(preferences.panSpeed).toBe(2.5)
    await slider('Zoom speed').setValue('0.6')
    expect(preferences.zoomSpeed).toBe(0.6)
    await radio('calm').setValue(true)
    expect(preferences.calm).toBe(true)
    expect(document.documentElement.dataset.motion).toBe('calm')
    expect(wrapper.text()).toContain('2.5×')
    expect(wrapper.text()).toContain('Changes apply at once, and are kept.')

    expect(backend.file).toBeNull()
    await vi.advanceTimersByTimeAsync(400)
    expect(backend.file).toEqual({
      scroll: 'trackpad',
      pan_speed: 2.5,
      zoom_speed: 0.6,
      motion: 'calm',
      physics_panel: false,
      physics: {},
    })
  })

  it('puts a speed back to where it follows the fingers', async () => {
    open()
    const preferences = usePreferencesStore()
    const resets = () => wrapper.findAll('button').filter((b) => b.text() === 'Reset')
    // Out of the way while there is nothing to put back, yet in its place.
    expect(resets()).toHaveLength(2)
    expect(resets().every((b) => b.classes().includes('invisible'))).toBe(true)
    await slider('Pan speed').setValue('3')
    expect(resets()[0].classes()).not.toContain('invisible')
    expect(resets()[1].classes()).toContain('invisible')
    await resets()[0].trigger('click')
    expect(preferences.panSpeed).toBe(1)
    expect(slider('Pan speed').element.value).toBe('1')
    expect(resets()[0].classes()).toContain('invisible')
  })

  it('says so quietly when a change could not be kept, and goes on working', async () => {
    open()
    backend.fail = true
    await slider('Zoom speed').setValue('2')
    await vi.advanceTimersByTimeAsync(400)
    expect(usePreferencesStore().zoomSpeed).toBe(2)
    expect(wrapper.text()).toContain('Your settings could not be saved.')
    expect(wrapper.text()).not.toContain('Changes apply at once')
    // The next change is tried, and when it goes through the notice goes.
    backend.fail = false
    await radio('mouse').setValue(true)
    await vi.advanceTimersByTimeAsync(400)
    expect(wrapper.text()).toContain('Changes apply at once, and are kept.')
    expect(backend.file).toMatchObject({ zoom_speed: 2, scroll: 'mouse' })
  })

  it('leads to the physics panel, on the canvas', async () => {
    const appStore = useAppStore()
    appStore.activeView = 'capture'
    open()
    const preferences = usePreferencesStore()
    await button('Open the physics panel').trigger('click')
    expect(preferences.physicsPanel).toBe(true)
    expect(appStore.activeView).toBe('topology')
    expect(preferences.settingsOpen).toBe(false)
  })

  it('resets the physics from here, says how much differs, and takes the reset back', async () => {
    const preferences = usePreferencesStore()
    open()
    expect(button('Reset physics to defaults').attributes('disabled')).toBeDefined()
    expect(wrapper.text()).toContain('Every number is the built-in one.')

    preferences.tune('damping', 0.7)
    await nextTick()
    expect(wrapper.text()).toContain('1 number differs from the built-in one.')
    preferences.tune('bubbleGap', 80)
    await nextTick()
    expect(wrapper.text()).toContain('2 numbers differ from the built-in ones.')

    await button('Reset physics to defaults').trigger('click')
    expect(TUNING).toEqual(TUNING_DEFAULTS)
    expect(wrapper.text()).toContain('Every number is the built-in one.')
    await button('Undo the reset').trigger('click')
    expect(TUNING.damping).toBe(0.7)
    expect(TUNING.bubbleGap).toBe(80)
    expect(wrapper.findAll('button').some((b) => b.text() === 'Undo the reset')).toBe(false)
  })

  it('closes on Escape, which goes no further, on Done and on a click beside it', async () => {
    const preferences = usePreferencesStore()
    const behind = vi.fn()
    window.addEventListener('keydown', behind)
    open()
    const escape = press('Escape')
    expect(preferences.settingsOpen).toBe(false)
    // What lies behind would have cleared its selection for it.
    expect(behind).not.toHaveBeenCalled()
    expect(escape.defaultPrevented).toBe(false)
    window.removeEventListener('keydown', behind)

    preferences.settingsOpen = true
    await button('Done').trigger('click')
    expect(preferences.settingsOpen).toBe(false)

    preferences.settingsOpen = true
    // Inside the dialog is not beside it.
    await dialog().trigger('click')
    expect(preferences.settingsOpen).toBe(true)
    await wrapper.trigger('click')
    expect(preferences.settingsOpen).toBe(false)
  })

  it('takes the keyboard when it opens, keeps it while open, and hands it back', async () => {
    open()
    expect(document.activeElement).toBe(dialog().element)

    // Tab from the dialog itself lands on the first setting; from the last
    // thing in it, back on the first; and the other way round.
    const first = radio('auto').element
    const last = button('Done').element
    expect(press('Tab').defaultPrevented).toBe(true)
    expect(document.activeElement).toBe(first)
    expect(press('Tab', { shiftKey: true }).defaultPrevented).toBe(true)
    expect(document.activeElement).toBe(last)
    expect(press('Tab').defaultPrevented).toBe(true)
    expect(document.activeElement).toBe(first)
    // In between, Tab is the browser's own.
    slider('Pan speed').element.focus()
    expect(press('Tab').defaultPrevented).toBe(false)
    // Of a set of options it stops at the chosen one, wherever that is.
    await radio('mouse').setValue(true)
    last.focus()
    press('Tab')
    expect(document.activeElement).toBe(radio('mouse').element)
    // A focus that gets out, by whatever way, is brought back in: at the
    // end it left by.
    opener.focus()
    expect(document.activeElement).toBe(radio('mouse').element)
    press('Tab', { shiftKey: true })
    opener.focus()
    expect(document.activeElement).toBe(last)

    wrapper.unmount()
    expect(document.activeElement).toBe(opener)
    wrapper = mount(AppSettings, { attachTo: document.body })
  })
})
