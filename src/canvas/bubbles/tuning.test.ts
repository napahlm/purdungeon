import { afterEach, describe, expect, it } from 'vitest'
import { originFor, radiusFor, slotsFor } from './slots'
import {
  TUNING,
  TUNING_DEFAULTS,
  TUNING_RANGES,
  changedTuning,
  resetTuning,
  setTuning,
  tuningRevision,
  type TunableKey,
} from './tuning'

afterEach(() => {
  resetTuning()
})

describe('the numbers the layout runs by', () => {
  it('start out as the ones built in, which nothing can change', () => {
    expect(TUNING).toEqual(TUNING_DEFAULTS)
    expect(changedTuning()).toEqual({})
    expect(Object.isFrozen(TUNING_DEFAULTS)).toBe(true)
    // Every default lies in the range its slider has, on one of its steps.
    for (const key of Object.keys(TUNING_RANGES) as TunableKey[]) {
      const { min, max, step } = TUNING_RANGES[key]
      const value = TUNING_DEFAULTS[key]
      expect(value, key).toBeGreaterThanOrEqual(min)
      expect(value, key).toBeLessThanOrEqual(max)
      expect(Math.abs((value - min) / step - Math.round((value - min) / step)), key).toBeLessThan(
        1e-6,
      )
    }
  })

  it('change by name, and say what they were', () => {
    const revision = tuningRevision()
    const before = setTuning({ bubbleGap: 64, damping: 0.7 })
    expect(before).toEqual(TUNING_DEFAULTS)
    expect(TUNING.bubbleGap).toBe(64)
    expect(TUNING.damping).toBe(0.7)
    expect(changedTuning()).toEqual({ bubbleGap: 64, damping: 0.7 })
    expect(tuningRevision()).toBeGreaterThan(revision)
    expect(TUNING_DEFAULTS.bubbleGap).toBe(40)
  })

  it('stay inside what cannot break the layout, on whole steps', () => {
    setTuning({
      slotSpacing: 0,
      bubbleGap: -50,
      damping: 1.5,
      anchorPull: 0,
      passes: 2.6,
      heatDecay: 1,
      restSpeed: 0.0312,
      relationPull: 0.0149,
    })
    expect(TUNING.slotSpacing).toBe(TUNING_RANGES.slotSpacing.min)
    expect(TUNING.bubbleGap).toBe(TUNING_RANGES.bubbleGap.min)
    // A body always loses speed, and is always drawn home.
    expect(TUNING.damping).toBe(TUNING_RANGES.damping.max)
    expect(TUNING.damping).toBeLessThan(1)
    expect(TUNING.anchorPull).toBe(TUNING_RANGES.anchorPull.min)
    expect(TUNING.anchorPull).toBeGreaterThan(0)
    // Something new always cools.
    expect(TUNING.heatDecay).toBe(TUNING_RANGES.heatDecay.max)
    expect(TUNING.heatDecay).toBeLessThan(1)
    expect(TUNING.passes).toBe(3)
    expect(TUNING.restSpeed).toBe(0.03)
    expect(TUNING.relationPull).toBe(0.015)
  })

  it('pass over what is no number of theirs', () => {
    const revision = tuningRevision()
    setTuning({
      bubbleGap: 'wide',
      damping: Number.NaN,
      rimPad: Infinity,
      legRest: null,
      // Not for changing: they say when the simulation may stop.
      maxSettleSteps: 5,
      restSteps: 1,
      heatMin: 0.5,
      gravity: 9.81,
    })
    expect(TUNING).toEqual(TUNING_DEFAULTS)
    expect(tuningRevision()).toBe(revision)
    // Nor is setting a number to what it already is a change.
    setTuning({ bubbleGap: TUNING_DEFAULTS.bubbleGap })
    expect(tuningRevision()).toBe(revision)
  })

  it('never hold devices further apart than their slots seat them', () => {
    setTuning({ deviceSpacing: 150 })
    expect(TUNING.deviceSpacing).toBe(TUNING.slotSpacing)
    // Closer slots take the spacing down with them.
    setTuning({ slotSpacing: 80 })
    expect(TUNING.deviceSpacing).toBe(80)
    expect(changedTuning()).toEqual({ slotSpacing: 80, deviceSpacing: 80 })
  })

  it('never rest a device between bubbles closer to a rim than it may come', () => {
    setTuning({ jointClearance: 120 })
    expect(TUNING.jointClearance).toBe(TUNING.legRest)
    setTuning({ legRest: 45 })
    expect(TUNING.jointClearance).toBe(45)
  })

  it('go back to the ones built in', () => {
    setTuning({ slotSpacing: 150, passes: 8 })
    const before = resetTuning()
    expect(before.slotSpacing).toBe(150)
    expect(TUNING).toEqual(TUNING_DEFAULTS)
    expect(changedTuning()).toEqual({})
  })
})

describe('what was worked out from them', () => {
  it('is worked out again: slots, the middle of the rows, and the size of a bubble', () => {
    const slots = slotsFor(7).points
    const radius = radiusFor(7)
    const origin = originFor(2)

    setTuning({ slotSpacing: 140 })
    const wider = slotsFor(7).points
    expect(wider).not.toBe(slots)
    expect(Math.hypot(wider[0].x - wider[1].x, wider[0].y - wider[1].y)).toBeCloseTo(140, 6)
    // The reach of the rows grows with the slots; the padding to the rim stays.
    const reach = radius - TUNING.rimPad
    expect(radiusFor(7)).toBeCloseTo((reach * 140) / 104 + TUNING.rimPad, 6)
    expect(originFor(2).x).toBeCloseTo((origin.x * 140) / 104, 6)

    setTuning({ labelShift: 24 })
    expect(originFor(0).y).toBe(-24)
    expect(originFor(1).y).toBeCloseTo(-24, 6)

    setTuning({ rimPad: 80, minRadius: 120, emptyRadius: 90 })
    expect(radiusFor(0)).toBe(90)
    expect(radiusFor(1)).toBe(120)
    expect(radiusFor(40)).toBeGreaterThan(radius)

    // And once more when they go back.
    resetTuning()
    expect(slotsFor(7).points).toEqual(slots)
    expect(radiusFor(7)).toBe(radius)
    expect(originFor(2)).toEqual(origin)
  })
})
