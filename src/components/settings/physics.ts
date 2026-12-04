import { TUNING_DEFAULTS, TUNING_RANGES, type TunableKey } from '@/canvas/bubbles/tuning'

/**
 * How the physics panel presents the numbers of the bubble layout: what
 * each is called, what it does in plain words, and which belong together.
 * What a number may be set to is the layout's own affair (`TUNING_RANGES`).
 */

export interface PhysicsControl {
  key: TunableKey
  label: string
  /** What it does, for someone who has not read the layout's code. */
  hint: string
  /** What the value amounts to, where the bare number does not say. */
  amounts?: (value: number) => string
}

export interface PhysicsGroup {
  id: string
  title: string
  /** The controls, under a caption where a group has parts of its own. */
  parts: { caption: string | null; controls: PhysicsControl[] }[]
}

/** How long something new stays warm at a cooling of `decay` a step: the
 *  steps it takes to fall from 1 to the point it counts as cold, at sixty
 *  steps a second. */
function coolingTime(decay: number): string {
  const steps = Math.log(TUNING_DEFAULTS.heatMin) / Math.log(decay)
  return `about ${(steps / 60).toFixed(1)} s`
}

export const PHYSICS_GROUPS: PhysicsGroup[] = [
  {
    id: 'room',
    title: 'Room',
    parts: [
      {
        caption: 'Inside a bubble',
        controls: [
          {
            key: 'slotSpacing',
            label: 'Slot spacing',
            hint: 'How far apart a fresh layout seats two devices, centre to centre.',
          },
          {
            key: 'deviceSpacing',
            label: 'Device spacing',
            hint: 'The closest two devices may be pushed together. Never more than the slot spacing.',
          },
          {
            key: 'rimPad',
            label: 'Rim padding',
            hint: 'From the centre of the outermost device to the rim.',
          },
          {
            key: 'labelShift',
            label: 'Label shift',
            hint: 'How far above the middle the devices sit, to leave room for the labels under them.',
          },
        ],
      },
      {
        caption: 'Bubbles',
        controls: [
          {
            key: 'bubbleGap',
            label: 'Gap',
            hint: 'The clear space kept between two bubbles.',
          },
          {
            key: 'minRadius',
            label: 'Smallest bubble',
            hint: 'The smallest radius of a bubble that holds a device.',
          },
          {
            key: 'emptyRadius',
            label: 'Empty bubble',
            hint: 'The radius of a bubble with nothing inside.',
          },
          {
            key: 'foldedRadius',
            label: 'Folded bubble',
            hint: 'The room kept around a bubble folded into one node, like the Outside.',
          },
        ],
      },
      {
        caption: 'Devices between bubbles',
        controls: [
          {
            key: 'legRest',
            label: 'Resting distance',
            hint: 'How far from each rim such a device rests when nothing is in the way.',
          },
          {
            key: 'jointClearance',
            label: 'Clearance',
            hint: 'The closest it comes to any rim. Never more than the resting distance.',
          },
          {
            key: 'jointSpacing',
            label: 'Spacing',
            hint: 'The closest two of them come to each other.',
          },
          {
            key: 'labelReach',
            label: 'Label reach',
            hint: 'How far to either side of the top of a bubble they are kept out, clear of its label.',
          },
          {
            key: 'labelRise',
            label: 'Label rise',
            hint: 'How far above the rim that space reaches.',
          },
        ],
      },
    ],
  },
  {
    id: 'motion',
    title: 'Motion',
    parts: [
      {
        caption: null,
        controls: [
          {
            key: 'damping',
            label: 'Damping',
            hint: 'The share of its speed a body keeps each step. Lower is calmer, higher is springier.',
          },
          {
            key: 'anchorPull',
            label: 'Pull home',
            hint: 'How hard something pushed aside is drawn back to where it belongs.',
          },
          {
            key: 'radiusEase',
            label: 'Resize easing',
            hint: 'The share of the way to its new size a bubble grows or shrinks each step.',
          },
          {
            key: 'heatDecay',
            label: 'Cooling',
            hint: 'How slowly what is new, or shaken, cools while it is being arranged. Higher takes longer.',
            amounts: coolingTime,
          },
          {
            key: 'relationPull',
            label: 'Pull together',
            hint: 'How hard a warm bubble is drawn toward the bubbles it relates to.',
          },
          {
            key: 'legPull',
            label: 'Leg pull',
            hint: 'How hard a warm device between bubbles is drawn to its resting distance.',
          },
        ],
      },
    ],
  },
  {
    id: 'solver',
    title: 'Solver',
    parts: [
      {
        caption: null,
        controls: [
          {
            key: 'passes',
            label: 'Passes',
            hint: 'Times per step that overlapping things are pushed apart. More is firmer, and costs more.',
          },
          {
            key: 'restSpeed',
            label: 'Rest speed',
            hint: 'Below this many pixels a step the layout counts as still and stops. Higher stops sooner, with a jump at the end.',
          },
        ],
      },
    ],
  },
]

/** How many decimals a number is shown with: as many as its step has. */
export function decimalsOf(key: TunableKey): number {
  const text = String(TUNING_RANGES[key].step)
  const point = text.indexOf('.')
  return point < 0 ? 0 : text.length - point - 1
}

/** A value of one of the numbers, as the panel shows it. */
export function shown(key: TunableKey, value: number): string {
  return value.toFixed(decimalsOf(key))
}

/** The widest a value of this number can read, in characters, so the
 *  column it sits in never changes width under the slider. */
export function widthOf(key: TunableKey): number {
  const { min, max } = TUNING_RANGES[key]
  return Math.max(shown(key, min).length, shown(key, max).length)
}
