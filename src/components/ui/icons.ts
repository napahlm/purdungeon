/** One stroke of an icon, or with `solid` one filled shape. */
interface IconShape {
  d: string
  solid?: boolean
}

const EYE_OUTLINE = 'M1.75 8S4 3.75 8 3.75 14.25 8 14.25 8 12 12.25 8 12.25 1.75 8 1.75 8z'
const RING = 'M13.75 8a5.75 5.75 0 1 1-11.5 0 5.75 5.75 0 0 1 11.5 0z'

/** A filled dot of the drag handle, centred on (x, y). */
function dot(x: number, y: number): IconShape {
  return { d: `M${x} ${y - 1}a1 1 0 1 1 0 2 1 1 0 0 1 0-2z`, solid: true }
}

/**
 * The small line icons the panels share, drawn on a 16 px grid with the
 * stroke the rest of the app's icons use. Kept in one place so an eye is the
 * same eye wherever it appears.
 */
const ICONS = {
  eye: [{ d: EYE_OUTLINE }, { d: 'M9.75 8a1.75 1.75 0 1 1-3.5 0 1.75 1.75 0 0 1 3.5 0z' }],
  eyeOff: [{ d: EYE_OUTLINE }, { d: 'M3 13L13 3' }],
  // Half a disc: something shown at half strength.
  dim: [{ d: RING }, { d: 'M8 2.25a5.75 5.75 0 0 1 0 11.5z', solid: true }],
  pencil: [
    { d: 'M10.5 2.75l2.75 2.75L6 12.75l-3.25.5.5-3.25L10.5 2.75z' },
    { d: 'M9 4.25L11.75 7' },
  ],
  trash: [
    { d: 'M2.75 4.5h10.5' },
    { d: 'M6.25 4.5V2.75h3.5V4.5' },
    { d: 'M4.25 4.5l.6 8.75h6.3l.6-8.75' },
    { d: 'M6.75 7v3.75M9.25 7v3.75' },
  ],
  grip: [dot(6, 4), dot(10, 4), dot(6, 8), dot(10, 8), dot(6, 12), dot(10, 12)],
  file: [{ d: 'M4 2.25h5l3 3v8.5H4V2.25z' }, { d: 'M9 2.25v3h3' }],
  alert: [{ d: 'M8 2.5l6 10.75H2L8 2.5z' }, { d: 'M8 6.75V9.5' }, { d: 'M8 11.4v.1' }],
  star: [
    {
      d: 'M8 2.25l1.75 3.6 3.95.55-2.85 2.8.68 3.95L8 11.3l-3.53 1.85.68-3.95L2.3 6.4l3.95-.55L8 2.25z',
    },
  ],
  // A plus in a ring: pick things out on the canvas to add them.
  pick: [{ d: RING }, { d: 'M8 5.5v5M5.5 8h5' }],
  note: [{ d: 'M3 4.25h10M3 8h10M3 11.75h6' }],
  check: [{ d: 'M3 8.5l3.5 3.5L13 5' }],
  // Some, not all: a box that is neither ticked nor empty.
  dash: [{ d: 'M4 8h8' }],
  // The outside as the canvas draws it: a ring with a meridian and an equator.
  globe: [{ d: RING }, { d: 'M8 2.25c-3 2.5-3 9 0 11.5c3-2.5 3-9 0-11.5z' }, { d: 'M2.25 8h11.5' }],
  // Arrows out to the corners, and back in: spread out, and folded into one.
  expand: [
    { d: 'M9.75 2.75h3.5v3.5M13.25 2.75L9 7' },
    { d: 'M6.25 13.25h-3.5v-3.5M2.75 13.25L7 9' },
  ],
  collapse: [{ d: 'M12.75 6.5h-3.5V3M9.25 6.5l4-4' }, { d: 'M3.25 9.5h3.5V13M6.75 9.5l-4 4' }],
  close: [{ d: 'M3.5 3.5l9 9M12.5 3.5l-9 9' }],
  chevronLeft: [{ d: 'M10 4L6 8l4 4' }],
  chevronRight: [{ d: 'M6 4l4 4-4 4' }],
  chevronDown: [{ d: 'M4 6l4 4 4-4' }],
  arrowUp: [{ d: 'M8 13V3M4.5 6.5L8 3l3.5 3.5' }],
  arrowDown: [{ d: 'M8 3v10M4.5 9.5L8 13l3.5-3.5' }],
} satisfies Record<string, IconShape[]>

export type IconName = keyof typeof ICONS

/** The strokes of an icon, by its name. */
export function iconShapes(name: IconName): IconShape[] {
  return ICONS[name]
}
