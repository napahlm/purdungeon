import type { SourceInfo } from '@/types/project'
import { sourceName } from '@/types/project'
import { formatBytes } from '@/utils/format'

// `order` is the user's own arrangement, the one the project keeps. The
// others only change how the list reads until one is kept as the order.
export type SortKey = 'order' | 'name' | 'type' | 'taken' | 'contains' | 'size' | 'added'

export interface FileSort {
  key: SortKey
  descending: boolean
}

export const SORT_OPTIONS: { value: SortKey; label: string }[] = [
  { value: 'order', label: 'My order' },
  { value: 'name', label: 'Name' },
  { value: 'type', label: 'Type' },
  { value: 'taken', label: 'Taken' },
  { value: 'contains', label: 'Contains' },
  { value: 'size', label: 'Size' },
  { value: 'added', label: 'Added' },
]

/** Text reads A to Z first; amounts and dates read largest and latest first. */
export function startsDescending(key: SortKey): boolean {
  return key === 'taken' || key === 'contains' || key === 'size' || key === 'added'
}

/** Which end of a sort comes first, in the words of what is sorted. */
export function directionLabel(sort: FileSort): string {
  switch (sort.key) {
    case 'order':
      return 'Your order'
    case 'name':
    case 'type':
      return sort.descending ? 'Z to A' : 'A to Z'
    case 'taken':
    case 'added':
      return sort.descending ? 'Latest first' : 'Earliest first'
    case 'contains':
    case 'size':
      return sort.descending ? 'Largest first' : 'Smallest first'
  }
}

function isTraffic(file: SourceInfo): boolean {
  return file.kind === 'capture' || file.kind === 'live'
}

/** The capture in progress: a live run that has not been closed with its
 *  frame counts yet, while an interface is being listened on. */
export function isLiveRun(file: SourceInfo, capturing: boolean): boolean {
  return capturing && file.kind === 'live' && file.frames === null
}

/** How much a file holds, in the unit its kind is counted in. */
function quantity(file: SourceInfo): number {
  return isTraffic(file) ? (file.frames?.packet_count ?? 0) : file.devices
}

function sortValue(file: SourceInfo, key: Exclude<SortKey, 'order'>): string | number {
  switch (key) {
    case 'name':
      return sourceName(file).toLowerCase()
    case 'type':
      return file.format_label.toLowerCase()
    case 'taken':
      return file.started ?? 0
    case 'contains':
      return quantity(file)
    case 'size':
      return file.size ?? 0
    case 'added':
      return file.added
  }
}

/** The files as the sort reads them. Files that compare equal stay in the
 *  user's order, and so does everything under `order`. */
export function sortFiles(files: SourceInfo[], sort: FileSort): SourceInfo[] {
  const key = sort.key
  if (key === 'order') return files
  const sign = sort.descending ? -1 : 1
  return [...files].sort((a, b) => {
    const x = sortValue(a, key)
    const y = sortValue(b, key)
    return (x < y ? -1 : x > y ? 1 : 0) * sign
  })
}

/** The list as it is shown: sorted, with the capture in progress kept at the
 *  top whatever the sort, where it cannot be missed. */
export function arrangeFiles(
  files: SourceInfo[],
  sort: FileSort,
  capturing: boolean,
): SourceInfo[] {
  const sorted = sortFiles(files, sort)
  const live = sorted.filter((file) => isLiveRun(file, capturing))
  if (live.length === 0) return sorted
  return [...live, ...sorted.filter((file) => !isLiveRun(file, capturing))]
}

/**
 * The order to store once the rows have been rearranged on screen. The
 * capture in progress is shown at the top without being first in the user's
 * order, so it keeps the place it has there and the other files take the
 * remaining places in the order they were put in.
 */
export function orderToKeep(files: SourceInfo[], arranged: number[], capturing: boolean): number[] {
  const pinned = new Set(files.filter((file) => isLiveRun(file, capturing)).map((file) => file.id))
  const known = new Set(files.map((file) => file.id))
  const listed = new Set(arranged)
  // A file that arrived while the rows were being moved was not among them:
  // it goes after the ones that were.
  const movable = [
    ...arranged.filter((id) => known.has(id) && !pinned.has(id)),
    ...files.filter((file) => !pinned.has(file.id) && !listed.has(file.id)).map((file) => file.id),
  ]
  let next = 0
  return files.map((file) => (pinned.has(file.id) ? file.id : movable[next++]))
}

/** A name this long or longer is cut in the middle rather than at the end. */
const SPLIT_FROM = 24
/** How much of the end of a long name always shows: the extension and a
 *  little of what comes before it, which is where similar names differ. */
const TAIL = 12

/**
 * A file name in two parts, so a long one can lose its middle instead of its
 * end: the first part shrinks behind an ellipsis, the second always shows.
 * A short name is one part.
 */
export function splitName(name: string): [string, string] {
  if (name.length < SPLIT_FROM) return [name, '']
  return [name.slice(0, -TAIL), name.slice(-TAIL)]
}

function plural(n: number, one: string): string {
  return `${n.toLocaleString()} ${n === 1 ? one : `${one}s`}`
}

function day(ts: number): string {
  return new Date(ts * 1000).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  })
}

function clock(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

/** One thing a file's second line says about it. */
export interface FileFact {
  text: string
  /** Less sure than the rest, and drawn fainter. */
  faint?: boolean
  /** Why, for the tooltip. */
  title?: string
}

/**
 * What a file's second line says, in two groups that each stay together
 * when the line has to break: what it is and when it was taken, then what
 * it holds and how large it is. `livePackets` is the running count for the
 * capture in progress, whose own row has no counts until it stops.
 */
export function fileFacts(file: SourceInfo, livePackets: number | null): FileFact[][] {
  const origin: FileFact[] = [{ text: file.format_label }]
  if (file.started !== null && file.started > 0) {
    origin.push(
      file.time_known
        ? { text: `${day(file.started)}, ${clock(file.started)}` }
        : {
            text: `${day(file.started)}, ${clock(file.started)}`,
            faint: true,
            title: 'The file does not say when it was taken. This is the date of the file itself.',
          },
    )
  }
  const content: FileFact[] = []
  if (isTraffic(file)) {
    content.push({ text: plural(livePackets ?? quantity(file), 'packet') })
  } else {
    content.push({ text: plural(file.devices, 'device') })
    if (file.services > 0) content.push({ text: plural(file.services, 'open port') })
  }
  if (file.size !== null) content.push({ text: formatBytes(file.size) })
  return [origin, content]
}

/** The tooltip on a file's name: the whole name, the name the file came
 *  with if the user gave it another, and where it came from. */
export function fileOrigin(file: SourceInfo): string {
  const lines = [sourceName(file)]
  if (file.kind === 'live') {
    lines.push(`Captured live on ${file.label}`)
  } else {
    if (file.name !== null) lines.push(`File: ${file.label}`)
    if (file.path) lines.push(`From: ${file.path}`)
  }
  lines.push(`Added ${day(file.added)}`)
  if (file.path) {
    lines.push('Read when it was added. The project keeps what it said, not the file.')
  }
  return lines.join('\n')
}
