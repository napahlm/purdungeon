import type { Display, LinkLayerCounts, SkippedPackets, SourceKind, ViewMode } from './network'

/** A capture's frame accounting, kept with its file. */
export interface FrameCounts {
  frames_read: number
  packet_count: number
  decoded: LinkLayerCounts
  skipped: SkippedPackets
}

/** One file or live run in the project. */
export interface SourceInfo {
  id: number
  kind: SourceKind
  /** The format's id: `pcap`, `nmap-xml`, `nessus`, `live`, ... */
  format: string
  format_label: string
  tool: string
  tool_version: string | null
  /** File name, or the interface of a live run. */
  label: string
  /** The name the user gave it; null while it goes by its file name. */
  name: string | null
  /** Shown, greyed out or hidden on the canvas, with what only it knows. */
  display: Display
  /** Where the file was when it was added. It is not read again. */
  path: string | null
  args: string | null
  started: number | null
  finished: number | null
  /** Whether those times come from the file's content. A table or an
   *  inventory does not say when it was taken and carries its file's date. */
  time_known: boolean
  vantage_address: string | null
  vantage_host_id: number | null
  devices: number
  services: number
  /** When it was added to the project (epoch seconds). */
  added: number
  /** Bytes; null for a live run. */
  size: number | null
  /** What a capture read, decoded and skipped; null for anything else. */
  frames: FrameCounts | null
}

/** A network the user has named. Devices in the range are grouped under it
 *  and count as inside the site. */
export interface DeclaredNetwork {
  cidr: string
  name: string
  /** The colour its bubble is drawn in, as the name of one of the canvas's
   *  swatches; null for the usual neutral. Absent in projects saved before
   *  bubbles could be coloured. */
  color?: string | null
}

/** What belongs to a project rather than to its files. */
export interface Settings {
  /** Empty until the user gives one; the file's name stands in for it. */
  name: string
  notes: string
  view: ViewMode
  show_routes: boolean
  /** Whether everything outside the site is drawn as one node (the default)
   *  rather than as a bubble of every outside address. */
  collapse_external: boolean
  networks: DeclaredNetwork[]
}

/** The open project. */
export interface ProjectInfo {
  /** Where it is saved; null for a session not saved anywhere yet. */
  path: string | null
  /** What to call it: the name the user gave, else the file's. */
  name: string
  unsaved: boolean
  settings: Settings
}

/** One line of the start screen's list. */
export interface RecentProject {
  path: string
  name: string
  /** The first file in it, to tell unnamed sessions apart. */
  first_file: string | null
  /** When the file was last written (epoch seconds); null when it is gone. */
  modified: number | null
  files: number
  devices: number
  unsaved: boolean
  /** Moved, deleted, or on a drive that is not connected. */
  missing: boolean
}

/** What a file is called in lists: the user's name for it, else its own. */
export function sourceName(source: Pick<SourceInfo, 'name' | 'label'>): string {
  return source.name ?? source.label
}

/**
 * A saved highlight: a named set of devices and connections picked out for
 * a purpose ("the engineering laptop's path to the PLCs"). Showing one dims
 * everything else, so it works as a slide in an evidence walk-through.
 */
export interface Highlight {
  id: number
  name: string
  /** What it shows and why, in the user's words. */
  note: string
  host_ids: number[]
  /** Connections as pairs of device ids, lower id first: everything the
   *  two devices said to each other, which is what a link on the canvas is. */
  links: [number, number][]
}

/** What `save_highlight` takes: no id creates one, an id replaces it whole. */
export type HighlightDraft = Omit<Highlight, 'id'> & { id?: number }

/** The extension of a project file, without the dot. */
export const PROJECT_EXTENSION = 'purdungeon'
