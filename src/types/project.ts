import type { LinkLayerCounts, SkippedPackets, SourceKind, ViewMode } from './network'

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
}

/** What belongs to a project rather than to its files. */
export interface Settings {
  /** Empty until the user gives one; the file's name stands in for it. */
  name: string
  notes: string
  view: ViewMode
  show_routes: boolean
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

/** The extension of a project file, without the dot. */
export const PROJECT_EXTENSION = 'purdungeon'
