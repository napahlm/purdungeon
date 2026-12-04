/**
 * A stand-in for the backend of a project whose networks are named and
 * coloured, for the tests of that: it keeps the settings it is given the
 * way the core does, hands the networks back with the names and colours the
 * settings give them, and can be told to refuse a change.
 */
import type { Connection, Host, NetworkInfo } from '@/types/network'
import type { DeclaredNetwork, ProjectInfo, Settings } from '@/types/project'

interface Call {
  command: string
  args: Record<string, unknown>
}

/** A network as the session has it before anyone named it. */
type Link = Pick<NetworkInfo, 'cidr' | 'also' | 'devices'>

function emptySettings(): Settings {
  return {
    name: '',
    notes: '',
    view: 'network',
    show_routes: true,
    collapse_external: true,
    networks: [],
  }
}

export const backend = {
  settings: emptySettings(),
  hosts: [] as Host[],
  connections: [] as Connection[],
  links: [] as Link[],
  calls: [] as Call[],
  /** While set, `update_settings` is refused with this. */
  refuse: null as string | null,
}

export function resetBackend() {
  backend.settings = emptySettings()
  backend.hosts = []
  backend.connections = []
  backend.links = []
  backend.calls = []
  backend.refuse = null
}

// What crosses the IPC boundary is JSON: every answer is a fresh object.
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

/** The settings every `update_settings` was called with, in order. */
export function saves(): Settings[] {
  return backend.calls
    .filter((call) => call.command === 'update_settings')
    .map((call) => call.args.settings as Settings)
}

export function project(): ProjectInfo {
  return { path: null, name: 'Unsaved session', unsaved: true, settings: copy(backend.settings) }
}

/** A colour is kept only as the name of a swatch: a short word in lower
 *  case. The core drops anything else. */
function swatchName(color: string | null | undefined): string | null {
  const name = (color ?? '').trim()
  return /^[a-z-]{1,24}$/.test(name) ? name : null
}

/** Settings the way the core stores them: names trimmed, a range listed
 *  once, in order. */
function normalize(settings: Settings): Settings {
  const byRange = new Map<string, DeclaredNetwork>()
  for (const network of settings.networks) {
    const cidr = network.cidr.trim()
    if (cidr === '') continue
    byRange.set(cidr, { cidr, name: network.name.trim(), color: swatchName(network.color) })
  }
  return {
    ...settings,
    name: settings.name.trim(),
    networks: [...byRange.values()].sort((a, b) => a.cidr.localeCompare(b.cidr)),
  }
}

/** The networks as the core lists them: each takes the name and the colour
 *  of an entry for its range, or for one of the other ranges of its link. */
export function networks(): NetworkInfo[] {
  return backend.links.map((link) => {
    const ranges = [link.cidr, ...link.also]
    const declared = backend.settings.networks.filter((entry) => ranges.includes(entry.cidr))
    return {
      ...link,
      name: declared.find(() => true)?.name || null,
      color: declared.find((entry) => entry.color)?.color ?? null,
      origin: declared.length > 0 ? 'declared' : 'inferred',
    }
  })
}

export async function invoke(command: string, args: Record<string, unknown> = {}) {
  backend.calls.push({ command, args: copy(args) })
  switch (command) {
    case 'update_settings':
      if (backend.refuse !== null) throw backend.refuse
      backend.settings = normalize(copy(args.settings as Settings))
      return project()
    case 'get_project':
      return project()
    case 'get_hosts':
      return copy(backend.hosts)
    case 'get_connections':
      return copy(backend.connections)
    case 'get_networks':
      return networks()
    case 'get_time_range':
      return [0, 0]
    case 'get_findings':
    case 'get_route_links':
    case 'get_questions':
    case 'get_highlights':
    case 'get_traffic_histogram':
    case 'get_node_positions':
    case 'get_bubble_positions':
      return []
    // The canvas's own delayed save of where things sit.
    case 'save_bubble_positions':
    case 'save_node_positions':
      return null
    default:
      throw new Error(`unexpected command ${command}`)
  }
}
