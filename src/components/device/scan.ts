import type { Evidence, HostDetail, ServiceInfo } from '@/types/network'

/** How much of what a script or a plugin printed about one device the
 *  project keeps, in bytes: the backend's `OUTPUT_CAP`. An output that was
 *  longer was cut there, and its full length is kept beside it. */
export const OUTPUT_CAP = 8 * 1024

/** Whether an output of `bytes` bytes was cut when it was stored. */
export function wasCut(bytes: number): boolean {
  return bytes > OUTPUT_CAP
}

/** An operating system a scan offered for the device. */
export interface OsGuess {
  name: string
  /** The scanner's own accuracy for the guess, 0-100; null when it gave
   *  the name without rating it. */
  accuracy: number | null
  /** The tools and files that said so, for the tooltip. */
  said: string
}

/** One scan of the device: when, by what, and whether it logged in. */
export interface ScanVisit {
  /** The file's name. */
  label: string
  tool: string
  /** Epoch seconds. */
  from: number
  to: number
  /** Whether the scan logged in to the device (a credentialed scan), when
   *  the file says either way. */
  credentialed: boolean | null
  /** What it logged in over (`smb`, `ssh`). */
  over: string | null
}

/** What scans worked out about a device as a whole, for the panel to show
 *  with its identity. Everything here is evidence the panel also lists. */
export interface ScanFacts {
  /** The scanner's guesses, likeliest first. */
  os: OsGuess[]
  types: string[]
  uptime: string | null
  /** `1 hop`: how far the device is from the scanner. */
  distance: string | null
  scans: ScanVisit[]
}

function said(evidence: Evidence): string {
  const tool = evidence.source_protocol.split(':')[0]
  return evidence.sources.length > 0 ? `${tool}, in ${evidence.sources.join(', ')}` : tool
}

function ofKind(detail: HostDetail, kind: string): Evidence[] {
  // The backend lists evidence by kind, then most trusted first.
  return detail.evidence.filter((evidence) => evidence.kind === kind)
}

/** Whether the file named `label` is among those that said it. */
function hasSource(evidence: Evidence | undefined, label: string): boolean {
  return evidence?.sources.includes(label) ?? false
}

export function scanFacts(detail: HostDetail): ScanFacts {
  // A scan that rates its guesses lists several; one that does not names
  // one system, which is then all there is to show.
  const rated = ofKind(detail, 'os-guess')
  const guesses: OsGuess[] = []
  for (const evidence of rated.length > 0 ? rated : ofKind(detail, 'os')) {
    if (guesses.some((guess) => guess.name === evidence.value)) continue
    guesses.push({
      name: evidence.value,
      accuracy: rated.length > 0 ? Math.round(evidence.confidence * 100) : null,
      said: said(evidence),
    })
  }

  // Two scanners spell one type two ways ("general purpose" and
  // "general-purpose"): said once, the way the first one said it.
  const types: string[] = []
  const spelt = new Set<string>()
  for (const evidence of ofKind(detail, 'device-type')) {
    const plain = evidence.value
      .toLowerCase()
      .replace(/[\s_-]+/g, ' ')
      .trim()
    if (spelt.has(plain)) continue
    spelt.add(plain)
    types.push(evidence.value)
  }

  const credentialed = ofKind(detail, 'credentialed-scan')
  const loggedIn = credentialed.find((evidence) => evidence.value === 'true')
  const lookedOnly = credentialed.find((evidence) => evidence.value === 'false')
  const over = ofKind(detail, 'local-checks')
  const scans: ScanVisit[] = detail.sightings
    .filter((sighting) => sighting.kind === 'scan')
    .map((sighting) => ({
      label: sighting.label,
      tool: sighting.tool,
      from: sighting.first_seen,
      to: sighting.last_seen,
      credentialed: hasSource(loggedIn, sighting.label)
        ? true
        : hasSource(lookedOnly, sighting.label)
          ? false
          : null,
      over: over.find((evidence) => hasSource(evidence, sighting.label))?.value ?? null,
    }))

  return {
    os: guesses,
    types,
    uptime: ofKind(detail, 'uptime')[0]?.value ?? null,
    distance: ofKind(detail, 'distance')[0]?.value ?? null,
    scans,
  }
}

/** How a scan came by a port's service name. */
export function howSure(service: ServiceInfo): string {
  // The scanner talked to the service and recognised it.
  if (service.confidence >= 0.5) return 'probed'
  // It only looked the port number up in its table.
  return service.name ? 'named by its port number' : 'not identified'
}

/** What a scan identified behind a port: product, version and whatever
 *  else it noted, as one line. */
export function serviceProduct(service: ServiceInfo): string {
  const product = [service.product, service.version].filter(Boolean).join(' ')
  if (product && service.extra) return `${product} (${service.extra})`
  return product || service.extra || ''
}

/** What to call the service on a port: purdungeon's name for it, with the
 *  scanner's own beside it when that is another word. */
export function serviceName(service: ServiceInfo): string {
  const ours = service.app_protocol
  const theirs = service.name
  if (ours && theirs && ours !== theirs) return `${ours} (${theirs})`
  return ours ?? theirs ?? 'unknown'
}
