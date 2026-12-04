import type { CaptureStatus } from '@/types/capture'
import type { Host } from '@/types/network'
import type { ProjectInfo, SourceInfo } from '@/types/project'
import { emptyDecoded, emptySkipped } from '@/utils/skipped'

/** Stand-ins for what the backend sends, for the tests of the sidebar and
 *  of the panels that work with it. */

/** A device as the backend lists it, with whatever a test cares about set
 *  on top. */
export function host(id: number, over: Partial<Host> = {}): Host {
  return {
    id,
    mac_address: `00:00:00:00:00:${String(id).padStart(2, '0')}`,
    ip_address: `10.0.1.${id}`,
    hostname: null,
    vendor: null,
    role: 'unknown',
    role_confidence: 0,
    role_evidence: null,
    purdue_level: null,
    role_override: null,
    level_override: null,
    protocols: '',
    link_protocols: '',
    is_external: false,
    first_seen: 1_700_000_000,
    last_seen: 1_700_000_600,
    services: '',
    observed: true,
    addresses: [],
    network: '10.0.1.0/24',
    networks: ['10.0.1.0/24'],
    gateway_to: [],
    via: null,
    mark: null,
    display: 'shown',
    open_ports: 0,
    open_ports_display: 'shown',
    findings_critical: 0,
    findings_high: 0,
    findings_display: 'shown',
    ...over,
  }
}

/** A capture file as the backend lists it, with whatever a test cares about
 *  set on top. */
export function source(id: number, over: Partial<SourceInfo> = {}): SourceInfo {
  const label = over.label ?? `file-${id}.pcap`
  return {
    id,
    kind: 'capture',
    format: 'pcap',
    format_label: 'pcap capture',
    tool: 'capture',
    tool_version: null,
    label,
    name: null,
    display: 'shown',
    path: `/captures/${label}`,
    args: null,
    started: 1_700_000_000,
    finished: 1_700_000_600,
    time_known: true,
    vantage_address: null,
    vantage_host_id: null,
    devices: 0,
    services: 0,
    added: 1_700_100_000 + id,
    size: 1024 * id,
    frames: {
      frames_read: 100,
      packet_count: 100,
      decoded: emptyDecoded(),
      skipped: emptySkipped(),
    },
    ...over,
  }
}

/** A live run still being captured: no counts and no size of its own yet. */
export function liveRun(id: number, over: Partial<SourceInfo> = {}): SourceInfo {
  return source(id, {
    kind: 'live',
    format: 'live',
    format_label: 'live capture',
    label: 'en0',
    path: null,
    finished: null,
    size: null,
    frames: null,
    ...over,
  })
}

export const PROJECT: ProjectInfo = {
  path: null,
  name: 'Unsaved session',
  unsaved: true,
  settings: {
    name: '',
    notes: '',
    view: 'network',
    show_routes: true,
    collapse_external: true,
    networks: [],
  },
}

/** What the capture tick says while an interface is being listened on. */
export function runningCapture(packets: number): CaptureStatus {
  return {
    seq: 1,
    state: 'running',
    interface: 'en0',
    linktype: 'EN10MB',
    promiscuous: true,
    started_at: 1_700_200_000,
    stopped_at: null,
    counts: {
      frames_read: packets,
      packet_count: packets,
      decoded: emptyDecoded(),
      skipped: emptySkipped(),
      host_count: 0,
      connection_count: 0,
      time_range: [0, 0],
    },
    bytes: 0,
    pps: 0,
    kernel_received: packets,
    kernel_dropped: 0,
    if_dropped: 0,
    app_dropped: 0,
    ring_total: packets,
    ring_first_no: 1,
    protocol_counts: [],
    last_analysis_ms: 0,
    error: null,
  }
}
