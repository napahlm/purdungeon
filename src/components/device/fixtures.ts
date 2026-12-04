import type {
  FindingDetail,
  FindingRow,
  HostDetail,
  ScriptOutput,
  ServiceInfo,
} from '@/types/network'
import { host } from '../sidebar/fixtures'

/** Stand-ins for what the backend says scans found on a device, for the
 *  tests of the panel's scan sections. */

/** A finding as a device's list has it, with whatever a test cares about
 *  set on top. */
export function finding(id: number, over: Partial<FindingRow> = {}): FindingRow {
  return {
    id,
    plugin_id: 990000 + id,
    kind: 'vulnerability',
    name: `Example Finding ${id}`,
    family: 'General',
    severity: 2,
    port: 80,
    protocol: 'tcp',
    service: 'www',
    cvss: null,
    exploit: false,
    cves: [],
    result: null,
    sources: ['station.nessus'],
    display: 'shown',
    ...over,
  }
}

/** Everything a finding says, as fetched when it is opened. */
export function findingDetail(row: FindingRow, over: Partial<FindingDetail> = {}): FindingDetail {
  return {
    id: row.id,
    host_id: 1,
    severity: row.severity,
    port: row.port,
    protocol: row.protocol,
    service: row.service,
    result: row.result,
    output: `Installed version : 4.2.${row.id}`,
    output_bytes: 28,
    actual_value: null,
    first_found: null,
    last_found: null,
    state: null,
    plugin: {
      plugin_id: row.plugin_id,
      kind: row.kind,
      name: row.name,
      synopsis: `Synopsis of finding ${row.id}.`,
      description: `Description of finding ${row.id}.`,
      solution: `Solution to finding ${row.id}.`,
    },
    source: 'station.nessus',
    tool: 'nessus',
    ...over,
  }
}

export function script(id: string, output: string, over: Partial<ScriptOutput> = {}): ScriptOutput {
  return { id, output, bytes: output.length, sources: ['station.xml'], ...over }
}

/** An open port as a device's list has it. */
export function service(port: number, over: Partial<ServiceInfo> = {}): ServiceInfo {
  return {
    port,
    transport: 'tcp',
    name: null,
    app_protocol: null,
    product: null,
    version: null,
    extra: null,
    confidence: 0.3,
    first_seen: 1_700_000_000,
    last_seen: 1_700_000_600,
    tools: ['nmap'],
    sources: ['station.xml'],
    scripts: [],
    ...over,
  }
}

/** A device's detail with nothing in it but the device. */
export function hostDetail(id: number, over: Partial<HostDetail> = {}): HostDetail {
  return {
    host: host(id),
    connections: [],
    total_packets: 0,
    total_bytes: 0,
    vlans: [],
    evidence: [],
    services: [],
    scripts: [],
    findings: [],
    sightings: [],
    route: [],
    routes_through: 0,
    ...over,
  }
}
