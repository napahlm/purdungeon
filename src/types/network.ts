export type Role =
  | 'plc'
  | 'scada'
  | 'hmi'
  | 'engineering-workstation'
  | 'historian'
  | 'field-device'
  | 'network-gear'
  | 'server'
  | 'workstation'
  | 'external'
  | 'broadcast'
  | 'unknown'
  | 'subnet'

export interface Host {
  id: number
  mac_address: string
  /** null for a device known only by its MAC (heard in LLDP/CDP/DHCP, never in IP traffic). */
  ip_address: string | null
  /** Best-evidenced name from DHCP, NetBIOS, mDNS, LLMNR, SNMP, LLDP or CDP. */
  hostname: string | null
  vendor: string | null
  role: Role
  role_confidence: number
  role_evidence: string | null
  purdue_level: number | null
  role_override: Role | null
  level_override: number | null
  protocols: string
  /** Comma-joined link-layer protocols the host was seen in (e.g. `arp`). */
  link_protocols: string
  is_external: boolean
  first_seen: number
  last_seen: number
  /** Comma-joined named services a scan found listening (`modbus,http`).
   *  Listening is not talking: these never appear as conversations. */
  services: string
  /** Whether a capture or live run has seen the device in traffic. `false`
   *  means it is known from scans, tables or inventories alone. */
  observed: boolean
  /** Further addresses the device is known at, beyond `ip_address`. */
  addresses: string[]
  /** The network the device sits in, as a CIDR (`10.0.1.0/24`, `fd00:1::/64`).
   *  null for an external host and for a device with no address. */
  network: string | null
  /** Every network the device has an address in, its own first. More than
   *  one means it sits between networks: a router, a firewall, a gateway. */
  networks: string[]
  /** Networks reached through this device that it has no address in: it
   *  was seen forwarding for them, or it is the last hop on a traced route
   *  into them. `external` stands for everything outside the site. */
  gateway_to: string[]
  /** The device this one is reached through, when it was only ever seen
   *  from beyond a router: the device that owns the MAC its frames carried.
   *  null for a device on the captured link itself, and when no known device
   *  owns that MAC. For an address outside the site this is the way out. */
  via: number | null
  /** What the user set on this device itself: greyed out, hidden, or
   *  nothing. */
  mark: Mark | null
  /** How the device is to be drawn, all told: its own mark, and the files
   *  it is known from (a device only hidden files know is hidden). */
  display: Display
  /** How many ports scans found open on the device, each counted once. The
   *  canvas marks the device with it, so it follows the files like the rest
   *  of the picture: a port only hidden files know is not counted, and the
   *  mark is `dimmed` when every file left behind the count is greyed
   *  (never `hidden`: then the count is zero). */
  open_ports: number
  open_ports_display: Display
  /** How many critical and how many high findings vulnerability scans have
   *  on the device, each check on a port counted once, from the files that
   *  are not hidden, and how their mark is drawn. Compliance checks are not
   *  counted. */
  findings_critical: number
  findings_high: number
  findings_display: Display
}

/** How something is drawn: as usual, greyed out, or not at all. Hiding and
 *  greying change the picture, never the project's data. */
export type Display = 'shown' | 'dimmed' | 'hidden'

/** What a user can set on a device. */
export type Mark = 'dimmed' | 'hidden'

/** The two ways the canvas groups the same devices: by the network they sit
 *  in, or by the Purdue level they are mapped to. */
export type ViewMode = 'network' | 'purdue'

/** A network the session knows about: one link (one broadcast domain), which
 *  is what a bubble of the network view stands for. */
export interface NetworkInfo {
  /** The range the link is known by: its IPv4 subnet when it has one. */
  cidr: string
  /** Other address ranges on the same link, such as the IPv6 prefix of a
   *  dual-stack network. They are part of this bubble, not bubbles of their
   *  own. */
  also: string[]
  /** The user's or a file's name for it, e.g. "Control network". */
  name: string | null
  /** The colour the user gave its bubble, as a swatch's name; null for the
   *  usual neutral. */
  color: string | null
  /** Whether the user declared it, a file stated it, or it was inferred from
   *  the addresses seen. */
  origin: 'declared' | 'stated' | 'inferred'
  devices: number
}

export const ROLE_LABELS: Record<Role, string> = {
  plc: 'PLC',
  scada: 'SCADA / Master',
  hmi: 'HMI',
  'engineering-workstation': 'Engineering Workstation',
  historian: 'Historian',
  'field-device': 'Field Device',
  'network-gear': 'Network Gear',
  server: 'Server',
  workstation: 'Workstation',
  external: 'External',
  broadcast: 'Broadcast',
  unknown: 'Unknown',
  subnet: 'Subnet',
}

/** Roles a user can assign manually. */
export const ASSIGNABLE_ROLES: Role[] = [
  'plc',
  'scada',
  'hmi',
  'engineering-workstation',
  'historian',
  'field-device',
  'network-gear',
  'server',
  'workstation',
  'external',
  'unknown',
]

/** Role after any user override. */
export function effectiveRole(host: Host): Role {
  return host.role_override ?? host.role
}

/** Purdue level after any user override; null means unplaced. */
export function effectiveLevel(host: Host): number | null {
  return host.level_override ?? host.purdue_level
}

/** What to call a device: its address, else its name, else its MAC. */
export function hostLabel(host: Host): string {
  return host.ip_address ?? host.hostname ?? host.mac_address
}

export interface Connection {
  id: number
  src_host_id: number
  dst_host_id: number
  src_port: number
  dst_port: number
  /** IP protocol name: TCP, UDP, ICMP, ICMPv6, IGMP, VRRP, … */
  protocol: string
  app_protocol: string | null
  /** 802.1Q VLAN id the conversation was seen on; null when untagged. */
  vlan_id: number | null
  packet_count: number
  byte_count: number
  first_seen: number
  last_seen: number
  /** How to draw it, from the files it was seen in: hidden when every one
   *  of them is hidden, greyed when every one left is greyed. A conversation
   *  is also not drawn when either of its devices is hidden. */
  display: Display
}

export interface HostConnection {
  connection_id: number
  peer_ip: string
  peer_mac: string
  direction: string
  src_port: number
  dst_port: number
  protocol: string
  app_protocol: string | null
  packet_count: number
  byte_count: number
  first_seen: number
  last_seen: number
}

/** One thing a protocol said about a device. Every identity claim traces
 *  back to rows like this. */
export interface Evidence {
  id: number
  host_id: number
  kind: string
  value: string
  source_protocol: string
  first_seen: number
  last_seen: number
  /** 0-1: how far the value can be trusted to describe this device. */
  confidence: number
  /** How many packets said so. */
  count: number
  /** The files or interfaces that said so. */
  sources: string[]
}

/** A port a scan found open on a device, merged across the files that
 *  reported it. Never a conversation. */
export interface ServiceInfo {
  port: number
  /** `tcp`, `udp` or `sctp`. */
  transport: string
  /** The scanner's own name for the service. */
  name: string | null
  /** purdungeon's name for it, in the vocabulary conversations use. */
  app_protocol: string | null
  product: string | null
  version: string | null
  extra: string | null
  confidence: number
  first_seen: number
  last_seen: number
  /** The tools that reported it (`nmap`, `nessus`). */
  tools: string[]
  /** The files that reported it. */
  sources: string[]
  /** What scripts run against the port printed. */
  scripts: ScriptOutput[]
}

/** What a scanner's script printed about a port or a device (an nmap NSE
 *  script), merged across the files that have the same output. */
export interface ScriptOutput {
  /** The script's own name (`http-title`). */
  id: string
  /** What it printed, cut at 8 KiB. */
  output: string
  /** How long the output was in full, in bytes. */
  bytes: number
  sources: string[]
}

/** How severe a vulnerability scan rates a finding: 0 informational, 1 low,
 *  2 medium, 3 high, 4 critical. */
export type Severity = 0 | 1 | 2 | 3 | 4

/** One thing a vulnerability scan found on a device, as a list shows it.
 *  The texts behind it are a `FindingDetail`, fetched when it is opened. */
export interface FindingRow {
  /** The finding to open for the detail: the one from the latest scan when
   *  several files report the same check on the same port. */
  id: number
  /** The scanner's number for the check (a Nessus plugin id). */
  plugin_id: number
  /** `compliance` is one check of an audit: a setting held against a policy. */
  kind: 'vulnerability' | 'compliance'
  name: string
  family: string | null
  severity: Severity
  /** The port it was found on; 0 for the device as a whole. */
  port: number
  /** `tcp`, `udp`, `icmp`, or empty. */
  protocol: string
  /** The scanner's name for the service on that port. */
  service: string | null
  /** The CVSS base score, version 3 where the plugin has both. */
  cvss: number | null
  /** Whether an exploit is known to exist. */
  exploit: boolean
  cves: string[]
  /** A compliance check's outcome: `PASSED`, `FAILED`, `WARNING`, `ERROR`. */
  result: string | null
  /** The files that report it. */
  sources: string[]
  /** How those files are drawn: hidden when every one of them is hidden,
   *  greyed when every one left is greyed. */
  display: Display
}

/** What a scanner's check is and says wherever it fires. Scores and dates
 *  are as the scanner wrote them; a field the plugin does not have is
 *  left out. */
export interface Plugin {
  plugin_id: number
  kind: 'vulnerability' | 'compliance'
  name: string
  family?: string
  /** `Critical`, `High`, `Medium`, `Low` or `None`, as the plugin rates
   *  itself. A finding's own severity may differ: a scan can recast it. */
  risk_factor?: string
  synopsis?: string
  description?: string
  solution?: string
  see_also?: string[]
  cves?: string[]
  bids?: string[]
  /** Other references, as `SOURCE:id`. */
  xrefs?: string[]
  cpes?: string[]
  cvss3_base_score?: string
  cvss3_vector?: string
  cvss3_temporal_score?: string
  cvss3_temporal_vector?: string
  /** CVSS version 2. */
  cvss_base_score?: string
  cvss_vector?: string
  cvss_temporal_score?: string
  cvss_temporal_vector?: string
  vpr_score?: string
  /** Absent when the plugin does not say either way. */
  exploit_available?: boolean
  exploitability_ease?: string
  /** `Metasploit`, `CANVAS`, `Core Impact`, ... */
  exploit_frameworks?: string[]
  metasploit_name?: string
  exploited_by_malware?: boolean
  /** The date CISA listed it as exploited in the wild. */
  known_exploited?: string
  unsupported_by_vendor?: boolean
  in_the_news?: boolean
  has_patch?: boolean
  plugin_type?: string
  plugin_version?: string
  plugin_publication_date?: string
  plugin_modification_date?: string
  patch_publication_date?: string
  vuln_publication_date?: string
  /** For a compliance check: its id, its audit file, and what the policy
   *  asks the setting to be. */
  check_id?: string
  audit_file?: string
  policy_value?: string
}

/** Everything one finding says. */
export interface FindingDetail {
  id: number
  host_id: number
  severity: Severity
  port: number
  protocol: string
  service: string | null
  result: string | null
  /** What the check printed for this device, cut at 8 KiB, and how long it
   *  was in full. */
  output: string | null
  output_bytes: number
  /** For a compliance check: what the setting was found to be. */
  actual_value: string | null
  first_found: string | null
  last_found: string | null
  state: string | null
  plugin: Plugin
  /** The file it is from, and the tool that wrote it. */
  source: string
  tool: string
}

/** One source's sighting of a device. */
export interface HostSighting {
  source_id: number
  label: string
  kind: SourceKind
  tool: string
  first_seen: number
  last_seen: number
}

/** One hop on a traced route, as the device panel lists it. */
export interface RouteHop {
  ttl: number
  /** null for a hop that did not answer. */
  host_id: number | null
  label: string
  rtt_ms: number | null
}

export interface HostDetail {
  host: Host
  connections: HostConnection[]
  total_packets: number
  total_bytes: number
  /** Distinct VLAN ids across the host's conversations, sorted. */
  vlans: number[]
  /** Everything the sources said about this device, by kind then confidence. */
  evidence: Evidence[]
  /** Ports scans found open, by port. */
  services: ServiceInfo[]
  /** What scripts run against the device as a whole printed. */
  scripts: ScriptOutput[]
  /** What vulnerability scans found on the device, most severe first. */
  findings: FindingRow[]
  /** Which sources saw the device, in the order they were added. */
  sightings: HostSighting[]
  /** The route a scan traced to this device, nearest hop first. */
  route: RouteHop[]
  /** How many traced routes to other devices pass through this one. */
  routes_through: number
}

export interface ModbusFunctionStat {
  function_code: number
  function_name: string
  count: number
  is_write: boolean
}

export interface RegisterAccess {
  kind: string
  start: number
  quantity: number
  reads: number
  writes: number
}

export interface ModbusHostActivity {
  as_client: ModbusFunctionStat[]
  as_server: ModbusFunctionStat[]
  unit_ids_served: number[]
  registers: RegisterAccess[]
  registers_remote: RegisterAccess[]
  exceptions_returned: number
}

export interface ModbusConversation {
  functions: ModbusFunctionStat[]
  unit_ids: number[]
  requests: number
  reads: number
  writes: number
  exceptions: number
  poll_interval_ms: number | null
}

export interface Finding {
  id: number
  kind: string
  severity: 'high' | 'medium' | 'info'
  title: string
  detail: string
  host_ids: number[]
  connection_ids: number[]
}

/** One time-bucket of traffic volume, for the timeline histogram. */
export interface HistogramBucket {
  start: number
  packet_count: number
  byte_count: number
}

/** Frames that were decoded, by what they carried. ARP, LLDP and CDP add to
 *  the packet count but carry no IP conversation. */
export interface LinkLayerCounts {
  ipv4: number
  ipv6: number
  arp: number
  lldp: number
  cdp: number
}

/** Frames read but not decoded, by reason. */
export interface SkippedPackets {
  unsupported_link_type: number
  other_ethertype: number
  fragment: number
  truncated: number
  malformed: number
  no_timestamp: number
}

/** `frames_read === packet_count + sum(skipped)` and
 *  `packet_count === sum(decoded)` always hold. */
export interface ImportResult {
  frames_read: number
  packet_count: number
  decoded: LinkLayerCounts
  skipped: SkippedPackets
  host_count: number
  connection_count: number
  time_range: [number, number]
}

// ── Sources: every file and live run stitched into the session ────────────

export type SourceKind = 'capture' | 'live' | 'scan' | 'table' | 'inventory'

/** Records a file holds that describe no device, by reason. */
export interface SkippedRecords {
  /** Hosts a scan reported as down. */
  down: number
  /** Records with nothing that identifies a device. */
  empty: number
  /** Lines or elements that could not be read. */
  unreadable: number
}

/** The per-file outcome of an import, whatever kind of file it was. */
export interface SourceSummary {
  /** null when the file added nothing because the session already holds the
   *  same tool run from a richer file. */
  id: number | null
  format: string
  format_label: string
  kind: SourceKind
  tool: string
  /** Devices the file described that are now in the session (0 for a capture). */
  devices: number
  new_devices: number
  /** Open ports recorded. */
  services: number
  skipped: SkippedRecords
  /** The file already loaded that covers the same tool run. */
  duplicate_of: string | null
  /** A poorer file of the same tool run that this one took the place of. */
  replaced: string | null
  /** Things worth telling the user about this file, in plain words. */
  notes: string[]
}

/** What one file added: a capture's frame accounting, plus what the file was
 *  and what it described. */
export interface Imported extends ImportResult {
  source: SourceSummary
}

/** One file the user handed over, as the backend identified it by content. */
export interface InputFile {
  path: string
  /** null when the file is not one purdungeon reads. */
  format: string | null
  format_label: string | null
  /** `project` for a purdungeon project: it is opened, not added. */
  kind: SourceKind | 'project' | null
  /** Why it cannot be read, as a sentence. */
  problem: string | null
}

export interface Inputs {
  files: InputFile[]
  /** Files inside dropped folders that are not network data. */
  ignored: number
}

/** A link between two devices that are neighbours on a route a scan traced.
 *  Topology, not traffic. */
export interface RouteLink {
  /** The end nearer the scanner. */
  from_host_id: number
  to_host_id: number
  /** How it is drawn, from the files that traced it. */
  display: Display
  /** How many traced routes run over this link. */
  routes: number
  /** Hops between the two that did not answer. */
  silent_hops: number
  sources: string[]
}

export interface QuestionOption {
  id: string
  label: string
  description: string
}

/** A choice the import could not make from the files alone. The default is
 *  already in force; answering applies another option. */
export interface Question {
  id: number
  /** Stable across re-analysis, so an answer sticks. */
  key: string
  kind: 'address-conflict' | 'source-fit' | 'scan-vantage'
  title: string
  detail: string
  options: QuestionOption[]
  /** The option in force when the user has not chosen. */
  default_option: string
  /** What the user chose, if anything. */
  answer: string | null
  host_ids: number[]
  source_id: number | null
}
