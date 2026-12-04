use serde::{Deserialize, Serialize};

pub use crate::formats::model::SkippedRecords;

/// Stages of an import, in order. Each one reflects real work; the UI shows
/// them as the loading sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportStage {
    ReadingPackets,
    IdentifyingDevices,
    MappingConversations,
    InferringRoles,
    SurfacingFindings,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub host_ids: Vec<i64>,
    pub connection_ids: Vec<i64>,
}

/// Frames that were decoded, by what they carried. Every one of these became
/// a row in `packets`, so the timeline counts them too.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LinkLayerCounts {
    pub ipv4: usize,
    pub ipv6: usize,
    /// ARP announcements: they add devices but carry no IP conversation.
    pub arp: usize,
    /// LLDP and CDP are recognised and counted; their contents become device
    /// evidence in a later release.
    pub lldp: usize,
    pub cdp: usize,
}

impl LinkLayerCounts {
    #[must_use]
    pub fn total(&self) -> usize {
        self.ipv4 + self.ipv6 + self.arp + self.lldp + self.cdp
    }
}

/// Frames read but not decoded, by reason. Lets the UI say *why* a capture
/// looks thin instead of leaving "0 packets" ambiguous.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SkippedPackets {
    /// The interface's link type is one we do not read (Wi-Fi, USB, …).
    pub unsupported_link_type: usize,
    /// Ethernet payloads we do not read: other ethertypes (PROFINET RT,
    /// `EtherCAT`, …) and non-CDP 802.3/LLC frames (spanning tree, …).
    pub other_ethertype: usize,
    /// Non-first IP fragments; hosts are recorded, the transport is unknown.
    pub fragment: usize,
    /// A header was cut off by the capture's snapshot length.
    pub truncated: usize,
    /// A header that could not be decoded, or a record cut off by the end of
    /// the file.
    pub malformed: usize,
    /// Records without a usable timestamp (pcapng Simple Packet Blocks, or a
    /// zero timestamp).
    pub no_timestamp: usize,
}

impl SkippedPackets {
    #[must_use]
    pub fn total(&self) -> usize {
        self.unsupported_link_type
            + self.other_ethertype
            + self.fragment
            + self.truncated
            + self.malformed
            + self.no_timestamp
    }
}

/// What one import did. `frames_read == packet_count + skipped.total()` and
/// `packet_count == decoded.total()` always hold - the counters reconcile
/// with the file, nothing is dropped unaccounted for.
#[derive(Debug, Clone, Serialize)]
pub struct ImportResult {
    /// Every record in the file, whatever became of it.
    pub frames_read: usize,
    /// Frames that were decoded and recorded (IP packets and link-layer
    /// announcements alike).
    pub packet_count: usize,
    pub decoded: LinkLayerCounts,
    pub skipped: SkippedPackets,
    /// Session totals after this import (cumulative on append).
    pub host_count: usize,
    pub connection_count: usize,
    pub time_range: (f64, f64),
}

/// A capture's frame accounting, kept with its source so a project opened
/// later can still say why a view looks thin.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FrameCounts {
    pub frames_read: usize,
    pub packet_count: usize,
    pub decoded: LinkLayerCounts,
    pub skipped: SkippedPackets,
}

impl From<&ImportResult> for FrameCounts {
    fn from(result: &ImportResult) -> Self {
        Self {
            frames_read: result.frames_read,
            packet_count: result.packet_count,
            decoded: result.decoded,
            skipped: result.skipped,
        }
    }
}

/// What one file added to the session, whatever kind of file it was. A
/// capture's frame accounting is in `frames`; anything else reports the
/// devices it described in `source` and leaves the frame counters at zero.
#[derive(Debug, Clone, Serialize)]
pub struct Imported {
    #[serde(flatten)]
    pub frames: ImportResult,
    pub source: SourceSummary,
}

/// The per-file outcome of an import, for the row the UI shows.
#[derive(Debug, Clone, Serialize)]
pub struct SourceSummary {
    /// The row in `sources`; `None` when the file added nothing because the
    /// session already holds the same tool run from a richer file.
    pub id: Option<i64>,
    /// `Format::id()`.
    pub format: String,
    pub format_label: String,
    /// `capture`, `scan`, `table` or `inventory`.
    pub kind: String,
    pub tool: String,
    /// Devices the file described and that are now in the session. Zero for
    /// a capture, whose frame counts speak for it.
    pub devices: usize,
    /// How many of those the session did not know before.
    pub new_devices: usize,
    /// Open ports recorded.
    pub services: usize,
    /// Records that describe no device, by reason. `devices` plus these is
    /// every record in the file.
    pub skipped: SkippedRecords,
    /// The file already in the session that covers the same tool run, when
    /// this one was left out as a duplicate.
    pub duplicate_of: Option<String>,
    /// A poorer file of the same tool run that this one took the place of.
    pub replaced: Option<String>,
    /// Things worth telling the user about this file, in plain words.
    pub notes: Vec<String>,
}

/// One source stitched into the session.
#[derive(Debug, Clone, Serialize)]
pub struct SourceInfo {
    pub id: i64,
    pub kind: String,
    pub format: String,
    pub format_label: String,
    pub tool: String,
    pub tool_version: Option<String>,
    /// File name, or the interface of a live run.
    pub label: String,
    /// The user's own name for it; `None` while it goes by its label.
    pub name: Option<String>,
    /// Shown, greyed out or hidden on the canvas, with what only it knows.
    pub display: Display,
    /// Where the file was when it was added. It is not read again: the
    /// project holds what it said.
    pub path: Option<String>,
    /// The tool's command line, when the file records it.
    pub args: Option<String>,
    pub started: Option<f64>,
    pub finished: Option<f64>,
    /// Whether those times come from the file's content. A table or an
    /// inventory does not say when it was taken, and carries its file's date.
    pub time_known: bool,
    /// Where the file says the scan or table was taken from.
    pub vantage_address: Option<String>,
    /// The device that is, inferred from the file or picked by the user.
    pub vantage_host_id: Option<i64>,
    pub devices: i64,
    pub services: i64,
    /// When it was added to the project (epoch seconds).
    pub added: f64,
    /// The file's size in bytes when it was added; `None` for a live run.
    pub size: Option<i64>,
    /// What a capture or a live run read, decoded and skipped; `None` for
    /// anything else.
    pub frames: Option<FrameCounts>,
}

/// How something is drawn: as usual, greyed out, or not at all. A choice
/// about the picture: hiding and greying never change what the project
/// holds, and the panels still show everything a hidden file said.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Display {
    #[default]
    Shown,
    Dimmed,
    Hidden,
}

impl Display {
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Shown => "shown",
            Self::Dimmed => "dimmed",
            Self::Hidden => "hidden",
        }
    }

    #[must_use]
    pub fn from_id(id: &str) -> Self {
        match id {
            "dimmed" => Self::Dimmed,
            "hidden" => Self::Hidden,
            _ => Self::Shown,
        }
    }

    /// How a thing is drawn given the user's own mark on it and how the
    /// sources it is known from are drawn: hidden when marked so or when
    /// every source is hidden, greyed when marked so or when every source
    /// still showing is greyed. Something no source vouches for (`total`
    /// of zero) follows its mark alone.
    #[must_use]
    pub fn resolve(mark: Option<Mark>, total: i64, hidden: i64, dimmed: i64) -> Self {
        let showing = total - hidden;
        if mark == Some(Mark::Hidden) || (total > 0 && showing == 0) {
            Self::Hidden
        } else if mark == Some(Mark::Dimmed) || (showing > 0 && dimmed == showing) {
            Self::Dimmed
        } else {
            Self::Shown
        }
    }
}

/// What a user can set on a device itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mark {
    Dimmed,
    Hidden,
}

impl Mark {
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Dimmed => "dimmed",
            Self::Hidden => "hidden",
        }
    }

    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "dimmed" => Some(Self::Dimmed),
            "hidden" => Some(Self::Hidden),
            _ => None,
        }
    }
}

/// A saved highlight: a named set of devices and connections picked out
/// for a purpose. A connection is a pair of device ids, lower first:
/// everything the two said to each other, which is what one link on the
/// canvas stands for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Highlight {
    pub id: i64,
    pub name: String,
    /// What it shows and why, in the user's words.
    pub note: String,
    pub host_ids: Vec<i64>,
    pub links: Vec<(i64, i64)>,
}

/// A highlight to store: without an id it is new, with one it replaces
/// the highlight of that id whole.
#[derive(Debug, Clone, Deserialize)]
pub struct HighlightDraft {
    #[serde(default)]
    pub id: Option<i64>,
    pub name: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub host_ids: Vec<i64>,
    #[serde(default)]
    pub links: Vec<(i64, i64)>,
}

/// Which grouping the canvas opens in. The network view is the default:
/// what is there comes first, the Purdue mapping is a lens over it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViewMode {
    #[default]
    Network,
    Purdue,
}

impl ViewMode {
    /// The name node positions are stored under.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Purdue => "purdue",
        }
    }

    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "network" => Some(Self::Network),
            "purdue" => Some(Self::Purdue),
            _ => None,
        }
    }
}

/// A network the user has named: devices in the range are grouped under
/// it and count as inside the site, whatever the address looks like.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredNetwork {
    /// `10.0.1.0/24`
    pub cidr: String,
    #[serde(default)]
    pub name: String,
    /// The colour its bubble is drawn in, as the name of one of the canvas's
    /// swatches (`blue`, `teal`). None is the usual neutral.
    #[serde(default)]
    pub color: Option<String>,
}

/// What belongs to a project rather than to its files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// The project's name. Empty until the user gives one; the file name
    /// stands in for it.
    pub name: String,
    /// Free text: the site, the scope, who took what and when.
    pub notes: String,
    pub view: ViewMode,
    /// Whether traced routes are drawn.
    pub show_routes: bool,
    /// Whether everything outside the site is drawn as one node rather
    /// than as a bubble of every outside address.
    pub collapse_external: bool,
    pub networks: Vec<DeclaredNetwork>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            name: String::new(),
            notes: String::new(),
            view: ViewMode::default(),
            show_routes: true,
            collapse_external: true,
            networks: Vec::new(),
        }
    }
}

/// A network devices sit in, and how purdungeon knows of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkInfo {
    /// The range the link is known by: its IPv4 subnet when it has one.
    pub cidr: String,
    /// Other address ranges on the same link, such as the IPv6 prefix of a
    /// dual-stack network.
    pub also: Vec<String>,
    /// The user's name for it, when they gave one.
    pub name: Option<String>,
    /// The colour the user gave its bubble, as a swatch's name.
    pub color: Option<String>,
    /// `declared` by the user, `stated` by a file (an inventory's subnet
    /// column), or `inferred` from the addresses alone.
    pub origin: &'static str,
    pub devices: i64,
}

/// A project at a glance, for a list of recent ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSummary {
    pub files: i64,
    pub devices: i64,
}

#[derive(Debug, Serialize)]
pub struct Host {
    pub id: i64,
    /// Empty when the capture's link type carries no MAC (cooked, raw IP).
    /// The best-evidenced MAC: ARP, DHCP and LLDP/CDP outrank a frame's.
    pub mac_address: String,
    /// IPv4 dotted quad or IPv6 in RFC 5952 compressed form; `None` for a
    /// device known only by its MAC (seen in LLDP/CDP/DHCP, never in IP
    /// traffic).
    pub ip_address: Option<String>,
    /// The best-evidenced name (DHCP, `NetBIOS`, mDNS, LLMNR, SNMP, LLDP, CDP).
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub role: String,
    pub role_confidence: f64,
    pub role_evidence: Option<String>,
    pub purdue_level: Option<i64>,
    pub role_override: Option<String>,
    pub level_override: Option<i64>,
    pub protocols: String,
    /// Comma-joined link-layer protocols the host was seen in (e.g. `arp`).
    pub link_protocols: String,
    pub is_external: bool,
    /// The network the device sits in, as a CIDR. `None` for an external
    /// host and for a device with no address.
    pub network: Option<String>,
    /// Every network the device has an address in, its own first. More
    /// than one means it sits between networks.
    pub networks: Vec<String>,
    /// Networks reached through this device that it has no address in
    /// (see `analysis::networks::gateways`); `external` stands for
    /// everything outside the site.
    pub gateway_to: Vec<String>,
    /// The device this one is reached through, when it was only ever seen
    /// from beyond a router: the owner of the MAC its frames carried.
    pub via: Option<i64>,
    /// What the user set on the device itself.
    pub mark: Option<Mark>,
    /// How the device is drawn, all told (see [`Display::resolve`]).
    pub display: Display,
    pub first_seen: f64,
    pub last_seen: f64,
    /// Comma-joined named services a scan found listening (`modbus,http`).
    /// Listening is not talking: these never appear as conversations.
    pub services: String,
    /// Whether a capture or a live run has seen the device in traffic.
    /// `false` means it is known from scans, tables or inventories alone.
    pub observed: bool,
    /// Further addresses the device is known at, beyond `ip_address`.
    pub addresses: Vec<String>,
    /// How many ports scans found open on the device, each counted once.
    /// What the canvas marks a device with, so like everything it draws
    /// this follows the files: a port only hidden files know is not
    /// counted, and the mark is `Dimmed` when every file left behind the
    /// count is greyed (never `Hidden`: then the count is zero).
    pub open_ports: i64,
    pub open_ports_display: Display,
    /// How many critical and how many high findings vulnerability scans
    /// have on the device, each check on a port counted once. Counted from
    /// the files that are not hidden and drawn like the open ports.
    pub findings_critical: i64,
    pub findings_high: i64,
    pub findings_display: Display,
}

#[derive(Debug, Serialize)]
pub struct Connection {
    pub id: i64,
    pub src_host_id: i64,
    pub dst_host_id: i64,
    pub src_port: u16,
    pub dst_port: u16,
    /// IP protocol name: TCP, UDP, ICMP, `ICMPv6`, IGMP, VRRP, … Port-less
    /// protocols use ports 0/0.
    pub protocol: String,
    pub app_protocol: Option<String>,
    /// 802.1Q VLAN id of the first frame seen on this flow; `None` when
    /// untagged.
    pub vlan_id: Option<i64>,
    pub packet_count: i64,
    pub byte_count: i64,
    pub first_seen: f64,
    pub last_seen: f64,
    /// How the conversation is drawn, from the captures it was seen in.
    pub display: Display,
}

/// One time-bucket of traffic volume, for the timeline histogram.
#[derive(Debug, Clone, Serialize)]
pub struct HistogramBucket {
    pub start: f64,
    pub packet_count: i64,
    pub byte_count: i64,
}

/// One thing a protocol said about a device. Every identity claim in the UI
/// and the exports traces back to rows like this.
#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub id: i64,
    pub host_id: i64,
    /// `hostname`, `mac`, `os`, `vendor`, `description`, `model`,
    /// `capabilities`, `port`, `service`, `management-address`, …
    pub kind: String,
    pub value: String,
    /// `arp`, `ethernet`, `dhcp`, `nbns`, `mdns`, `llmnr`, `snmp`, `lldp`, `cdp`.
    pub source_protocol: String,
    pub first_seen: f64,
    pub last_seen: f64,
    /// How far the value can be trusted to describe this device: a
    /// self-declared name is high, a guessed operating system is low.
    pub confidence: f64,
    /// How many packets said so (or how many files, for a scan).
    pub count: i64,
    /// The files or interfaces that said so.
    pub sources: Vec<String>,
}

/// A port a scan found open on a device, merged across the files that
/// reported it.
#[derive(Debug, Clone, Serialize)]
pub struct ServiceInfo {
    pub port: u16,
    /// `tcp`, `udp` or `sctp`.
    pub transport: String,
    /// The scanner's own name for the service.
    pub name: Option<String>,
    /// purdungeon's name for it, in the vocabulary conversations use.
    pub app_protocol: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extra: Option<String>,
    /// How sure the scanner was of the name, 0-1.
    pub confidence: f64,
    pub first_seen: f64,
    pub last_seen: f64,
    /// The tools that reported it (`nmap`, `nessus`).
    pub tools: Vec<String>,
    /// The files that reported it.
    pub sources: Vec<String>,
    /// What scripts run against the port printed.
    pub scripts: Vec<ScriptOutput>,
}

/// What a scanner's script printed about a port or a device (an nmap NSE
/// script), merged across the files that have the same output.
#[derive(Debug, Clone, Serialize)]
pub struct ScriptOutput {
    /// The script's own name (`http-title`).
    pub id: String,
    /// What it printed, cut at `formats::model::OUTPUT_CAP`.
    pub output: String,
    /// How long the output was in full, in bytes.
    pub bytes: i64,
    /// The files that have it.
    pub sources: Vec<String>,
}

/// One thing a vulnerability scan found on a device, as a list shows it:
/// what, where and how severe. The texts behind it are a [`FindingDetail`],
/// fetched when the finding is opened.
#[derive(Debug, Clone, Serialize)]
pub struct FindingRow {
    /// The finding to open for the detail: the one from the latest scan,
    /// when several files report the same check on the same port.
    pub id: i64,
    /// The scanner's number for the check (a Nessus plugin id).
    pub plugin_id: i64,
    /// `vulnerability`, or `compliance` for one check of an audit.
    pub kind: String,
    pub name: String,
    pub family: Option<String>,
    /// 0 informational, 1 low, 2 medium, 3 high, 4 critical.
    pub severity: u8,
    /// The port it was found on; 0 for the device as a whole.
    pub port: u16,
    /// `tcp`, `udp`, `icmp`, or empty.
    pub protocol: String,
    /// The scanner's name for the service on that port.
    pub service: Option<String>,
    /// The CVSS base score, version 3 where the plugin has both.
    pub cvss: Option<f64>,
    /// Whether an exploit is known to exist.
    pub exploit: bool,
    pub cves: Vec<String>,
    /// A compliance check's outcome: `PASSED`, `FAILED`, `WARNING`, `ERROR`.
    pub result: Option<String>,
    /// The files that report it.
    pub sources: Vec<String>,
    /// How those files are drawn: hidden when every one of them is hidden,
    /// greyed when every one left is greyed.
    pub display: Display,
}

/// Everything one finding says.
#[derive(Debug, Clone, Serialize)]
pub struct FindingDetail {
    pub id: i64,
    pub host_id: i64,
    pub severity: u8,
    pub port: u16,
    pub protocol: String,
    pub service: Option<String>,
    pub result: Option<String>,
    /// What the check printed for this device, cut at
    /// `formats::model::OUTPUT_CAP`, and how long it was in full.
    pub output: Option<String>,
    pub output_bytes: i64,
    /// For a compliance check: what the setting was found to be.
    pub actual_value: Option<String>,
    pub first_found: Option<String>,
    pub last_found: Option<String>,
    pub state: Option<String>,
    /// What the check is: its texts, scores, references and dates.
    pub plugin: crate::formats::findings::Plugin,
    /// The file it is from, and the tool that wrote it.
    pub source: String,
    pub tool: String,
}

/// One source's sighting of a device.
#[derive(Debug, Clone, Serialize)]
pub struct HostSighting {
    pub source_id: i64,
    pub label: String,
    pub kind: String,
    pub tool: String,
    pub first_seen: f64,
    pub last_seen: f64,
}

/// One hop on a traced route, as the device panel lists it.
#[derive(Debug, Clone, Serialize)]
pub struct RouteHop {
    pub ttl: i64,
    /// `None` for a hop that did not answer.
    pub host_id: Option<i64>,
    /// The hop's address or name; empty for a hop that did not answer.
    pub label: String,
    pub rtt_ms: Option<f64>,
}

/// A link between two devices that sit next to each other on a traced
/// route. Topology, not traffic: nothing here says the two ever talked.
#[derive(Debug, Clone, Serialize)]
pub struct RouteLink {
    /// The end nearer the scanner.
    pub from_host_id: i64,
    pub to_host_id: i64,
    /// How many traced routes run over this link.
    pub routes: i64,
    /// Hops between the two that did not answer.
    pub silent_hops: i64,
    /// The files whose traces contain it.
    pub sources: Vec<String>,
    /// How it is drawn, from those files: hidden when every one of them is
    /// hidden, greyed when every one left is greyed.
    pub display: Display,
}

/// A choice the import could not make from the files alone. The default is
/// already in force; answering applies another option.
#[derive(Debug, Clone, Serialize)]
pub struct Question {
    pub id: i64,
    /// Stable across re-analysis, so an answer sticks.
    pub key: String,
    /// `address-conflict`, `source-fit` or `scan-vantage`.
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub options: Vec<QuestionOption>,
    /// The option in force when the user has not chosen.
    pub default_option: String,
    /// What the user chose, if anything.
    pub answer: Option<String>,
    pub host_ids: Vec<i64>,
    pub source_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct QuestionOption {
    pub id: String,
    pub label: String,
    pub description: String,
}

#[derive(Debug, Serialize)]
pub struct HostDetail {
    pub host: Host,
    pub connections: Vec<HostConnection>,
    pub total_packets: i64,
    pub total_bytes: i64,
    /// Distinct VLAN ids across the host's conversations, sorted.
    pub vlans: Vec<i64>,
    /// Everything the sources said about this device, by kind then confidence.
    pub evidence: Vec<Evidence>,
    /// Ports scans found open, by port.
    pub services: Vec<ServiceInfo>,
    /// What scripts run against the device as a whole printed.
    pub scripts: Vec<ScriptOutput>,
    /// What vulnerability scans found on the device, most severe first.
    pub findings: Vec<FindingRow>,
    /// Which sources saw the device, in the order they were added.
    pub sightings: Vec<HostSighting>,
    /// The route a scan traced to this device, nearest hop first; empty when
    /// none was traced.
    pub route: Vec<RouteHop>,
    /// How many traced routes to other devices pass through this one.
    pub routes_through: i64,
}

#[derive(Debug, Serialize)]
pub struct HostConnection {
    pub connection_id: i64,
    pub peer_ip: String,
    pub peer_mac: String,
    pub direction: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: String,
    pub app_protocol: Option<String>,
    pub packet_count: i64,
    pub byte_count: i64,
    pub first_seen: f64,
    pub last_seen: f64,
}

#[derive(Debug, Serialize)]
pub struct ModbusFunctionStat {
    pub function_code: i64,
    pub function_name: String,
    pub count: i64,
    pub is_write: bool,
}

#[derive(Debug, Serialize)]
pub struct RegisterAccess {
    pub kind: String,
    pub start: i64,
    pub quantity: i64,
    pub reads: i64,
    pub writes: i64,
}

#[derive(Debug, Serialize)]
pub struct ModbusHostActivity {
    /// Requests this host sends to other devices
    pub as_client: Vec<ModbusFunctionStat>,
    /// Requests other devices send to this host
    pub as_server: Vec<ModbusFunctionStat>,
    pub unit_ids_served: Vec<i64>,
    /// Data points on this device touched by its clients
    pub registers: Vec<RegisterAccess>,
    /// Data points this host touches on other devices
    pub registers_remote: Vec<RegisterAccess>,
    pub exceptions_returned: i64,
}

#[derive(Debug, Serialize)]
pub struct ModbusConversation {
    pub functions: Vec<ModbusFunctionStat>,
    pub unit_ids: Vec<i64>,
    pub requests: i64,
    pub reads: i64,
    pub writes: i64,
    pub exceptions: i64,
    pub poll_interval_ms: Option<f64>,
}
