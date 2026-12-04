//! Scan results, neighbour tables and inventories: what each file becomes in
//! a session, alone and stitched together with captures and each other.
//!
//! Every fixture under `tests/fixtures/` is synthetic: one made-up plant
//! (`192.168.10.0/24` and a routed `10.20.0.0/24`) described the way each
//! tool would describe it.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;

use purdungeon_core::types::{Imported, SkippedRecords};
use purdungeon_core::{CoreError, Session};
use serde::Serialize;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn open(name: &str) -> (Session, Imported) {
    let progress = AtomicU64::new(0);
    Session::open(&fixture(name), &progress, &|_| {}).unwrap_or_else(|e| panic!("open {name}: {e}"))
}

fn add(session: &Session, name: &str) -> Imported {
    let progress = AtomicU64::new(0);
    session
        .add(&fixture(name), &progress, &|_| {})
        .unwrap_or_else(|e| panic!("add {name}: {e}"))
}

fn try_open(path: &Path) -> Result<(Session, Imported), CoreError> {
    let progress = AtomicU64::new(0);
    Session::open(path, &progress, &|_| {})
}

// ── Summary ─────────────────────────────────────────────────────────────────

/// What a session made of its sources, in a form that reads as a review:
/// who is on the network, how each device is known, what it listens on,
/// how the routes run, and what is left to ask.
#[derive(Serialize)]
struct Summary {
    sources: Vec<SourceLine>,
    devices: Vec<DeviceLine>,
    /// Conversations in the session. Scans never add any.
    connections: usize,
    /// `from -> to` along traced routes, with `(+n)` for hops that did not
    /// answer in between.
    routes: Vec<String>,
    questions: Vec<QuestionLine>,
}

#[derive(Serialize)]
struct SourceLine {
    label: String,
    format: String,
    kind: String,
    tool: String,
    tool_version: Option<String>,
    devices: i64,
    services: i64,
    vantage: Option<String>,
}

#[derive(Serialize)]
struct DeviceLine {
    address: Option<String>,
    further_addresses: Vec<String>,
    mac: String,
    vendor: Option<String>,
    hostname: Option<String>,
    /// Seen in traffic by a capture; `false` is a device known from scans alone.
    observed: bool,
    role: String,
    level: Option<i64>,
    why: Option<String>,
    /// `port/transport name` with the product a scanner identified.
    services: Vec<String>,
    /// `kind=value (source)`, one per fact.
    evidence: Vec<String>,
    seen_by: Vec<String>,
}

#[derive(Serialize)]
struct QuestionLine {
    key: String,
    title: String,
    detail: String,
    options: Vec<String>,
    default: String,
    answer: Option<String>,
}

fn device_line(session: &Session, h: purdungeon_core::types::Host) -> DeviceLine {
    let detail = session.host_detail(h.id).unwrap();
    let services = detail
        .services
        .iter()
        .map(|s| {
            let mut line = format!("{}/{}", s.port, s.transport);
            if let Some(name) = s.app_protocol.as_deref().or(s.name.as_deref()) {
                let _ = write!(line, " {name}");
            }
            if let Some(product) = &s.product {
                let _ = write!(line, " [{product}]");
            }
            line
        })
        .collect();
    let evidence = detail
        .evidence
        .iter()
        .map(|e| format!("{}={} ({})", e.kind, e.value, e.source_protocol))
        .collect();
    DeviceLine {
        address: h.ip_address,
        further_addresses: h.addresses,
        mac: h.mac_address,
        vendor: h.vendor,
        hostname: h.hostname,
        observed: h.observed,
        role: h.role,
        level: h.purdue_level,
        why: h.role_evidence,
        services,
        evidence,
        seen_by: detail.sightings.iter().map(|s| s.label.clone()).collect(),
    }
}

fn summarize(session: &Session) -> Summary {
    let hosts = session.hosts().unwrap();
    let name_of: BTreeMap<i64, String> = hosts
        .iter()
        .map(|h| {
            let name = h
                .ip_address
                .clone()
                .or_else(|| h.hostname.clone())
                .unwrap_or_else(|| h.mac_address.clone());
            (h.id, name)
        })
        .collect();

    let mut devices: Vec<(common::AddressKey, DeviceLine)> = hosts
        .into_iter()
        .map(|h| {
            (
                common::address_key(h.ip_address.as_deref(), &h.mac_address),
                device_line(session, h),
            )
        })
        .collect();
    devices.sort_by(|a, b| a.0.cmp(&b.0));

    let mut routes: Vec<String> = session
        .route_links()
        .unwrap()
        .iter()
        .map(|link| {
            let gap = if link.silent_hops > 0 {
                format!(" (+{})", link.silent_hops)
            } else {
                String::new()
            };
            format!(
                "{} -> {}{gap} x{}",
                name_of[&link.from_host_id], name_of[&link.to_host_id], link.routes
            )
        })
        .collect();
    routes.sort();

    Summary {
        sources: session
            .sources()
            .unwrap()
            .into_iter()
            .map(|s| SourceLine {
                label: s.label,
                format: s.format,
                kind: s.kind,
                tool: s.tool,
                tool_version: s.tool_version,
                devices: s.devices,
                services: s.services,
                vantage: s.vantage_host_id.map(|id| name_of[&id].clone()),
            })
            .collect(),
        devices: devices.into_iter().map(|(_, line)| line).collect(),
        connections: session.connections().unwrap().len(),
        routes,
        questions: session
            .questions()
            .unwrap()
            .into_iter()
            .map(|q| QuestionLine {
                key: q.key,
                title: q.title,
                detail: q.detail,
                options: q.options.into_iter().map(|o| o.id).collect(),
                default: q.default_option,
                answer: q.answer,
            })
            .collect(),
    }
}

fn check(name: &str, session: &Session) {
    common::check_golden(name, &summarize(session));
}

// ── nmap ────────────────────────────────────────────────────────────────────

#[test]
fn golden_nmap_xml() {
    let (session, imported) = open("plant/plant.xml");
    assert_eq!(imported.source.format, "nmap-xml");
    assert_eq!(imported.source.kind, "scan");
    assert_eq!(imported.source.devices, 10);
    assert_eq!(
        imported.source.new_devices, 11,
        "ten scanned, one router only traced through"
    );
    assert_eq!(imported.source.skipped, SkippedRecords::default());
    assert_eq!(imported.frames.packet_count, 0);
    check("scan-nmap-xml", &session);
}

// ── Helpers for stitched sessions ───────────────────────────────────────────

/// A file in the temp folder, removed when the test is done with it.
struct TempFile(PathBuf);

impl TempFile {
    fn new(name: &str, content: &[u8]) -> Self {
        let dir = std::env::temp_dir().join(format!("purdungeon-sources-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        Self(path)
    }

    fn open(&self) -> (Session, Imported) {
        try_open(&self.0).unwrap_or_else(|e| panic!("open {}: {e}", self.0.display()))
    }

    fn add_to(&self, session: &Session) -> Imported {
        let progress = AtomicU64::new(0);
        session
            .add(&self.0, &progress, &|_| {})
            .unwrap_or_else(|e| panic!("add {}: {e}", self.0.display()))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A scan start a few minutes after the synthetic captures' traffic.
const SCAN_TS: u64 = 1_700_000_600;

/// A minimal nmap XML document: one `<host>` per `(address, mac, more)`,
/// where `more` is whatever further elements the host should carry.
fn nmap_xml(args: &str, start: u64, hosts: &[(&str, Option<&str>, &str)]) -> String {
    let mut xml = format!(
        "<?xml version=\"1.0\"?>\n<nmaprun scanner=\"nmap\" args=\"{args}\" start=\"{start}\" \
         startstr=\"{start}\" version=\"7.94\" xmloutputversion=\"1.05\">\n"
    );
    for (address, mac, more) in hosts {
        let family = if address.contains(':') {
            "ipv6"
        } else {
            "ipv4"
        };
        let _ = writeln!(
            xml,
            "<host starttime=\"{start}\" endtime=\"{}\"><status state=\"up\" \
             reason=\"arp-response\" reason_ttl=\"0\"/>\n<address addr=\"{address}\" \
             addrtype=\"{family}\"/>",
            start + 30
        );
        if let Some(mac) = mac {
            let _ = writeln!(xml, "<address addr=\"{mac}\" addrtype=\"mac\"/>");
        }
        xml.push_str(more);
        xml.push_str("\n</host>\n");
    }
    let _ = writeln!(
        xml,
        "<runstats><finished time=\"{}\" elapsed=\"60\" exit=\"success\"/>\
         <hosts up=\"{}\" down=\"0\" total=\"{}\"/></runstats>\n</nmaprun>",
        start + 60,
        hosts.len(),
        hosts.len()
    );
    xml
}

fn open_port(port: u16, name: &str) -> String {
    format!(
        "<ports><port protocol=\"tcp\" portid=\"{port}\"><state state=\"open\" reason=\"syn-ack\" \
         reason_ttl=\"64\"/><service name=\"{name}\" method=\"table\" conf=\"3\"/></port></ports>"
    )
}

fn pcap(name: &str, packets: &[(f64, Vec<u8>)]) -> TempFile {
    TempFile::new(name, &common::write_pcap(packets))
}

fn host_at<'a>(
    hosts: &'a [purdungeon_core::types::Host],
    address: &str,
) -> &'a purdungeon_core::types::Host {
    hosts
        .iter()
        .find(|h| h.ip_address.as_deref() == Some(address))
        .unwrap_or_else(|| panic!("no device at {address}"))
}

// ── Stitching ───────────────────────────────────────────────────────────────

/// A scan adds what it knows to the devices a capture saw and adds the ones
/// the capture missed - and not one conversation.
#[test]
fn a_scan_joins_a_capture_without_adding_traffic() {
    let capture = pcap("identity.pcap", &common::identity::identity_capture());
    let (session, _) = capture.open();
    let before = session.connections().unwrap().len();
    let hosts_before = session.hosts().unwrap().len();

    let imported = add(&session, "plant/plant.xml");
    assert_eq!(imported.source.devices, 10);
    assert_eq!(session.connections().unwrap().len(), before);

    let hosts = session.hosts().unwrap();
    // Known to both: seen talking, and now with what the scan found open.
    let plc = host_at(&hosts, "192.168.10.1");
    assert!(plc.observed);
    assert_eq!(plc.services, "http,modbus,s7comm");
    assert_eq!(plc.mac_address, "00:1b:1b:44:55:66");
    // Only the scan knows this one.
    let silent = host_at(&hosts, "192.168.10.7");
    assert!(!silent.observed);
    assert_eq!(silent.role, "plc");
    // The capture's own devices are still there, and the scan's new ones
    // (.3, .7, .50, .200, 10.0.0.1, 10.20.0.5, 10.20.0.6) joined them.
    assert_eq!(hosts.len(), hosts_before + 7);
    assert!(session.questions().unwrap().is_empty());
    check("stitched-capture-nmap", &session);
}

/// A device a capture heard only by MAC (a switch announcing itself over
/// CDP, no address) is the same device once a scan finds that MAC at an
/// address.
#[test]
fn a_device_heard_only_by_mac_gains_its_address() {
    let capture = pcap("mac-only.pcap", &common::identity::identity_capture());
    let (session, _) = capture.open();
    let before = session.hosts().unwrap();
    let silent_switch = before
        .iter()
        .find(|h| h.ip_address.is_none() && h.mac_address == "00:1e:14:aa:bb:cc")
        .expect("the CDP-only switch is a MAC-only device");
    let id = silent_switch.id;

    let scan = TempFile::new(
        "mac-only.xml",
        nmap_xml(
            "nmap -sn 192.168.10.12",
            SCAN_TS,
            &[("192.168.10.12", Some("00:1E:14:AA:BB:CC"), "")],
        )
        .as_bytes(),
    );
    let imported = scan.add_to(&session);
    assert_eq!(imported.source.new_devices, 0);

    let after = session.hosts().unwrap();
    assert_eq!(after.len(), before.len());
    let switch = host_at(&after, "192.168.10.12");
    assert_eq!(switch.id, id, "the same row, now with an address");
    assert_eq!(switch.hostname.as_deref(), Some("SW-ACCESS-2"));
    assert_eq!(switch.link_protocols, "cdp");
    assert!(switch.observed);
}

/// The MAC a switch announces in LLDP is a port's, not the one its
/// management address answers with. The name joins the two.
#[test]
fn a_named_announcement_joins_the_scanned_address_by_name() {
    let port_mac = [0x00, 0x80, 0x63, 0x0a, 0x0b, 0x0c];
    let capture = pcap(
        "named.pcap",
        &[(
            common::BASE_TS,
            common::identity::lldp_announcement(
                port_mac,
                "SW-EDGE",
                "Hirschmann Rail Switch",
                0x0004,
                "1/3",
                None,
            ),
        )],
    );
    let (session, _) = capture.open();
    assert_eq!(session.hosts().unwrap().len(), 1);

    let scan = TempFile::new(
        "named.xml",
        nmap_xml(
            "nmap -sn 192.168.10.20",
            SCAN_TS,
            &[(
                "192.168.10.20",
                Some("00:80:63:0A:0B:01"),
                "<hostnames><hostname name=\"sw-edge.plant.example\" type=\"PTR\"/></hostnames>",
            )],
        )
        .as_bytes(),
    );
    scan.add_to(&session);
    let hosts = session.hosts().unwrap();
    assert_eq!(hosts.len(), 1, "one switch, not two");
    let switch = &hosts[0];
    assert_eq!(switch.ip_address.as_deref(), Some("192.168.10.20"));
    assert_eq!(switch.hostname.as_deref(), Some("SW-EDGE"));
    // Both MACs are kept as evidence; neither is a conflict to ask about.
    let macs: Vec<String> = session
        .host_detail(switch.id)
        .unwrap()
        .evidence
        .into_iter()
        .filter(|e| e.kind == "mac")
        .map(|e| format!("{} via {}", e.value, e.source_protocol))
        .collect();
    assert_eq!(
        macs,
        vec!["00:80:63:0a:0b:01 via nmap", "00:80:63:0a:0b:0c via lldp"]
    );
    assert!(session.questions().unwrap().is_empty());
}

/// The same interface at a new address (a lease that moved) is one device
/// with two addresses, and traffic at either address is its traffic.
#[test]
fn an_interface_seen_at_a_new_address_is_one_device() {
    use common::identity::{MOVED_IP, MOVED_MAC};
    let capture = pcap(
        "moved-1.pcap",
        &[(
            common::BASE_TS,
            common::arp_frame(
                true,
                (MOVED_IP, MOVED_MAC),
                (common::SCADA_IP, common::SCADA_MAC),
                None,
            ),
        )],
    );
    let (session, _) = capture.open();
    let scan = TempFile::new(
        "moved.xml",
        nmap_xml(
            "nmap -sn 192.168.10.61",
            SCAN_TS,
            &[("192.168.10.61", Some("00:0C:29:60:60:60"), "")],
        )
        .as_bytes(),
    );
    let imported = scan.add_to(&session);
    assert_eq!(imported.source.new_devices, 0);

    let hosts = session.hosts().unwrap();
    assert_eq!(hosts.len(), 2, "the moved device and the SCADA it answered");
    let moved = host_at(&hosts, "192.168.10.60");
    assert_eq!(moved.addresses, vec!["192.168.10.61"]);

    // A later capture sees it talk from the new address: same device.
    let later = pcap(
        "moved-2.pcap",
        &[(
            common::BASE_TS + 900.0,
            common::tcp_packet(
                MOVED_MAC,
                common::SCADA_MAC,
                [192, 168, 10, 61],
                common::SCADA_IP,
                50000,
                445,
                b"",
            ),
        )],
    );
    later.add_to(&session);
    let hosts = session.hosts().unwrap();
    assert_eq!(hosts.len(), 2);
    let connections = session.connections().unwrap();
    assert_eq!(connections.len(), 1);
    assert_eq!(
        connections[0].src_host_id,
        host_at(&hosts, "192.168.10.60").id
    );
}

// ── Questions ───────────────────────────────────────────────────────────────

fn conflicting_session() -> (Session, TempFile, TempFile) {
    use common::identity::{WS_IP, WS_MAC};
    let capture = pcap(
        "conflict.pcap",
        &[
            (
                common::BASE_TS,
                common::arp_frame(
                    true,
                    (WS_IP, WS_MAC),
                    (common::SCADA_IP, common::SCADA_MAC),
                    None,
                ),
            ),
            (
                common::BASE_TS + 1.0,
                common::tcp_packet(
                    WS_MAC,
                    common::SCADA_MAC,
                    WS_IP,
                    common::SCADA_IP,
                    50001,
                    445,
                    b"",
                ),
            ),
        ],
    );
    let (session, _) = capture.open();
    let scan = TempFile::new(
        "conflict.xml",
        nmap_xml(
            "nmap 192.168.10.77",
            SCAN_TS,
            &[(
                "192.168.10.77",
                Some("00:1B:1B:77:77:77"),
                &open_port(102, "iso-tsap"),
            )],
        )
        .as_bytes(),
    );
    scan.add_to(&session);
    (session, capture, scan)
}

/// One address, two interfaces: the default keeps one device and asks;
/// "two devices" gives the scanned interface a row of its own with what the
/// scan said about it, and the answer holds for files added later.
#[test]
fn one_address_two_interfaces_asks_and_obeys() {
    let (session, _capture, _scan) = conflicting_session();
    let questions = session.questions().unwrap();
    assert_eq!(questions.len(), 1, "{questions:#?}");
    let question = &questions[0];
    assert_eq!(question.key, "address-conflict:192.168.10.77");
    assert_eq!(question.default_option, "same");
    assert_eq!(question.answer, None);
    assert!(question
        .detail
        .contains("00:50:56:01:02:03 (VMware) in conflict.pcap"));
    assert!(question
        .detail
        .contains("00:1b:1b:77:77:77 (Siemens) in conflict.xml"));

    // Default in force: one device, both MACs, the scan's port on it.
    let hosts = session.hosts().unwrap();
    assert_eq!(hosts.len(), 2);
    assert_eq!(host_at(&hosts, "192.168.10.77").services, "s7comm");

    session.answer_question(&question.key, "split").unwrap();
    let hosts = session.hosts().unwrap();
    assert_eq!(hosts.len(), 3);
    let holder = host_at(&hosts, "192.168.10.77");
    assert_eq!(
        holder.services, "",
        "the scan's port went with its interface"
    );
    assert_eq!(holder.mac_address, "00:50:56:01:02:03");
    assert!(holder.observed);
    let split = hosts
        .iter()
        .find(|h| h.mac_address == "00:1b:1b:77:77:77")
        .expect("the scanned interface is a device of its own");
    assert_eq!(split.ip_address, None);
    assert_eq!(split.services, "s7comm");
    assert!(!split.observed);
    assert_eq!(
        session.connections().unwrap().len(),
        1,
        "conversations stay with the address"
    );
    let question = &session.questions().unwrap()[0];
    assert_eq!(question.answer.as_deref(), Some("split"));

    // A later scan that sees the same interface there goes to the same device.
    let again = TempFile::new(
        "conflict-again.xml",
        nmap_xml(
            "nmap -p 502 192.168.10.77",
            SCAN_TS + 3600,
            &[(
                "192.168.10.77",
                Some("00:1B:1B:77:77:77"),
                &open_port(502, "mbap"),
            )],
        )
        .as_bytes(),
    );
    again.add_to(&session);
    let hosts = session.hosts().unwrap();
    assert_eq!(hosts.len(), 3);
    let split = hosts
        .iter()
        .find(|h| h.mac_address == "00:1b:1b:77:77:77")
        .unwrap();
    assert_eq!(split.services, "modbus,s7comm");

    // Changing one's mind puts it back together.
    session
        .answer_question("address-conflict:192.168.10.77", "same")
        .unwrap();
    let hosts = session.hosts().unwrap();
    assert_eq!(hosts.len(), 2);
    assert_eq!(host_at(&hosts, "192.168.10.77").services, "modbus,s7comm");
    assert_eq!(
        session.questions().unwrap()[0].answer.as_deref(),
        Some("same")
    );
}

/// A file whose shared addresses mostly have different hardware is another
/// site using the same range. One question about the file, not one per
/// address, and leaving it out restores the session exactly.
#[test]
fn a_file_from_another_network_can_be_left_out() {
    let (session, _) = open("plant/plant.xml");
    let before = serde_json::to_string(&summarize(&session)).unwrap();

    let other = TempFile::new(
        "other-site.xml",
        nmap_xml(
            "nmap 192.168.10.0/24",
            SCAN_TS + 7200,
            &[
                (
                    "192.168.10.1",
                    Some("00:0C:29:01:01:01"),
                    &open_port(445, "microsoft-ds"),
                ),
                (
                    "192.168.10.2",
                    Some("00:0C:29:02:02:02"),
                    &open_port(445, "microsoft-ds"),
                ),
                (
                    "192.168.10.3",
                    Some("00:0C:29:03:03:03"),
                    &open_port(3389, "ms-wbt-server"),
                ),
                (
                    "192.168.10.50",
                    Some("00:0C:29:50:50:50"),
                    &open_port(80, "http"),
                ),
                (
                    "192.168.10.88",
                    Some("00:0C:29:88:88:88"),
                    &open_port(22, "ssh"),
                ),
            ],
        )
        .as_bytes(),
    );
    other.add_to(&session);
    let questions = session.questions().unwrap();
    assert_eq!(questions.len(), 1, "{questions:#?}");
    let question = &questions[0];
    assert_eq!(question.kind, "source-fit");
    assert_eq!(
        question.title,
        "other-site.xml may describe a different network"
    );
    assert!(
        question
            .detail
            .starts_with("4 of the 4 addresses it shares with the rest"),
        "{}",
        question.detail
    );
    assert_eq!(question.default_option, "keep");

    session.answer_question(&question.key, "remove").unwrap();
    assert_eq!(session.sources().unwrap().len(), 1);
    assert!(session.questions().unwrap().is_empty());
    assert_eq!(serde_json::to_string(&summarize(&session)).unwrap(), before);
}

/// Saying the file does belong brings out the per-address questions it was
/// standing in for.
#[test]
fn keeping_a_doubtful_file_asks_about_its_addresses() {
    let (session, _) = open("plant/plant.xml");
    let other = TempFile::new(
        "doubtful.xml",
        nmap_xml(
            "nmap 192.168.10.1-3",
            SCAN_TS + 7200,
            &[
                ("192.168.10.1", Some("00:0C:29:01:01:01"), ""),
                ("192.168.10.2", Some("00:0C:29:02:02:02"), ""),
                ("192.168.10.3", Some("00:0C:29:03:03:03"), ""),
            ],
        )
        .as_bytes(),
    );
    other.add_to(&session);
    let fit = session.questions().unwrap().remove(0);
    session.answer_question(&fit.key, "keep").unwrap();
    let kinds: Vec<String> = session
        .questions()
        .unwrap()
        .into_iter()
        .map(|q| format!("{} {:?}", q.key, q.answer))
        .collect();
    assert_eq!(
        kinds,
        vec![
            format!("{} Some(\"keep\")", fit.key),
            "address-conflict:192.168.10.1 None".to_string(),
            "address-conflict:192.168.10.2 None".to_string(),
            "address-conflict:192.168.10.3 None".to_string(),
        ]
    );
}

/// A scan from long before or after the rest may describe a network that
/// has changed since.
#[test]
fn a_scan_from_another_time_is_questioned() {
    let (session, _) = open("plant/plant.xml");
    let old = TempFile::new(
        "last-year.xml",
        nmap_xml(
            "nmap -sn 192.168.10.1",
            SCAN_TS - 400 * 86_400,
            &[("192.168.10.1", None, "")],
        )
        .as_bytes(),
    );
    old.add_to(&session);
    let questions = session.questions().unwrap();
    assert_eq!(questions.len(), 1, "{questions:#?}");
    assert_eq!(questions[0].title, "last-year.xml is from a different time");
    assert!(
        questions[0].detail.contains("13 months apart"),
        "{}",
        questions[0].detail
    );
}

/// A scan that traced routes without naming where it ran from asks, and
/// offers the devices beside its first hop.
#[test]
fn a_scan_with_routes_asks_where_it_ran_from() {
    let capture = pcap("vantage.pcap", &common::polling_capture());
    let (session, _) = capture.open();
    let trace = "<trace><hop ttl=\"1\" ipaddr=\"192.168.10.254\" rtt=\"0.9\"/>\
                 <hop ttl=\"2\" ipaddr=\"10.20.0.5\" rtt=\"2.0\"/></trace>";
    let scan = TempFile::new(
        "routed.xml",
        nmap_xml(
            "nmap --traceroute 10.20.0.5",
            SCAN_TS,
            &[("10.20.0.5", None, trace)],
        )
        .as_bytes(),
    );
    scan.add_to(&session);
    let question = session.questions().unwrap().remove(0);
    assert_eq!(question.kind, "scan-vantage");
    assert_eq!(question.default_option, "unknown");
    let hosts = session.hosts().unwrap();
    let scada = host_at(&hosts, "192.168.10.100");
    let choice = format!("host:{}", scada.id);
    assert!(
        question.options.iter().any(|o| o.id == choice),
        "{question:#?}"
    );
    // Without an answer the route starts at its first hop.
    assert_eq!(session.route_links().unwrap().len(), 1);

    session.answer_question(&question.key, &choice).unwrap();
    let links = session.route_links().unwrap();
    assert_eq!(links.len(), 2);
    assert!(links.iter().any(|l| l.from_host_id == scada.id));
    assert_eq!(
        session.sources().unwrap()[1].vantage_host_id,
        Some(scada.id)
    );
}

// ── Duplicates and files that are not understood ────────────────────────────

#[test]
fn the_same_file_twice_is_one_source() {
    let (session, _) = open("plant/plant.xml");
    let again = add(&session, "plant/plant.xml");
    assert_eq!(again.source.duplicate_of.as_deref(), Some("plant.xml"));
    assert_eq!(again.source.id, None);
    assert_eq!(session.sources().unwrap().len(), 1);
}

#[test]
fn a_file_that_is_not_understood_says_so() {
    let notes = TempFile::new("notes.txt", b"Site visit notes\n\nBring the laptop.\n");
    let Err(error) = try_open(&notes.0) else {
        panic!("prose must not open as a session");
    };
    assert!(matches!(error, CoreError::Unrecognized(_)), "{error}");
    assert!(error.to_string().contains("purdungeon reads"), "{error}");

    let page = TempFile::new("page.xml", b"<html><body>hello</body></html>");
    let Err(error) = try_open(&page.0) else {
        panic!("HTML must not open as a session");
    };
    assert!(
        error.to_string().contains("root element is <html>"),
        "{error}"
    );
}

/// The extension is not what decides: nmap XML saved as `.txt` is nmap XML.
#[test]
fn content_decides_not_the_extension() {
    let bytes = std::fs::read(fixture("plant/plant.xml")).unwrap();
    let renamed = TempFile::new("scan-results.txt", &bytes);
    let (_, imported) = renamed.open();
    assert_eq!(imported.source.format, "nmap-xml");
}

// ── nmap's text outputs, and the three files of one run ─────────────────────

#[test]
fn golden_nmap_normal() {
    let (session, imported) = open("plant/plant.nmap");
    assert_eq!(imported.source.format, "nmap-normal");
    assert_eq!(imported.source.devices, 10);
    check("scan-nmap-normal", &session);
}

#[test]
fn golden_nmap_grepable() {
    let (session, imported) = open("plant/plant.gnmap");
    assert_eq!(imported.source.format, "nmap-grepable");
    assert_eq!(imported.source.devices, 10);
    check("scan-nmap-grepable", &session);
}

/// `nmap -oA` writes the same scan three times. Whatever order the files
/// arrive in, the session holds it once, from the richest of them.
#[test]
fn the_three_files_of_one_run_count_once() {
    let (alone, _) = open("plant/plant.xml");
    let expected = serde_json::to_string_pretty(&summarize(&alone)).unwrap();

    // Richest first: the text outputs are recognised as the same run.
    let (session, _) = open("plant/plant.xml");
    for name in ["plant/plant.nmap", "plant/plant.gnmap"] {
        let imported = add(&session, name);
        assert_eq!(
            imported.source.duplicate_of.as_deref(),
            Some("plant.xml"),
            "{name}"
        );
        assert_eq!(imported.source.devices, 0);
    }
    assert_eq!(
        serde_json::to_string_pretty(&summarize(&session)).unwrap(),
        expected
    );

    // Poorest first: each richer file takes the place of the one before.
    let (session, _) = open("plant/plant.gnmap");
    let normal = add(&session, "plant/plant.nmap");
    assert_eq!(normal.source.replaced.as_deref(), Some("plant.gnmap"));
    let xml = add(&session, "plant/plant.xml");
    assert_eq!(xml.source.replaced.as_deref(), Some("plant.nmap"));
    assert_eq!(session.sources().unwrap().len(), 1);
    assert_eq!(
        serde_json::to_string_pretty(&summarize(&session)).unwrap(),
        expected
    );
}

// ── Nessus ──────────────────────────────────────────────────────────────────

#[test]
fn golden_nessus() {
    let (session, imported) = open("plant/plant.nessus");
    assert_eq!(imported.source.format, "nessus");
    assert_eq!(imported.source.devices, 4);
    check("scan-nessus", &session);
}

#[test]
fn golden_nessus_csv() {
    let (session, imported) = open("plant/plant-nessus.csv");
    assert_eq!(imported.source.format, "nessus-csv");
    check("scan-nessus-csv", &session);
}

// ── masscan ─────────────────────────────────────────────────────────────────

#[test]
fn golden_masscan_json() {
    let (session, imported) = open("plant/masscan.json");
    assert_eq!(imported.source.format, "masscan-json");
    assert_eq!(imported.source.devices, 4);
    check("scan-masscan-json", &session);
}

/// masscan's four outputs describe the same open ports; only how much each
/// says about a banner differs.
#[test]
fn masscan_outputs_agree_on_open_ports() {
    let ports = |name: &str, format: &str| -> Vec<String> {
        let (session, imported) = open(name);
        assert_eq!(imported.source.format, format, "{name}");
        let mut lines = Vec::new();
        for host in session.hosts().unwrap() {
            for service in session.host_detail(host.id).unwrap().services {
                lines.push(format!(
                    "{} {}/{}",
                    host.ip_address.clone().unwrap(),
                    service.port,
                    service.transport
                ));
            }
        }
        lines.sort();
        lines
    };
    let json = ports("plant/masscan.json", "masscan-json");
    assert_eq!(json.len(), 5);
    assert_eq!(ports("plant/masscan.list", "masscan-list"), json);
    // The XML and grepable fixtures were taken without banner grabbing, so
    // they lack the web server the banner run found.
    let without_banner: Vec<String> = json
        .iter()
        .filter(|line| !line.ends_with(" 80/tcp"))
        .cloned()
        .collect();
    assert_eq!(ports("plant/masscan.xml", "masscan-xml"), without_banner);
    assert_eq!(
        ports("plant/masscan.gnmap", "masscan-grepable"),
        without_banner
    );
}

// ── The capture that goes with the plant's scans ────────────────────────────

/// `plant/plant.pcap` is the synthetic identity capture written to disk, so
/// the plant can be loaded as a folder (and by the `dump` example) exactly
/// as a user would drop it. It must stay what its builder produces.
#[test]
fn the_plant_capture_is_what_its_builder_writes() {
    let path = fixture("plant/plant.pcap");
    let bytes = common::write_pcap(&common::identity::identity_capture());
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, &bytes).unwrap();
        return;
    }
    let committed = std::fs::read(&path)
        .unwrap_or_else(|_| panic!("missing {}; run `just golden-update`", path.display()));
    assert!(
        committed == bytes,
        "{} no longer matches identity_capture(); run `just golden-update`",
        path.display()
    );
}

/// The whole plant folder, the way a user would drop it: a capture, the
/// three files of one nmap run, a Nessus report and its CSV, masscan
/// output, and (once their readers land) tables and an inventory.
#[test]
fn the_plant_capture_stitches_with_its_scans() {
    // Built here rather than read from the fixture, so this test does not
    // depend on the one above having written it during a golden update.
    let capture = pcap("plant.pcap", &common::identity::identity_capture());
    let (session, _) = capture.open();
    for name in [
        "plant/plant.xml",
        "plant/plant.nessus",
        "plant/masscan.json",
    ] {
        add(&session, name);
    }
    let hosts = session.hosts().unwrap();
    let plc = host_at(&hosts, "192.168.10.1");
    assert!(plc.observed);
    let detail = session.host_detail(plc.id).unwrap();
    // One port, three tools: listed once, credited to all of them.
    let modbus = detail.services.iter().find(|s| s.port == 502).unwrap();
    assert_eq!(modbus.tools, vec!["nessus", "nmap", "masscan"]);
    assert_eq!(
        detail
            .sightings
            .iter()
            .map(|s| s.label.as_str())
            .collect::<Vec<_>>(),
        vec!["plant.pcap", "plant.xml", "plant.nessus", "masscan.json"]
    );
    // nmap and Nessus traced the same path; it is drawn once.
    let links = session.route_links().unwrap();
    assert_eq!(links.len(), 4);
    assert!(links.iter().any(|l| l.sources.len() == 2));
    assert!(session.questions().unwrap().is_empty());
}

// ── The shell's file associations ───────────────────────────────────────────

/// The extensions the desktop app registers for must be ones the registry
/// knows, and the formats with an extension of their own must be registered:
/// the two lists live in different files and are easy to let drift.
#[test]
fn file_associations_follow_the_registry() {
    let known = purdungeon_core::formats::known_extensions();
    let conf_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src-tauri");
    let extensions = |file: &str| -> Vec<String> {
        let text = std::fs::read_to_string(conf_dir.join(file)).unwrap();
        let conf: serde_json::Value = serde_json::from_str(&text).unwrap();
        conf["bundle"]["fileAssociations"]
            .as_array()
            .unwrap_or_else(|| panic!("{file} has no file associations"))
            .iter()
            .flat_map(|a| a["ext"].as_array().unwrap().clone())
            .map(|e| e.as_str().unwrap().to_string())
            .collect()
    };
    let project = purdungeon_core::project::EXTENSION;
    for file in ["tauri.conf.json", "tauri.macos.conf.json"] {
        let registered = extensions(file);
        for ext in &registered {
            assert!(
                ext == project || known.contains(&ext.as_str()),
                "{file} registers .{ext}, which no format in the registry uses"
            );
        }
        // Extensions that mean one thing; generic ones (.xml, .csv, .txt)
        // are only offered where the OS lets an app be a non-default opener.
        for ext in [project, "pcap", "pcapng", "cap", "nmap", "gnmap", "nessus"] {
            assert!(
                registered.iter().any(|e| e == ext),
                "{file} does not register .{ext}"
            );
        }
    }
    // macOS repeats the base list (a platform file replaces the array) and
    // adds the generic extensions as an alternate opener.
    let mac = extensions("tauri.macos.conf.json");
    for ext in extensions("tauri.conf.json") {
        assert!(mac.contains(&ext), "tauri.macos.conf.json dropped .{ext}");
    }
}

// ── Neighbour tables and inventories ────────────────────────────────────────

#[test]
fn golden_arp_table() {
    let (session, imported) = open("plant/arp-a-windows.txt");
    assert_eq!(imported.source.format, "neighbor-table");
    assert_eq!(imported.source.kind, "table");
    // Six neighbours and the machine the table was taken on; the broadcast
    // and multicast rows are not devices.
    assert_eq!(imported.source.devices, 7);
    assert_eq!(imported.source.skipped.empty, 3);
    check("table-arp-windows", &session);
}

/// The same segment as three tools print it: every dialect yields the same
/// address-to-MAC pairs for the devices it lists.
#[test]
fn neighbour_tables_agree_across_dialects() {
    let pairs = |name: &str| -> BTreeMap<String, String> {
        let (session, imported) = open(name);
        assert_eq!(imported.source.format, "neighbor-table", "{name}");
        session
            .hosts()
            .unwrap()
            .into_iter()
            .filter(|h| !h.mac_address.is_empty())
            .filter_map(|h| Some((h.ip_address?, h.mac_address)))
            .collect()
    };
    let windows = pairs("plant/arp-a-windows.txt");
    let linux = pairs("plant/ip-neigh.txt");
    let cisco = pairs("plant/show-ip-arp.txt");
    assert_eq!(windows["192.168.10.1"], "00:1b:1b:44:55:66");
    for (address, mac) in linux.iter().chain(cisco.iter()) {
        if let Some(known) = windows.get(address) {
            assert_eq!(known, mac, "{address}");
        }
    }
    // `ip neigh` lists an interface's IPv4 and IPv6 addresses separately;
    // they are one device.
    let (session, _) = open("plant/ip-neigh.txt");
    let hosts = session.hosts().unwrap();
    let hmi = host_at(&hosts, "192.168.10.50");
    assert_eq!(hmi.addresses, vec!["fe80::20c:29ff:feaa:bbcc"]);
    // The router's own interface addresses mark where the table was taken.
    let (session, _) = open("plant/show-ip-arp.txt");
    let source = &session.sources().unwrap()[0];
    assert_eq!(source.vantage_address.as_deref(), Some("192.168.10.254"));
}

#[test]
fn golden_inventory() {
    let (session, imported) = open("plant/inventory.csv");
    assert_eq!(imported.source.format, "inventory");
    assert_eq!(imported.source.kind, "inventory");
    // Five rows have an address; the laptop on DHCP and the spare on the
    // shelf are names no other source can place yet.
    assert_eq!(imported.source.devices, 5);
    assert_eq!(imported.source.skipped.empty, 2);
    check("inventory-csv", &session);
}

/// What the owner's list says outranks what a scan would guess, and its
/// Purdue level settles the level.
#[test]
fn an_inventory_states_roles_and_levels() {
    let (session, _) = open("plant/plant.xml");
    let before = session.hosts().unwrap();
    assert_eq!(host_at(&before, "192.168.10.50").role, "workstation");

    add(&session, "plant/inventory.csv");
    let hosts = session.hosts().unwrap();
    assert_eq!(
        hosts.len(),
        before.len(),
        "the inventory names devices the scan found"
    );
    let hmi = host_at(&hosts, "192.168.10.50");
    assert_eq!(hmi.role, "hmi");
    assert_eq!(hmi.purdue_level, Some(2));
    assert_eq!(
        hmi.role_evidence.as_deref(),
        Some("listed as \"HMI\" in the inventory")
    );
    assert!(!hmi.observed, "an inventory is not traffic");
    let plc = host_at(&hosts, "192.168.10.1");
    assert_eq!(plc.hostname.as_deref(), Some("SIMATIC 300(1)"));
    assert_eq!(plc.role, "plc");
}

// ── Everything at once ──────────────────────────────────────────────────────

/// What loading a folder did, file by file, and the session it made.
#[derive(Serialize)]
struct Folder {
    loaded: Vec<String>,
    #[serde(flatten)]
    summary: Summary,
}

/// The whole plant folder dropped as a folder: every file identified by
/// content, loaded in the order the app would load it, into one network.
#[test]
fn golden_plant_folder() {
    let inputs = purdungeon_core::formats::inspect(&[fixture("plant")]);
    assert_eq!(
        inputs.ignored, 0,
        "every fixture is something purdungeon reads"
    );
    let mut session: Option<Session> = None;
    let mut outcomes: Vec<String> = Vec::new();
    let progress = AtomicU64::new(0);
    for file in &inputs.files {
        let path = Path::new(&file.path);
        let imported = if let Some(session) = &session {
            session.add(path, &progress, &|_| {}).unwrap()
        } else {
            let (opened, imported) = Session::open(path, &progress, &|_| {}).unwrap();
            session = Some(opened);
            imported
        };
        let name = path.file_name().unwrap().to_string_lossy();
        outcomes.push(match &imported.source.duplicate_of {
            Some(known) => format!("{name}: same run as {known}"),
            None => format!(
                "{name}: {} ({} devices, {} new)",
                imported.source.format, imported.source.devices, imported.source.new_devices
            ),
        });
    }
    let session = session.unwrap();
    common::check_golden(
        "stitched-plant-folder",
        &Folder {
            loaded: outcomes,
            summary: summarize(&session),
        },
    );
}
