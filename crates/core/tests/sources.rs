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
    /// What the Findings tab says of what vulnerability scans found:
    /// `severity: title - detail (devices)`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scan_findings: Vec<String>,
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
    /// What scripts printed about: `port/transport script`, or `host script`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scripts: Vec<String>,
    /// What a vulnerability scan found, most severe first: `severity plugin
    /// name @place`, with what a list shows of it and the files it is from.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    findings: Vec<String>,
    /// What the canvas marks the device with: open ports, and critical and
    /// high findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    marks: Option<String>,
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
    let mut scripts: Vec<String> = detail
        .scripts
        .iter()
        .map(|script| format!("host {}", script.id))
        .collect();
    for service in &detail.services {
        for script in &service.scripts {
            scripts.push(format!(
                "{}/{} {}",
                service.port, service.transport, script.id
            ));
        }
    }
    let findings = detail
        .findings
        .iter()
        .map(|f| {
            const SEVERITY: [&str; 5] = ["info", "low", "medium", "high", "critical"];
            let mut line = format!(
                "{} {} {}",
                SEVERITY[usize::from(f.severity)],
                f.plugin_id,
                f.name
            );
            if f.port != 0 {
                let _ = write!(line, " @{}/{}", f.port, f.protocol);
            }
            if let Some(result) = &f.result {
                let _ = write!(line, " {result}");
            }
            if let Some(cvss) = f.cvss {
                let _ = write!(line, " cvss {cvss}");
            }
            if f.exploit {
                line.push_str(" exploit");
            }
            if !f.cves.is_empty() {
                let _ = write!(line, " {}", f.cves.join(","));
            }
            let _ = write!(line, " ({})", f.sources.join(", "));
            line
        })
        .collect();
    let marks = (h.open_ports + h.findings_critical + h.findings_high > 0).then(|| {
        format!(
            "{} open, {} critical, {} high",
            h.open_ports, h.findings_critical, h.findings_high
        )
    });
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
        scripts,
        findings,
        marks,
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
        scan_findings: session
            .findings()
            .unwrap()
            .into_iter()
            .filter(|f| f.kind.starts_with("vuln-"))
            .map(|f| {
                let devices: Vec<&str> = f.host_ids.iter().map(|id| name_of[id].as_str()).collect();
                format!(
                    "{}: {} - {} ({})",
                    f.severity,
                    f.title,
                    f.detail,
                    devices.join(", ")
                )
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

// ── What scans know about a device: a pump station ──────────────────────────
//
// `tests/fixtures/station/` is one small made-up site, scanned the ways a
// site gets scanned: with service and system detection and scripts from its
// own segment, as all three files of `nmap -oA` (`station.*`); quickly and
// without probing (`quick.nmap`); from another network through the
// firewall, so with no MAC addresses (`office.xml`); over UDP (`udp.nmap`);
// and by Nessus, as a report and as its CSV export. The capture is built
// here, of some of the same devices talking.

const STATION_HMI: ([u8; 4], [u8; 6]) = ([192, 168, 20, 20], [0x00, 0x0c, 0x29, 0x5e, 0x20, 0x14]);
const STATION_S7: ([u8; 4], [u8; 6]) = ([192, 168, 20, 10], [0x28, 0x63, 0x36, 0x8a, 0x20, 0x10]);
const STATION_M340: ([u8; 4], [u8; 6]) = ([192, 168, 20, 11], [0x00, 0x80, 0xf4, 0x1b, 0x20, 0x11]);
const STATION_HISTORIAN: ([u8; 4], [u8; 6]) =
    ([192, 168, 20, 30], [0x00, 0x50, 0x56, 0x9c, 0x20, 0x30]);

/// The HMI and the historian poll the two controllers, having asked for
/// them by ARP first: four of the station's devices, seen talking.
fn station_capture() -> Vec<(f64, Vec<u8>)> {
    let mut packets = Vec::new();
    let mut ts = 1_793_600_000.0;
    let pairs = [
        (STATION_HMI, STATION_S7, 102),
        (STATION_HMI, STATION_M340, 502),
        (STATION_HISTORIAN, STATION_M340, 502),
    ];
    for (client, server, _) in pairs {
        packets.push((
            ts,
            common::arp_frame(false, client, (server.0, [0; 6]), None),
        ));
        packets.push((ts + 0.001, common::arp_frame(true, server, client, None)));
        ts += 0.01;
    }
    for tid in 1..=10 {
        for (client, server, port) in pairs {
            let (request, response) = if port == 502 {
                (common::read_request(tid), common::read_response(tid))
            } else {
                (
                    vec![3, 0, 0, 7, 2, 0xf0, 0x80],
                    vec![3, 0, 0, 7, 2, 0xf0, 0x80],
                )
            };
            let from = 49_000 + port;
            packets.push((
                ts,
                common::tcp_packet(client.1, server.1, client.0, server.0, from, port, &request),
            ));
            packets.push((
                ts + 0.004,
                common::tcp_packet(
                    server.1, client.1, server.0, client.0, port, from, &response,
                ),
            ));
            ts += 0.02;
        }
        ts += 1.0;
    }
    packets
}

/// Every open port in a session, as `address port/transport`, sorted. Each
/// address is listed once: a device that turned up twice would list its
/// ports twice.
fn open_ports(session: &Session) -> Vec<String> {
    let mut lines = Vec::new();
    for host in session.hosts().unwrap() {
        let Some(address) = host.ip_address.clone() else {
            continue;
        };
        let detail = session.host_detail(host.id).unwrap();
        assert_eq!(
            host.open_ports,
            detail.services.len() as i64,
            "{address}: the count the canvas marks is the ports the panel lists"
        );
        for service in detail.services {
            lines.push(format!("{address} {}/{}", service.port, service.transport));
        }
    }
    lines.sort();
    lines
}

#[test]
fn golden_station_nmap_xml() {
    let (session, imported) = open("station/station.xml");
    assert_eq!(imported.source.format, "nmap-xml");
    assert_eq!((imported.source.devices, imported.source.services), (7, 19));
    check("station-nmap-xml", &session);
}

#[test]
fn golden_station_nmap_normal() {
    let (session, imported) = open("station/station.nmap");
    assert_eq!(imported.source.format, "nmap-normal");
    check("station-nmap-normal", &session);
}

#[test]
fn golden_station_nmap_grepable() {
    let (session, imported) = open("station/station.gnmap");
    assert_eq!(imported.source.format, "nmap-grepable");
    check("station-nmap-grepable", &session);
}

#[test]
fn golden_station_nessus() {
    let (session, imported) = open("station/station.nessus");
    assert_eq!(imported.source.format, "nessus");
    assert_eq!(imported.source.devices, 4);
    check("station-nessus", &session);
}

#[test]
fn golden_station_nessus_csv() {
    let (session, imported) = open("station/station-nessus.csv");
    assert_eq!(imported.source.format, "nessus-csv");
    check("station-nessus-csv", &session);
}

/// Everything about the station at once, the capture included.
#[test]
fn golden_station_stitched() {
    let capture = pcap("station.pcap", &station_capture());
    let (session, _) = capture.open();
    for name in [
        "station/station.xml",
        "station/quick.nmap",
        "station/office.xml",
        "station/udp.nmap",
        "station/station.nessus",
    ] {
        add(&session, name);
    }
    check("station-stitched", &session);
}

/// The three files of one run say the same ports are open on the same
/// devices, whichever of them is the one that was kept.
#[test]
fn the_three_outputs_of_one_scan_agree_on_every_open_port() {
    let (xml, _) = open("station/station.xml");
    let expected = open_ports(&xml);
    assert_eq!(expected.len(), 19);
    for name in ["station/station.nmap", "station/station.gnmap"] {
        let (session, _) = open(name);
        assert_eq!(open_ports(&session), expected, "{name}");
    }
    // The XML and the normal output also carry what scripts printed, and
    // agree on which port each script was run against.
    let scripts = |session: &Session| -> Vec<String> {
        let mut lines = Vec::new();
        for host in session.hosts().unwrap() {
            let detail = session.host_detail(host.id).unwrap();
            let address = host.ip_address.unwrap();
            for script in &detail.scripts {
                lines.push(format!("{address} host {}", script.id));
            }
            for service in &detail.services {
                for script in &service.scripts {
                    lines.push(format!("{address} {} {}", service.port, script.id));
                }
            }
        }
        lines.sort();
        lines
    };
    let (normal, _) = open("station/station.nmap");
    let from_xml = scripts(&xml);
    assert_eq!(scripts(&normal), from_xml);
    assert!(from_xml.contains(&"192.168.20.10 102 s7-info".to_string()));
    assert!(from_xml.contains(&"192.168.20.20 host smb-os-discovery".to_string()));
    assert_eq!(from_xml.len(), 19, "{from_xml:#?}");
}

/// However the station's files are dropped, every open port ends up on the
/// device at its address, and no device turns up twice: a scan with MAC
/// addresses, one without, one over UDP, and a capture of the same devices.
#[test]
fn open_ports_land_on_the_right_device_in_any_order() {
    let files = [
        "station-any-order.pcap",
        "station/station.xml",
        "station/quick.nmap",
        "station/office.xml",
        "station/udp.nmap",
    ];
    let capture = pcap("station-any-order.pcap", &station_capture());
    let load = |order: &[usize]| -> Session {
        let mut session: Option<Session> = None;
        for index in order {
            let name = files[*index];
            let is_capture = name == "station-any-order.pcap";
            if let Some(session) = &session {
                if is_capture {
                    capture.add_to(session);
                } else {
                    add(session, name);
                }
            } else if is_capture {
                session = Some(capture.open().0);
            } else {
                session = Some(open(name).0);
            }
        }
        session.unwrap()
    };
    let first = load(&[0, 1, 2, 3, 4]);
    let expected = open_ports(&first);
    // The UDP scan and the scan from the office each know a port the
    // others do not.
    assert_eq!(expected.len(), 24, "{expected:#?}");
    assert!(expected.contains(&"192.168.20.10 161/udp".to_string()));
    assert!(expected.contains(&"192.168.20.30 9090/tcp".to_string()));
    let devices = |session: &Session| -> Vec<String> {
        let mut addresses: Vec<String> = session
            .hosts()
            .unwrap()
            .into_iter()
            .filter_map(|host| host.ip_address)
            .collect();
        addresses.sort();
        addresses
    };
    let expected_devices = devices(&first);
    assert_eq!(expected_devices.len(), 8, "{expected_devices:?}");
    for order in [
        [4, 3, 2, 1, 0],
        [1, 0, 2, 3, 4],
        [3, 0, 1, 4, 2],
        [2, 4, 0, 3, 1],
        [3, 4, 2, 0, 1],
    ] {
        let session = load(&order);
        assert_eq!(open_ports(&session), expected, "{order:?}");
        assert_eq!(devices(&session), expected_devices, "{order:?}");
        // Listening is still not talking: only the capture's conversations.
        assert_eq!(session.connections().unwrap().len(), 6, "{order:?}");
    }
}

/// A port says everything the scans know about it, and who said so.
#[test]
fn a_port_says_what_every_scan_knows_of_it() {
    let (session, _) = open("station/quick.nmap");
    add(&session, "station/station.xml");
    add(&session, "station/office.xml");
    let hosts = session.hosts().unwrap();
    let plc = host_at(&hosts, "192.168.20.10");
    assert_eq!(plc.open_ports, 3);
    let detail = session.host_detail(plc.id).unwrap();
    let s7 = detail.services.iter().find(|s| s.port == 102).unwrap();
    assert_eq!(s7.transport, "tcp");
    assert_eq!(s7.name.as_deref(), Some("iso-tsap"));
    assert_eq!(s7.app_protocol.as_deref(), Some("s7comm"));
    assert_eq!(s7.product.as_deref(), Some("Siemens S7 PLC"));
    assert!(s7.confidence >= 0.5, "probed, not looked up");
    assert_eq!(s7.tools, ["nmap"]);
    assert_eq!(s7.sources, ["station.xml", "office.xml"]);
    assert_eq!(s7.scripts.len(), 1);
    assert_eq!(s7.scripts[0].id, "s7-info");
    assert!(s7.scripts[0]
        .output
        .contains("Module Type: CPU 1214C DC/DC/DC"));
    assert_eq!(s7.scripts[0].sources, ["station.xml"]);
    // The quick scan only looked the number up; the probing scan agrees
    // the port is open and has nothing better to call it.
    let tls = detail.services.iter().find(|s| s.port == 443).unwrap();
    assert_eq!(tls.name.as_deref(), Some("https"));
    assert!(tls.confidence < 0.5, "named by its port number");
    assert_eq!(tls.sources, ["quick.nmap", "station.xml"]);
    // What the scan worked out about the device as a whole.
    let said = |kind: &str| -> Vec<&str> {
        detail
            .evidence
            .iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.value.as_str())
            .collect()
    };
    assert_eq!(said("os-guess"), ["Siemens SIMATIC S7-1200 PLC"]);
    assert_eq!(said("distance"), ["1 hop"]);
    let firewall = session
        .host_detail(host_at(&hosts, "192.168.20.1").id)
        .unwrap();
    let guesses: Vec<(&str, i64)> = firewall
        .evidence
        .iter()
        .filter(|e| e.kind == "os-guess")
        .map(|e| (e.value.as_str(), (e.confidence * 100.0).round() as i64))
        .collect();
    assert_eq!(
        guesses,
        [
            ("FreeBSD 13.0-RELEASE", 93),
            ("FreeBSD 12.2-RELEASE", 90),
            ("OpenBSD 6.8", 87),
        ]
    );
    assert!(firewall
        .evidence
        .iter()
        .any(|e| e.kind == "uptime" && e.value.starts_with("42.000 days")));
    // The host scripts of the workstation.
    let hmi = session
        .host_detail(host_at(&hosts, "192.168.20.20").id)
        .unwrap();
    let ids: Vec<&str> = hmi.scripts.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "smb-os-discovery",
            "nbstat",
            "smb2-security-mode",
            "clock-skew"
        ]
    );
}

// ── What a vulnerability scan found ─────────────────────────────────────────

/// The plugin ids and severities of a device's findings, as its panel
/// lists them.
fn finding_lines(session: &Session, address: &str) -> Vec<(i64, u8, Vec<String>)> {
    let hosts = session.hosts().unwrap();
    session
        .host_detail(host_at(&hosts, address).id)
        .unwrap()
        .findings
        .into_iter()
        .map(|f| (f.plugin_id, f.severity, f.sources))
        .collect()
}

fn scan_findings(session: &Session) -> Vec<String> {
    session
        .findings()
        .unwrap()
        .into_iter()
        .filter(|f| f.kind.starts_with("vuln-"))
        .map(|f| f.title)
        .collect()
}

#[test]
fn a_report_puts_its_findings_on_its_devices() {
    let (session, _) = open("station/station.nessus");
    let hosts = session.hosts().unwrap();
    let plc = host_at(&hosts, "192.168.20.10");
    assert_eq!(
        (plc.open_ports, plc.findings_critical, plc.findings_high),
        (3, 1, 1)
    );
    let detail = session.host_detail(plc.id).unwrap();
    // Most severe first.
    let listed: Vec<(i64, u8)> = detail
        .findings
        .iter()
        .map(|f| (f.plugin_id, f.severity))
        .collect();
    assert_eq!(
        listed,
        [
            (990_001, 4),
            (990_002, 3),
            (990_040, 2),
            (11_219, 0),
            (11_219, 0),
            (19_506, 0),
            (11_936, 0),
        ]
    );
    let rce = &detail.findings[0];
    assert_eq!(
        rce.name,
        "Example Controller Firmware Remote Code Execution"
    );
    assert_eq!((rce.port, rce.protocol.as_str()), (102, "tcp"));
    assert_eq!(rce.service.as_deref(), Some("iso-tsap"));
    assert_eq!(rce.cvss, Some(9.8), "version 3 of the score");
    assert!(rce.exploit);
    assert_eq!(rce.cves, ["CVE-2000-10001", "CVE-2000-10002"]);
    assert_eq!(rce.sources, ["station.nessus"]);

    // The texts are fetched for one finding at a time.
    let full = session.finding_detail(rce.id).unwrap();
    assert_eq!(full.host_id, plc.id);
    assert_eq!(full.source, "station.nessus");
    assert_eq!(full.tool, "nessus");
    assert!(full
        .plugin
        .description
        .unwrap()
        .contains("control port & a second"));
    assert_eq!(
        full.plugin.solution.as_deref(),
        Some("Update the controller's firmware to version 4.5 or later.")
    );
    assert_eq!(full.plugin.exploit_frameworks, ["CANVAS", "Metasploit"]);
    assert_eq!(full.plugin.known_exploited.as_deref(), Some("2026/03/01"));
    assert!(full.output.unwrap().contains("Installed version : 4.2.3"));
    // A finding that is not there says so in words.
    let gone = session.finding_detail(9_999).unwrap_err();
    assert!(
        gone.to_string().contains("no longer in the project"),
        "{gone}"
    );
}

/// A scan that logged in to a device ran an audit on it. The audit's checks
/// are a kind of their own and do not mark the device; and the Findings tab
/// sums up what the scan found in a few lines.
#[test]
fn a_report_keeps_its_audit_apart_and_is_summed_up_in_a_few_findings() {
    let (session, _) = open("station/station.nessus");
    let hosts = session.hosts().unwrap();
    let plc = host_at(&hosts, "192.168.20.10");
    let hmi = host_at(&hosts, "192.168.20.20");
    assert_eq!((hmi.findings_critical, hmi.findings_high), (2, 1));
    let hmi_detail = session.host_detail(hmi.id).unwrap();
    let checks: Vec<(&str, Option<&str>)> = hmi_detail
        .findings
        .iter()
        .filter(|f| f.kind == "compliance")
        .map(|f| (f.name.as_str(), f.result.as_deref()))
        .collect();
    assert_eq!(checks.len(), 3);
    assert!(checks.contains(&(
        "1.1.4 Ensure 'Minimum password length' is set to '14 or more character(s)'",
        Some("FAILED")
    )));
    let failed = hmi_detail
        .findings
        .iter()
        .find(|f| f.result.as_deref() == Some("FAILED"))
        .unwrap();
    let check = session.finding_detail(failed.id).unwrap();
    assert_eq!(check.actual_value.as_deref(), Some("0"));
    assert_eq!(
        check.plugin.policy_value.as_deref(),
        Some("[14..4294967295]")
    );
    let said = |kind: &str| -> Vec<&str> {
        hmi_detail
            .evidence
            .iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.value.as_str())
            .collect()
    };
    assert_eq!(said("credentialed-scan"), ["true"]);
    assert_eq!(said("local-checks"), ["smb"]);
    assert_eq!(said("bios-uuid"), ["4C4C4544-0043-3610-8052-B4C04F4D5932"]);

    // The Findings tab sums it up in a few lines, never one per plugin.
    assert_eq!(
        scan_findings(&session),
        [
            "Critical vulnerabilities on 2 devices",
            "Exploit available for 3 findings",
            "High-severity vulnerabilities on 4 devices",
            "Unsupported software on 1 device",
        ]
    );
    let critical = session
        .findings()
        .unwrap()
        .into_iter()
        .find(|f| f.kind == "vuln-critical")
        .unwrap();
    assert_eq!(critical.severity, "high");
    assert_eq!(critical.host_ids, [plc.id, hmi.id]);
    // A scan found things on devices; it saw nobody talk.
    assert!(session.connections().unwrap().is_empty());
}

/// A report and its CSV export are one scan, whichever is dropped first:
/// the report is the one kept, and its findings with it.
#[test]
fn a_report_and_its_csv_are_one_scan_in_either_order() {
    let (alone, _) = open("station/station.nessus");
    let expected = serde_json::to_string_pretty(&summarize(&alone)).unwrap();

    let (session, _) = open("station/station.nessus");
    let csv = add(&session, "station/station-nessus.csv");
    assert_eq!(csv.source.duplicate_of.as_deref(), Some("station.nessus"));
    assert_eq!(
        serde_json::to_string_pretty(&summarize(&session)).unwrap(),
        expected
    );

    let (session, _) = open("station/station-nessus.csv");
    assert_eq!(finding_lines(&session, "192.168.20.10").len(), 7);
    let report = add(&session, "station/station.nessus");
    assert_eq!(
        report.source.replaced.as_deref(),
        Some("station-nessus.csv")
    );
    assert_eq!(session.sources().unwrap().len(), 1);
    assert_eq!(
        serde_json::to_string_pretty(&summarize(&session)).unwrap(),
        expected
    );
}

/// The export on its own carries the same findings, as far as its columns
/// go.
#[test]
fn a_csv_alone_carries_the_findings() {
    let (report, _) = open("station/station.nessus");
    let (csv, _) = open("station/station-nessus.csv");
    for address in ["192.168.20.10", "192.168.20.30", "192.168.20.40"] {
        let ids = |session: &Session| -> Vec<(i64, u8)> {
            let mut lines: Vec<(i64, u8)> = finding_lines(session, address)
                .into_iter()
                .map(|(plugin, severity, _)| (plugin, severity))
                .collect();
            lines.sort_unstable();
            lines
        };
        assert_eq!(ids(&csv), ids(&report), "{address}");
    }
    let hosts = csv.hosts().unwrap();
    let plc = host_at(&hosts, "192.168.20.10");
    assert_eq!((plc.findings_critical, plc.findings_high), (1, 1));
    let detail = csv.host_detail(plc.id).unwrap();
    // The two rows the export has for the two CVEs are one finding.
    assert_eq!(
        detail.findings[0].cves,
        ["CVE-2000-10001", "CVE-2000-10002"]
    );
    let full = csv.finding_detail(detail.findings[0].id).unwrap();
    assert_eq!(full.plugin.see_also.len(), 2);
    assert!(full.output.unwrap().contains("Fixed version     : 4.5"));
    assert_eq!(
        scan_findings(&csv),
        [
            "Critical vulnerabilities on 2 devices",
            "High-severity vulnerabilities on 4 devices",
        ]
    );
}

/// An export that cannot be told to be the same scan (it lacks the plugin
/// that says when the scan began) is a file of its own. What both files
/// report is then listed once, with both named, and counted once.
#[test]
fn a_finding_two_files_report_is_listed_and_counted_once() {
    let text = std::fs::read_to_string(fixture("station/station-nessus.csv")).unwrap();
    let mut undated = String::new();
    for line in text.lines() {
        if !line.starts_with("Scan Start Date") {
            undated.push_str(line);
            undated.push('\n');
        }
    }
    let export = TempFile::new("export.csv", undated.as_bytes());
    let (session, _) = open("station/station.nessus");
    let before = scan_findings(&session);
    let added = export.add_to(&session);
    assert_eq!(added.source.duplicate_of, None);
    assert_eq!(session.sources().unwrap().len(), 2);

    let hosts = session.hosts().unwrap();
    let plc = host_at(&hosts, "192.168.20.10");
    assert_eq!((plc.findings_critical, plc.findings_high), (1, 1));
    let lines = finding_lines(&session, "192.168.20.10");
    assert_eq!(lines.len(), 7, "{lines:?}");
    assert_eq!(
        lines[0],
        (
            990_001,
            4,
            vec!["station.nessus".to_string(), "export.csv".to_string()]
        )
    );
    // The report scanned at a known time and the export says nothing of
    // when: the report speaks for the finding.
    let detail = session.host_detail(plc.id).unwrap();
    assert_eq!(
        session
            .finding_detail(detail.findings[0].id)
            .unwrap()
            .source,
        "station.nessus"
    );
    assert_eq!(scan_findings(&session), before);
}

/// Hiding a file takes what only it found out of the picture: the marks on
/// the canvas and the findings that sum scans up. The project still holds
/// it, and says which findings are from hidden files. Taking the file out
/// takes its findings out for good, and nothing else.
#[test]
fn hiding_or_removing_a_file_hides_or_removes_exactly_its_findings() {
    use purdungeon_core::types::Display;

    let (only_nmap, _) = open("station/station.xml");
    let without = serde_json::to_string_pretty(&summarize(&only_nmap)).unwrap();

    let (session, _) = open("station/station.xml");
    add(&session, "station/station.nessus");
    let id = |label: &str| -> i64 {
        let sources = session.sources().unwrap();
        sources.iter().find(|s| s.label == label).unwrap().id
    };
    let marks = |session: &Session| {
        let hosts = session.hosts().unwrap();
        let plc = host_at(&hosts, "192.168.20.10");
        (
            plc.open_ports,
            plc.open_ports_display == Display::Dimmed,
            plc.findings_critical,
            plc.findings_high,
            plc.findings_display == Display::Dimmed,
        )
    };
    assert_eq!(marks(&session), (3, false, 1, 1, false));
    assert_eq!(scan_findings(&session).len(), 4);

    session
        .set_source_display(id("station.nessus"), Display::Hidden)
        .unwrap();
    // The ports are nmap's too, so they still count; the findings do not.
    assert_eq!(marks(&session), (3, false, 0, 0, false));
    assert_eq!(scan_findings(&session), Vec::<String>::new());
    let hosts = session.hosts().unwrap();
    let detail = session
        .host_detail(host_at(&hosts, "192.168.20.10").id)
        .unwrap();
    assert_eq!(detail.findings.len(), 7, "the project still holds them");
    assert!(detail.findings.iter().all(|f| f.display == Display::Hidden));
    // A device only the hidden file marks keeps what the shown file says.
    assert!(detail
        .services
        .iter()
        .all(|s| s.sources.contains(&"station.xml".to_string())));

    session
        .set_source_display(id("station.nessus"), Display::Dimmed)
        .unwrap();
    assert_eq!(marks(&session), (3, false, 1, 1, true));
    assert_eq!(scan_findings(&session).len(), 4);
    // With the scan that found the ports hidden as well, the ports that
    // are left are the greyed report's.
    session
        .set_source_display(id("station.xml"), Display::Hidden)
        .unwrap();
    assert_eq!(marks(&session), (3, true, 1, 1, true));
    session
        .set_source_display(id("station.xml"), Display::Shown)
        .unwrap();
    session
        .set_source_display(id("station.nessus"), Display::Shown)
        .unwrap();
    assert_eq!(marks(&session), (3, false, 1, 1, false));

    session
        .remove_source(id("station.nessus"), &|_| {})
        .unwrap();
    assert_eq!(
        serde_json::to_string_pretty(&summarize(&session)).unwrap(),
        without
    );
    assert_eq!(scan_findings(&session), Vec::<String>::new());
}

/// Findings stay with their device when it turns out to be one device with
/// another: while its own file is read, and when a later file says so.
#[test]
fn findings_follow_a_device_that_is_joined_with_another() {
    let item = |plugin: u32, port: u16| {
        format!(
            "<ReportItem port=\"{port}\" svc_name=\"www\" protocol=\"tcp\" severity=\"4\" \
             pluginID=\"{plugin}\" pluginName=\"Example Finding {plugin}\" \
             pluginFamily=\"General\"><plugin_output>seen</plugin_output></ReportItem>\n"
        )
    };
    let report = |hosts: &str| {
        format!(
            "<?xml version=\"1.0\" ?>\n<NessusClientData_v2>\n<Report name=\"Joined\">\n{hosts}\
             </Report>\n</NessusClientData_v2>\n"
        )
    };
    // Two addresses the session knows as two devices: the second with its
    // MAC, the first without one.
    let scan = TempFile::new(
        "two.xml",
        nmap_xml(
            "nmap 192.168.30.0/24",
            SCAN_TS,
            &[
                ("192.168.30.5", None, ""),
                ("192.168.30.6", Some("00:1B:1B:30:30:06"), ""),
            ],
        )
        .as_bytes(),
    );
    let (session, _) = scan.open();
    assert_eq!(session.hosts().unwrap().len(), 2);
    // The report finds something at the second address, then says the
    // first address is the same interface: the device its first record was
    // placed on is joined into the other while the file is read.
    let hosts = format!(
        "<ReportHost name=\"192.168.30.6\"><HostProperties>\
         <tag name=\"host-ip\">192.168.30.6</tag>\
         <tag name=\"HOST_START_TIMESTAMP\">{start}</tag>\
         <tag name=\"HOST_END_TIMESTAMP\">{end}</tag></HostProperties>\n{}</ReportHost>\n\
         <ReportHost name=\"192.168.30.5\"><HostProperties>\
         <tag name=\"host-ip\">192.168.30.5</tag>\
         <tag name=\"mac-address\">00:1B:1B:30:30:06</tag></HostProperties>\n{}</ReportHost>\n",
        item(990_101, 80),
        item(990_102, 443),
        start = SCAN_TS + 100,
        end = SCAN_TS + 200,
    );
    let joined = TempFile::new("joined.nessus", report(&hosts).as_bytes());
    joined.add_to(&session);
    let devices = session.hosts().unwrap();
    assert_eq!(devices.len(), 1, "one interface, one device");
    let device = &devices[0];
    assert_eq!(device.findings_critical, 2);
    let detail = session.host_detail(device.id).unwrap();
    let plugins: Vec<i64> = detail.findings.iter().map(|f| f.plugin_id).collect();
    assert_eq!(plugins, [990_101, 990_102]);
    for finding in &detail.findings {
        assert_eq!(
            session.finding_detail(finding.id).unwrap().host_id,
            device.id
        );
    }

    // A later file joining two devices that each have findings already.
    let (session, _) = scan.open();
    let one = |address: &str, items: &str| {
        format!(
            "<ReportHost name=\"{address}\"><HostProperties>\
             <tag name=\"host-ip\">{address}</tag></HostProperties>\n{items}</ReportHost>\n"
        )
    };
    let apart = one("192.168.30.5", &item(990_101, 80)) + &one("192.168.30.6", &item(990_102, 443));
    TempFile::new("apart.nessus", report(&apart).as_bytes()).add_to(&session);
    let devices = session.hosts().unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().all(|device| device.findings_critical == 1));
    let moved = TempFile::new(
        "moved.xml",
        nmap_xml(
            "nmap 192.168.30.5",
            SCAN_TS + 1000,
            &[("192.168.30.5", Some("00:1B:1B:30:30:06"), "")],
        )
        .as_bytes(),
    );
    moved.add_to(&session);
    let devices = session.hosts().unwrap();
    assert_eq!(devices.len(), 1, "the scan saw the one interface at both");
    assert_eq!(devices[0].findings_critical, 2);
    let detail = session.host_detail(devices[0].id).unwrap();
    let plugins: Vec<i64> = detail.findings.iter().map(|f| f.plugin_id).collect();
    assert_eq!(plugins, [990_101, 990_102]);
}

/// A host the report names without an address, that nothing else knows
/// either, cannot be placed. Its findings go with it: none is left filed
/// under a record of the file, and no plugin is kept that nothing points
/// at.
#[test]
fn findings_of_a_host_that_cannot_be_placed_are_not_kept() {
    let report = "<?xml version=\"1.0\" ?>\n<NessusClientData_v2>\n<Report name=\"Named\">\n\
        <ReportHost name=\"nowhere.station.example\"><HostProperties></HostProperties>\n\
        <ReportItem port=\"80\" svc_name=\"www\" protocol=\"tcp\" severity=\"4\" \
        pluginID=\"990201\" pluginName=\"Only On The Unplaced Host\" pluginFamily=\"General\"/>\n\
        </ReportHost>\n\
        <ReportHost name=\"192.168.30.9\"><HostProperties>\
        <tag name=\"host-ip\">192.168.30.9</tag></HostProperties>\n\
        <ReportItem port=\"22\" svc_name=\"ssh\" protocol=\"tcp\" severity=\"1\" \
        pluginID=\"990202\" pluginName=\"On The Placed Host\" pluginFamily=\"General\"/>\n\
        </ReportHost>\n</Report>\n</NessusClientData_v2>\n";
    let file = TempFile::new("named.nessus", report.as_bytes());
    let (session, imported) = file.open();
    assert_eq!(imported.source.devices, 1);
    assert_eq!(imported.source.skipped.empty, 1);
    let project = std::env::temp_dir().join(format!(
        "purdungeon-sources-{}-named.purdungeon",
        std::process::id()
    ));
    session.save_to(&project).unwrap();
    let saved = rusqlite::Connection::open(&project).unwrap();
    let rows = |sql: &str| -> Vec<String> {
        saved
            .prepare(sql)
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(
        rows("SELECT name FROM scan_plugins"),
        ["On The Placed Host"]
    );
    assert_eq!(
        rows("SELECT CAST(host_id AS TEXT) FROM scan_findings WHERE host_id <= 0"),
        Vec::<String>::new()
    );
    assert_eq!(
        rows("SELECT CAST(COUNT(*) AS TEXT) FROM scan_findings"),
        ["1"]
    );
    drop(saved);
    let _ = std::fs::remove_file(&project);
}
