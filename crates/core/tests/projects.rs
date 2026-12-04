//! Projects: a session kept as one file, opened again as it was, with files
//! that can be taken out and put in order, and devices grouped by network.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;

use common::{
    arp_frame, lldp_frame, read_request, read_response, tcp_packet, write_pcap, BASE_TS, HMI_IP,
    HMI_MAC, PLC_A_IP, PLC_B_IP, PLC_MAC, SCADA_IP, SCADA_MAC, SWITCH_MAC,
};
use purdungeon_core::formats;
use purdungeon_core::types::{DeclaredNetwork, Settings, ViewMode};
use purdungeon_core::{project, Session};
use serde_json::{json, Value};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plant")
        .join(name)
}

/// A folder of this test's own, removed when the test is done.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("purdungeon-projects-{}", uuid()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Unique enough for a folder name without a dependency: the process, a
/// counter and the clock.
fn uuid() -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!(
        "{}-{}-{nanos}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn open(path: &Path) -> Session {
    let progress = AtomicU64::new(0);
    Session::open(path, &progress, &|_| {})
        .unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
        .0
}

fn add(session: &Session, path: &Path) {
    let progress = AtomicU64::new(0);
    session
        .add(path, &progress, &|_| {})
        .unwrap_or_else(|e| panic!("add {}: {e}", path.display()));
}

/// The plant as its capture, its scan, its ARP table and its inventory
/// describe it.
fn plant() -> Session {
    let session = open(&fixture("plant.pcap"));
    add(&session, &fixture("plant.xml"));
    add(&session, &fixture("arp-a-windows.txt"));
    add(&session, &fixture("inventory.csv"));
    session
}

/// Everything the app asks a session for, as one value, so "the same as
/// before" is one comparison.
fn state(session: &Session) -> Value {
    let hosts = session.hosts().unwrap();
    let details: Vec<Value> = hosts
        .iter()
        .map(|host| json!(session.host_detail(host.id).unwrap()))
        .collect();
    json!({
        "hosts": hosts,
        "details": details,
        "connections": session.connections().unwrap(),
        "time_range": session.time_range().unwrap(),
        "histogram": session.traffic_histogram(40).unwrap(),
        "findings": session.findings().unwrap(),
        "questions": session.questions().unwrap(),
        "routes": session.route_links().unwrap(),
        "sources": session.sources().unwrap(),
        "networks": session.networks().unwrap(),
        "settings": session.settings().unwrap(),
        "summary": session.summary().unwrap(),
        "positions": {
            "network": session.node_positions(ViewMode::Network).unwrap(),
            "purdue": session.node_positions(ViewMode::Purdue).unwrap(),
        },
    })
}

/// [`state`] without what differs between two sessions that hold the same
/// network: when each file was added.
fn network_state(session: &Session) -> Value {
    let mut value = state(session);
    for source in value["sources"].as_array_mut().unwrap() {
        source.as_object_mut().unwrap().remove("added");
    }
    value
}

fn sorted(mut values: Vec<Value>) -> Vec<Value> {
    values.sort_by_key(Value::to_string);
    values
}

/// The network without the row ids, for two sessions that reached the same
/// network by different roads: devices by address, conversations by their
/// ends.
fn shape(session: &Session) -> Value {
    let hosts = session.hosts().unwrap();
    let name = |id: i64| {
        hosts
            .iter()
            .find(|h| h.id == id)
            .map(|h| {
                h.ip_address
                    .clone()
                    .unwrap_or_else(|| h.mac_address.clone())
            })
            .unwrap()
    };
    let devices = hosts.iter().map(|h| {
        json!({
            "at": name(h.id), "mac": h.mac_address, "hostname": h.hostname, "role": h.role,
            "level": h.purdue_level, "protocols": h.protocols, "links": h.link_protocols,
            "first": h.first_seen, "last": h.last_seen, "observed": h.observed,
            "network": h.network,
        })
    });
    let conversations = session.connections().unwrap().into_iter().map(|c| {
        json!({
            "from": name(c.src_host_id), "to": name(c.dst_host_id),
            "ports": [c.src_port, c.dst_port], "protocol": c.protocol, "app": c.app_protocol,
            "packets": c.packet_count, "bytes": c.byte_count,
            "first": c.first_seen, "last": c.last_seen,
        })
    });
    let findings = session
        .findings()
        .unwrap()
        .into_iter()
        .map(|f| json!({ "kind": f.kind, "title": f.title, "detail": f.detail }));
    json!({
        "devices": sorted(devices.collect()),
        "conversations": sorted(conversations.collect()),
        "findings": sorted(findings.collect()),
        "time_range": session.time_range().unwrap(),
        "histogram": session.traffic_histogram(40).unwrap(),
    })
}

fn source_labels(session: &Session) -> Vec<String> {
    session
        .sources()
        .unwrap()
        .into_iter()
        .map(|s| s.label)
        .collect()
}

fn source_id(session: &Session, label: &str) -> i64 {
    session
        .sources()
        .unwrap()
        .into_iter()
        .find(|s| s.label == label)
        .unwrap_or_else(|| panic!("no file named {label}"))
        .id
}

fn declared(cidr: &str, name: &str) -> DeclaredNetwork {
    DeclaredNetwork {
        cidr: cidr.into(),
        name: name.into(),
    }
}

// ── Save and open ───────────────────────────────────────────────────────────

/// What the user did to a project is all in its file: the files, the
/// network, their answers and overrides, where they put things, and the
/// settings. Opened from another folder, with none of the original files
/// in reach, it is the same project.
#[test]
fn a_project_opens_again_as_it_was() {
    let dir = TempDir::new();
    let session = plant();
    let hosts = session.hosts().unwrap();
    session
        .set_settings(Settings {
            name: "Plant north".into(),
            notes: "Walkdown 12 March. Scan run from the engineering laptop.".into(),
            view: ViewMode::Purdue,
            show_routes: false,
            networks: vec![declared("192.168.10.0/24", "Control network")],
        })
        .unwrap();
    session
        .save_node_position(hosts[0].id, ViewMode::Network, 120.0, -40.5)
        .unwrap();
    session
        .save_node_position(hosts[0].id, ViewMode::Purdue, -300.0, 88.0)
        .unwrap();
    session
        .set_role_override(hosts[1].id, Some("historian"))
        .unwrap();
    session.set_level_override(hosts[1].id, Some(3)).unwrap();
    let before = state(&session);

    let saved = dir.path("plant north.purdungeon");
    session.save_to(&saved).unwrap();
    // Saving changes nothing about the session it saves.
    assert_eq!(state(&session), before);
    drop(session);

    // Sent to someone: another folder, another name.
    let received = dir.path("received.purdungeon");
    std::fs::copy(&saved, &received).unwrap();
    let reopened = Session::open_project(&received).unwrap();
    assert_eq!(state(&reopened), before);

    // What a list of recent projects shows, read without opening it.
    let peek = project::peek(&received).unwrap();
    assert_eq!(peek.name, "Plant north");
    assert_eq!(peek.summary, reopened.summary().unwrap());
    assert_eq!(peek.first_file.as_deref(), Some("plant.pcap"));

    let settings = reopened.settings().unwrap();
    assert_eq!(settings.name, "Plant north");
    assert_eq!(settings.view, ViewMode::Purdue);
    assert!(!settings.show_routes);
    assert_eq!(
        reopened.node_positions(ViewMode::Network).unwrap(),
        [(hosts[0].id, 120.0, -40.5)]
    );
    assert_eq!(
        reopened.node_positions(ViewMode::Purdue).unwrap(),
        [(hosts[0].id, -300.0, 88.0)]
    );
}

/// A reopened project is a session like any other: files can be added and
/// taken out, and saving again replaces the file in one step.
#[test]
fn a_reopened_project_keeps_working() {
    let dir = TempDir::new();
    let saved = dir.path("plant.purdungeon");
    plant().save_to(&saved).unwrap();

    let session = Session::open_project(&saved).unwrap();
    let devices = session.summary().unwrap().devices;
    add(&session, &fixture("plant.nessus"));
    assert_eq!(session.summary().unwrap().files, 5);
    assert!(session.summary().unwrap().devices >= devices);
    session.save_to(&saved).unwrap();
    let after = state(&session);
    drop(session);

    assert_eq!(state(&Session::open_project(&saved).unwrap()), after);
    // Nothing but the project is left in its folder: no journal, no
    // half-written copy.
    let beside: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(beside, ["plant.purdungeon"]);
}

/// The project file is only ever replaced, never worked on: opening one and
/// changing the session leaves the file as it was until the next save.
#[test]
fn the_file_on_disk_changes_only_on_save() {
    let dir = TempDir::new();
    let saved = dir.path("plant.purdungeon");
    plant().save_to(&saved).unwrap();
    let on_disk = std::fs::read(&saved).unwrap();

    let session = Session::open_project(&saved).unwrap();
    session
        .remove_source(source_id(&session, "plant.xml"), &|_| {})
        .unwrap();
    assert_eq!(std::fs::read(&saved).unwrap(), on_disk);
}

/// A project on a read-only share opens and can be worked on; only saving
/// back there would fail.
#[test]
fn a_read_only_project_opens() {
    let dir = TempDir::new();
    let saved = dir.path("plant.purdungeon");
    plant().save_to(&saved).unwrap();
    let mut permissions = std::fs::metadata(&saved).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&saved, permissions.clone()).unwrap();

    let session = Session::open_project(&saved).unwrap();
    add(&session, &fixture("plant.nessus"));
    assert_eq!(session.summary().unwrap().files, 5);

    // Let the folder be removed again on Windows.
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&saved, permissions).unwrap();
}

#[test]
fn a_file_that_is_not_a_project_says_so() {
    let dir = TempDir::new();
    let Err(error) = Session::open_project(&fixture("plant.pcap")) else {
        panic!("a capture opened as a project");
    };
    assert_eq!(error.to_string(), "This file is not a purdungeon project.");

    // The right header on a file cut short in transit.
    let saved = dir.path("plant.purdungeon");
    plant().save_to(&saved).unwrap();
    let whole = std::fs::read(&saved).unwrap();
    for kept in [2000, whole.len() - 1] {
        let cut = dir.file("cut.purdungeon", &whole[..kept]);
        let Err(error) = Session::open_project(&cut) else {
            panic!("a project cut to {kept} bytes opened");
        };
        assert!(error.to_string().contains("damaged"), "{error}");
    }
}

/// A project named outright is recognised by its content, whatever it is
/// called, and comes first: it is opened before anything is added to it.
/// One that merely sits in a dropped folder is not opened.
#[test]
fn a_project_is_recognised_among_dropped_files() {
    let dir = TempDir::new();
    let saved = dir.path("renamed.db");
    plant().save_to(&saved).unwrap();

    let inputs = formats::inspect(&[fixture("plant.xml"), saved.clone()]);
    let kinds: Vec<_> = inputs.files.iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [Some("project"), Some("scan")]);
    assert_eq!(inputs.files[0].format_label, Some(project::LABEL));
    assert_eq!(inputs.files[0].problem, None);

    let folder = formats::inspect(std::slice::from_ref(&dir.0));
    assert!(folder.files.is_empty());
    assert_eq!(folder.ignored, 1);

    // Adding one to a session is refused in words, not as "a binary file".
    let session = plant();
    let progress = AtomicU64::new(0);
    let error = session.add(&saved, &progress, &|_| {}).unwrap_err();
    assert!(
        error.to_string().contains("This is a purdungeon project"),
        "{error}"
    );
}

// ── Taking files out ────────────────────────────────────────────────────────

/// Two captures of the same network. Both see the SCADA server poll PLC A;
/// only the second sees PLC B, the HMI's ARP and the switch's LLDP.
fn overlapping_captures(dir: &TempDir) -> (PathBuf, PathBuf) {
    let poll = |tid: u16, to: [u8; 4]| {
        tcp_packet(
            SCADA_MAC,
            PLC_MAC,
            SCADA_IP,
            to,
            50_000,
            502,
            &read_request(tid),
        )
    };
    let reply = |tid: u16, from: [u8; 4]| {
        tcp_packet(
            PLC_MAC,
            SCADA_MAC,
            from,
            SCADA_IP,
            502,
            50_000,
            &read_response(tid),
        )
    };
    let first = dir.file(
        "monday.pcap",
        &write_pcap(&[
            (
                BASE_TS,
                arp_frame(false, (SCADA_IP, SCADA_MAC), (PLC_A_IP, [0; 6]), None),
            ),
            (BASE_TS + 1.0, poll(1, PLC_A_IP)),
            (BASE_TS + 1.1, reply(1, PLC_A_IP)),
            (BASE_TS + 2.0, poll(2, PLC_A_IP)),
        ]),
    );
    let second = dir.file(
        "tuesday.pcap",
        &write_pcap(&[
            (BASE_TS + 100.0, poll(3, PLC_A_IP)),
            (BASE_TS + 100.1, reply(3, PLC_A_IP)),
            (BASE_TS + 101.0, poll(4, PLC_B_IP)),
            (
                BASE_TS + 102.0,
                arp_frame(false, (HMI_IP, HMI_MAC), (PLC_A_IP, [0; 6]), None),
            ),
            (BASE_TS + 103.0, lldp_frame(SWITCH_MAC)),
        ]),
    );
    (first, second)
}

/// Taking the capture added last out again leaves the session exactly as
/// it was before it came, down to the row ids: its packets, the
/// conversations and devices only it saw, and its share of the ones both
/// saw.
#[test]
fn removing_a_capture_takes_out_exactly_what_it_added() {
    let dir = TempDir::new();
    let (monday, tuesday) = overlapping_captures(&dir);

    let alone = open(&monday);
    let both = open(&monday);
    add(&both, &tuesday);
    assert_ne!(network_state(&both), network_state(&alone));
    // The conversation both saw counts both captures' packets.
    let shared = |session: &Session| {
        session
            .connections()
            .unwrap()
            .into_iter()
            .find(|c| c.dst_port == 502 && c.packet_count > 1)
            .unwrap()
            .packet_count
    };
    assert_eq!(shared(&both), 3);

    both.remove_source(source_id(&both, "tuesday.pcap"), &|_| {})
        .unwrap();
    assert_eq!(network_state(&both), network_state(&alone));
}

/// Taking the first capture out leaves what the second saw, as if it had
/// been opened alone: the shared conversation starts when the second
/// capture first saw it.
#[test]
fn removing_the_first_capture_leaves_what_the_others_saw() {
    let dir = TempDir::new();
    let (monday, tuesday) = overlapping_captures(&dir);

    let alone = open(&tuesday);
    let both = open(&monday);
    add(&both, &tuesday);
    both.remove_source(source_id(&both, "monday.pcap"), &|_| {})
        .unwrap();
    assert_eq!(shape(&both), shape(&alone));
    assert_eq!(source_labels(&both), ["tuesday.pcap"]);
}

/// A scan goes the same way, and the capture's traffic is untouched.
#[test]
fn removing_a_scan_leaves_the_capture_as_it_was() {
    let alone = open(&fixture("plant.pcap"));
    let both = open(&fixture("plant.pcap"));
    add(&both, &fixture("plant.xml"));
    assert_ne!(shape(&both), shape(&alone));
    both.remove_source(source_id(&both, "plant.xml"), &|_| {})
        .unwrap();
    assert_eq!(
        both.connections().unwrap().len(),
        alone.connections().unwrap().len()
    );
    assert_eq!(
        shape(&both)["conversations"],
        shape(&alone)["conversations"]
    );
    assert_eq!(source_labels(&both), ["plant.pcap"]);
}

/// The last file can go too: the project is then empty, not broken.
#[test]
fn removing_every_file_leaves_an_empty_project() {
    let session = open(&fixture("plant.pcap"));
    add(&session, &fixture("plant.xml"));
    for label in ["plant.pcap", "plant.xml"] {
        session
            .remove_source(source_id(&session, label), &|_| {})
            .unwrap();
    }
    let summary = session.summary().unwrap();
    assert_eq!((summary.files, summary.devices), (0, 0));
    assert!(session.connections().unwrap().is_empty());
    assert!(session.findings().unwrap().is_empty());
    assert_eq!(session.time_range().unwrap(), (0.0, 0.0));
    // And files can be added to it again.
    add(&session, &fixture("plant.xml"));
    assert_eq!(session.summary().unwrap().files, 1);
}

// ── Order ───────────────────────────────────────────────────────────────────

/// The order of the files is the user's and is kept with the project. A
/// list that names only some of them moves those to the front and leaves
/// the rest in the order they had.
#[test]
fn the_order_of_files_is_the_users_and_is_kept() {
    let dir = TempDir::new();
    let session = plant();
    assert_eq!(
        source_labels(&session),
        [
            "plant.pcap",
            "plant.xml",
            "arp-a-windows.txt",
            "inventory.csv"
        ]
    );
    let id = |label: &str| source_id(&session, label);
    session
        .reorder_sources(&[
            id("inventory.csv"),
            id("plant.xml"),
            999,
            id("inventory.csv"),
        ])
        .unwrap();
    let wanted = [
        "inventory.csv",
        "plant.xml",
        "plant.pcap",
        "arp-a-windows.txt",
    ];
    assert_eq!(source_labels(&session), wanted);

    // A file added later goes to the end of the user's order.
    add(&session, &fixture("plant.nessus"));
    assert_eq!(source_labels(&session).last().unwrap(), "plant.nessus");

    let saved = dir.path("plant.purdungeon");
    session.save_to(&saved).unwrap();
    let reopened = Session::open_project(&saved).unwrap();
    assert_eq!(source_labels(&reopened)[..4], wanted);
}

/// A capture's frame accounting and where each file came from are kept
/// with it, so the header can still say why a view looks thin after the
/// project is reopened.
#[test]
fn a_file_keeps_its_own_account() {
    let session = plant();
    let sources = session.sources().unwrap();
    let capture = &sources[0];
    let frames = capture.frames.expect("a capture keeps its frame counts");
    assert!(frames.frames_read > 0);
    assert_eq!(
        frames.frames_read,
        frames.packet_count + frames.skipped.total()
    );
    assert_eq!(frames.packet_count, frames.decoded.total());
    assert_eq!(
        capture.size,
        Some(std::fs::metadata(fixture("plant.pcap")).unwrap().len() as i64)
    );
    assert!(capture.path.as_deref().unwrap().ends_with("plant.pcap"));
    assert!(capture.added > 1_600_000_000.0);
    // A scan has no frames to account for.
    assert_eq!(sources[1].frames, None);
}

// ── Networks ────────────────────────────────────────────────────────────────

fn network_of(session: &Session, address: &str) -> Option<String> {
    session
        .hosts()
        .unwrap()
        .into_iter()
        .find(|h| h.ip_address.as_deref() == Some(address))
        .unwrap_or_else(|| panic!("no device at {address}"))
        .network
}

/// With nothing else to go on, a device sits in the /24 its address is in.
/// Declaring a network regroups the devices in it and names the group.
#[test]
fn devices_are_grouped_by_network() {
    let session = plant();
    assert_eq!(
        network_of(&session, "192.168.10.1").as_deref(),
        Some("192.168.10.0/24")
    );
    let cidrs = |session: &Session| -> Vec<(String, &'static str)> {
        session
            .networks()
            .unwrap()
            .into_iter()
            .map(|n| (n.cidr, n.origin))
            .collect()
    };
    let guessed = cidrs(&session);
    assert!(
        guessed.contains(&("192.168.10.0/24".into(), "inferred")),
        "{guessed:?}"
    );
    assert!(
        guessed.contains(&("10.20.0.0/24".into(), "inferred")),
        "{guessed:?}"
    );

    let stored = session
        .set_settings(Settings {
            networks: vec![
                declared("192.168.0.9/16", " Plant "),
                declared("172.16.0.0/12", "Not in use yet"),
            ],
            ..Settings::default()
        })
        .unwrap();
    // Stored tidied: host bits cleared, in address order.
    assert_eq!(
        stored.networks,
        [
            declared("172.16.0.0/12", "Not in use yet"),
            declared("192.168.0.0/16", "Plant")
        ]
    );
    assert_eq!(
        network_of(&session, "192.168.10.1").as_deref(),
        Some("192.168.0.0/16")
    );
    let networks = session.networks().unwrap();
    let plant = networks
        .iter()
        .find(|n| n.cidr == "192.168.0.0/16")
        .unwrap();
    assert_eq!(
        (plant.name.as_deref(), plant.origin),
        (Some("Plant"), "declared")
    );
    assert!(plant.devices > 0);
    // A declared network with nothing in it yet is still listed.
    let unused = networks.iter().find(|n| n.cidr == "172.16.0.0/12").unwrap();
    assert_eq!(unused.devices, 0);
    // The routed network nobody declared keeps its guess.
    assert!(cidrs(&session).contains(&("10.20.0.0/24".into(), "inferred")));

    let error = session
        .set_settings(Settings {
            networks: vec![declared("the office", "")],
            ..Settings::default()
        })
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("\"the office\" is not a network"));
}

/// A public address is outside, unless the user says the range is theirs:
/// plants do run on public addresses that never reach the Internet.
#[test]
fn a_declared_network_is_inside_whatever_its_addresses() {
    let dir = TempDir::new();
    let public = [203, 0, 113, 7];
    let capture = dir.file(
        "public.pcap",
        &write_pcap(&[(
            BASE_TS,
            tcp_packet(
                SCADA_MAC,
                PLC_MAC,
                SCADA_IP,
                public,
                50_000,
                502,
                &read_request(1),
            ),
        )]),
    );
    let session = open(&capture);
    let host = |session: &Session| {
        session
            .hosts()
            .unwrap()
            .into_iter()
            .find(|h| h.ip_address.as_deref() == Some("203.0.113.7"))
            .unwrap()
    };
    assert!(host(&session).is_external);
    assert_eq!(host(&session).network, None);

    session
        .set_settings(Settings {
            networks: vec![declared("203.0.113.0/24", "Process network")],
            ..Settings::default()
        })
        .unwrap();
    assert!(!host(&session).is_external);
    assert_eq!(host(&session).network.as_deref(), Some("203.0.113.0/24"));
    assert_ne!(host(&session).role, "external");

    // Taking the declaration back puts it outside again.
    session.set_settings(Settings::default()).unwrap();
    assert!(host(&session).is_external);
}
