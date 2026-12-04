//! One device per interface and one network per link: what a capture of a
//! dual-stack network must come out as, whichever way it is read.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use common::{
    append_bytes, arp_frame, import_bytes, neighbor_advertisement, read_request,
    router_advertisement, tcp6_packet, tcp_packet, udp6_packet, write_pcap, BASE_TS, HMI_MAC,
    PLC_MAC, SCADA_MAC, SWITCH_MAC,
};
use purdungeon_core::ingest::Linktype;
use purdungeon_core::live::OwnedFrame;
use purdungeon_core::types::{Host, Mark};
use purdungeon_core::Session;

const ROUTER_MAC: [u8; 6] = SWITCH_MAC;
const LAPTOP_MAC: [u8; 6] = SCADA_MAC;
const PHONE_MAC: [u8; 6] = HMI_MAC;
const GADGET_MAC: [u8; 6] = PLC_MAC;

const ROUTER: [u8; 4] = [10, 10, 10, 1];
const LAPTOP: [u8; 4] = [10, 10, 10, 23];
const PHONE: [u8; 4] = [10, 10, 10, 40];
const WEB: [u8; 4] = [93, 184, 216, 34];

fn v6(text: &str) -> [u8; 16] {
    text.parse::<Ipv6Addr>().unwrap().octets()
}

/// A home or office network as a laptop on it would capture it: a router,
/// the laptop and a phone with both IPv4 and IPv6, a gadget that only
/// speaks IPv6, and two addresses out on the Internet.
fn dual_stack_capture() -> Vec<(f64, Vec<u8>)> {
    let mdns_group = v6("ff02::fb");
    let mdns_mac = [0x33, 0x33, 0, 0, 0, 0xfb];
    let mdns = |mac: [u8; 6], from: &str| {
        udp6_packet(mac, mdns_mac, v6(from), mdns_group, 5353, 5353, &[0; 12])
    };
    let prefix = v6("2001:db8:10::");
    let cloud = v6("2606:4700::1111");
    let frames = vec![
        // Who has which IPv4 address.
        arp_frame(true, (ROUTER, ROUTER_MAC), (LAPTOP, LAPTOP_MAC), None),
        arp_frame(false, (LAPTOP, LAPTOP_MAC), (ROUTER, [0; 6]), None),
        arp_frame(false, (PHONE, PHONE_MAC), (ROUTER, [0; 6]), None),
        // Everyone announces itself from its link-local address.
        mdns(LAPTOP_MAC, "fe80::23"),
        mdns(PHONE_MAC, "fe80::40"),
        mdns(GADGET_MAC, "fe80::50"),
        // The router says which IPv6 range is on this link, and the laptop
        // advertises its global address.
        router_advertisement(ROUTER_MAC, v6("fe80::1"), prefix, 64),
        neighbor_advertisement(LAPTOP_MAC, v6("2001:db8:10::23")),
        // Out to the Internet, over IPv4 and IPv6, through the router.
        tcp_packet(LAPTOP_MAC, ROUTER_MAC, LAPTOP, WEB, 50_000, 443, &[1]),
        tcp_packet(ROUTER_MAC, LAPTOP_MAC, WEB, LAPTOP, 443, 50_000, &[2]),
        tcp6_packet(
            LAPTOP_MAC,
            ROUTER_MAC,
            v6("2001:db8:10::23"),
            cloud,
            50_001,
            443,
            &[3],
        ),
        tcp6_packet(
            ROUTER_MAC,
            LAPTOP_MAC,
            cloud,
            v6("2001:db8:10::23"),
            443,
            50_001,
            &[4],
        ),
        tcp6_packet(
            GADGET_MAC,
            ROUTER_MAC,
            v6("2001:db8:10::50"),
            cloud,
            50_002,
            443,
            &[5],
        ),
        // And to a neighbour.
        tcp_packet(
            LAPTOP_MAC,
            PHONE_MAC,
            LAPTOP,
            PHONE,
            50_003,
            502,
            &read_request(1),
        ),
    ];
    frames
        .into_iter()
        .enumerate()
        .map(|(i, frame)| (BASE_TS + i as f64, frame))
        .collect()
}

/// The devices a person would count, by the address each goes by.
fn devices(session: &Session) -> BTreeMap<String, Host> {
    session
        .hosts()
        .unwrap()
        .into_iter()
        .filter(|h| h.role != "broadcast")
        .map(|h| {
            (
                h.ip_address
                    .clone()
                    .unwrap_or_else(|| h.mac_address.clone()),
                h,
            )
        })
        .collect()
}

fn check_dual_stack(session: &Session) {
    let devices = devices(session);
    let addresses: Vec<&str> = devices.keys().map(String::as_str).collect();
    // Four devices on the site and two addresses outside it: not one row
    // per address.
    assert_eq!(
        addresses,
        [
            "10.10.10.1",
            "10.10.10.23",
            "10.10.10.40",
            "2001:db8:10::50",
            "2606:4700::1111",
            "93.184.216.34"
        ]
    );
    let further = |address: &str| devices[address].addresses.clone();
    assert_eq!(further("10.10.10.1"), ["fe80::1"]);
    assert_eq!(further("10.10.10.23"), ["2001:db8:10::23", "fe80::23"]);
    assert_eq!(further("10.10.10.40"), ["fe80::40"]);
    assert_eq!(further("2001:db8:10::50"), ["fe80::50"]);

    // One link, known by its IPv4 range, with the IPv6 prefix beside it.
    // The link-local range is nobody's network.
    let networks = session.networks().unwrap();
    assert_eq!(networks.len(), 1, "{networks:?}");
    assert_eq!(networks[0].cidr, "10.10.10.0/24");
    assert_eq!(networks[0].also, ["2001:db8:10::/64"]);
    assert_eq!(networks[0].devices, 4);
    for address in [
        "10.10.10.1",
        "10.10.10.23",
        "10.10.10.40",
        "2001:db8:10::50",
    ] {
        let device = &devices[address];
        assert_eq!(device.networks, ["10.10.10.0/24"], "{address}");
        assert!(!device.is_external, "{address}");
        assert_eq!(device.via, None, "{address}");
    }

    // The router is the one way out, and the only device that leads
    // anywhere. A device's own IPv6 address is not something it routes to.
    let router = &devices["10.10.10.1"];
    assert_eq!(router.gateway_to, ["external"]);
    for address in ["10.10.10.23", "10.10.10.40", "2001:db8:10::50"] {
        assert_eq!(devices[address].gateway_to.len(), 0, "{address}");
    }
    for address in ["2606:4700::1111", "93.184.216.34"] {
        let outside = &devices[address];
        assert!(outside.is_external, "{address}");
        assert_eq!(outside.network, None, "{address}");
        assert_eq!(outside.via, Some(router.id), "{address}");
    }

    // The laptop's conversations are its own whichever address it used.
    let laptop = devices["10.10.10.23"].id;
    let talks = session
        .connections()
        .unwrap()
        .into_iter()
        .filter(|c| c.src_host_id == laptop)
        .count();
    // ARP is not a conversation. Its mDNS announcement, its neighbour
    // advertisement, two out to the Internet and one to the phone are.
    assert_eq!(talks, 5);
}

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// The captures are also kept as files, for the `dump` example and for the
/// project fixture below. They must stay what their builders write.
#[test]
fn the_captures_are_what_their_builders_write() {
    let kept = [
        ("links/dual-stack.pcap", dual_stack_capture()),
        ("links/busy-network.pcap", busy_network_capture().0),
        ("links/silent-router.pcap", silent_router_capture()),
    ];
    for (name, frames) in kept {
        let path = fixture(name);
        let bytes = write_pcap(&frames);
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, &bytes).unwrap();
            continue;
        }
        let committed = std::fs::read(&path)
            .unwrap_or_else(|_| panic!("missing {}; run `just golden-update`", path.display()));
        assert!(
            committed == bytes,
            "{} no longer matches its builder; run `just golden-update`",
            path.display()
        );
    }
}

/// A project saved before devices were joined across IPv4 and IPv6 (schema
/// version 2) held this network as eleven rows in two networks, with three
/// of its devices drawn as routers to the IPv6 one. Opened now, the join is
/// worked out again from what the project holds: every link-local address
/// goes to its device and the false routers are gone. What that version
/// never wrote down (who advertised which global address) cannot be
/// recovered from the project, so those two addresses stay outside until
/// the capture is added again.
#[test]
fn an_older_project_of_a_dual_stack_network_is_joined_when_opened() {
    let session = Session::open_project(&fixture("projects/v2-dual-stack.purdungeon")).unwrap();
    let devices = devices(&session);
    let addresses: Vec<&str> = devices.keys().map(String::as_str).collect();
    assert_eq!(
        addresses,
        [
            "10.10.10.1",
            "10.10.10.23",
            "10.10.10.40",
            "2001:db8:10::23",
            "2001:db8:10::50",
            "2606:4700::1111",
            "93.184.216.34",
            "fe80::50"
        ]
    );
    assert_eq!(devices["10.10.10.23"].addresses, ["fe80::23"]);
    let networks = session.networks().unwrap();
    assert_eq!(networks.len(), 1, "{networks:?}");
    assert_eq!(networks[0].cidr, "10.10.10.0/24");
    let routers: Vec<&str> = devices
        .iter()
        .filter(|(_, d)| !d.gateway_to.is_empty())
        .map(|(address, _)| address.as_str())
        .collect();
    assert_eq!(routers, ["10.10.10.1"]);
    for stray in ["2001:db8:10::23", "2001:db8:10::50"] {
        assert!(devices[stray].is_external, "{stray}");
        assert_eq!(devices[stray].via, None, "{stray}");
    }
}

/// Read from a file, a dual-stack network is one link of whole devices.
#[test]
fn a_dual_stack_capture_is_one_link_of_whole_devices() {
    let (session, result) = import_bytes("dual-stack", &write_pcap(&dual_stack_capture())).unwrap();
    assert_eq!(result.packet_count, 14);
    check_dual_stack(&session);
}

/// Captured live it comes out the same, although the rows are joined while
/// frames are still arriving: no packet is lost or counted twice when the
/// capture's own picture of the devices is read again.
#[test]
fn a_dual_stack_network_captured_live_comes_out_the_same() {
    let frames = dual_stack_capture();
    let (from_file, _) = import_bytes("dual-stack-file", &write_pcap(&frames)).unwrap();

    let session = Session::empty().unwrap();
    // Analyse after every batch, so devices are joined as early as the
    // evidence allows and the frames after that land on joined rows.
    let mut writer = session
        .live_writer(0.0)
        .unwrap()
        .with_min_analysis_interval(Duration::ZERO);
    for batch in frames.chunks(2) {
        let owned: Vec<OwnedFrame> = batch
            .iter()
            .map(|(timestamp, data)| OwnedFrame {
                timestamp: *timestamp,
                orig_len: data.len() as u32,
                data: data.clone(),
            })
            .collect();
        let clock = owned.last().map_or(0.0, |f| f.timestamp);
        writer
            .commit_batch(Linktype::ETHERNET, &owned, clock)
            .unwrap();
    }
    let result = writer.finish().unwrap();
    assert_eq!(result.packet_count, 14);
    check_dual_stack(&session);

    let totals = |session: &Session| {
        let connections = session.connections().unwrap();
        (
            connections.len(),
            connections.iter().map(|c| c.packet_count).sum::<i64>(),
            connections.iter().map(|c| c.byte_count).sum::<i64>(),
        )
    };
    assert_eq!(totals(&session), totals(&from_file));
}

/// The same kind of network at the size a real capture has: a router and
/// twenty devices, most of them speaking both IPv4 and IPv6, each reaching
/// three addresses out on the Internet through the router and a few talking
/// to the file server next to them. Returned with the outside addresses the
/// devices reached.
fn busy_network_capture() -> (Vec<(f64, Vec<u8>)>, BTreeSet<String>) {
    let mac = |n: u8| [0x02, 0x00, 0x5e, 0x10, 0x00, n];
    let v4 = |n: u8| [10, 10, 10, n];
    let global = |n: u8| v6(&format!("2001:db8:10::{n:x}"));
    let server = 20u8;

    let mut reached = BTreeSet::new();
    let mut frames = vec![
        router_advertisement(ROUTER_MAC, v6("fe80::1"), v6("2001:db8:10::"), 64),
        arp_frame(true, (ROUTER, ROUTER_MAC), (v4(server), mac(server)), None),
    ];
    for n in 20..40u8 {
        // The last two are gadgets that only speak IPv6.
        let has_v4 = n < 38;
        let has_global = !has_v4 || n % 2 == 0;
        if has_v4 {
            frames.push(arp_frame(false, (v4(n), mac(n)), (ROUTER, [0; 6]), None));
        }
        if !has_v4 || n % 3 != 0 {
            frames.push(udp6_packet(
                mac(n),
                [0x33, 0x33, 0, 0, 0, 0xfb],
                v6(&format!("fe80::{n:x}")),
                v6("ff02::fb"),
                5353,
                5353,
                &[0; 12],
            ));
        }
        if has_global {
            frames.push(neighbor_advertisement(mac(n), global(n)));
        }
        for k in 0..3u8 {
            // Thirty addresses out there: twenty IPv4, ten IPv6.
            let pick = (usize::from(n) * 7 + usize::from(k) * 11) % 30;
            let port = 50_000 + u16::from(n) * 10 + u16::from(k);
            let over_v6 = has_global && (pick >= 20 || !has_v4);
            if over_v6 {
                let there = v6(&format!("2001:db8:ffff::{:x}", 0x100 + pick % 10));
                reached.insert(Ipv6Addr::from(there).to_string());
                frames.push(tcp6_packet(
                    mac(n),
                    ROUTER_MAC,
                    global(n),
                    there,
                    port,
                    443,
                    &[1],
                ));
                frames.push(tcp6_packet(
                    ROUTER_MAC,
                    mac(n),
                    there,
                    global(n),
                    443,
                    port,
                    &[2],
                ));
            } else {
                let there = [203, 0, 113, 10 + (pick % 20) as u8];
                reached.insert(Ipv4Addr::from(there).to_string());
                frames.push(tcp_packet(
                    mac(n),
                    ROUTER_MAC,
                    v4(n),
                    there,
                    port,
                    443,
                    &[1],
                ));
                frames.push(tcp_packet(
                    ROUTER_MAC,
                    mac(n),
                    there,
                    v4(n),
                    443,
                    port,
                    &[2],
                ));
            }
        }
        // Every fourth device keeps its files on the server.
        if has_v4 && n != server && n % 4 == 0 {
            frames.push(tcp_packet(
                mac(n),
                mac(server),
                v4(n),
                v4(server),
                51_000 + u16::from(n),
                445,
                &[3],
            ));
        }
    }
    let frames = frames
        .into_iter()
        .enumerate()
        .map(|(i, frame)| (BASE_TS + i as f64 * 0.25, frame))
        .collect();
    (frames, reached)
}

/// A capture of one busy network is one network: every device whole and in
/// it, the router the only device that leads anywhere, and every address
/// outside reached through that router. This is the picture that came out as
/// three bubbles and a line per address.
#[test]
fn a_busy_network_is_one_link_with_one_way_out() {
    let (frames, reached) = busy_network_capture();
    let (session, _) = import_bytes("busy-network", &write_pcap(&frames)).unwrap();
    let devices = devices(&session);

    let inside: Vec<&Host> = devices.values().filter(|d| !d.is_external).collect();
    assert_eq!(inside.len(), 21, "the router and twenty devices");
    for device in &inside {
        let address = device.ip_address.as_deref().unwrap();
        assert_eq!(device.networks, ["10.10.10.0/24"], "{address}");
        assert_eq!(device.via, None, "{address}");
        // Nobody is left as a bare link-local address beside its device.
        assert!(!address.starts_with("fe80"), "{address}");
    }

    let networks = session.networks().unwrap();
    assert_eq!(networks.len(), 1, "{networks:?}");
    assert_eq!(networks[0].cidr, "10.10.10.0/24");
    assert_eq!(networks[0].also, ["2001:db8:10::/64"]);
    assert_eq!(networks[0].devices, 21);

    let leading: Vec<(&str, &[String])> = inside
        .iter()
        .filter(|d| !d.gateway_to.is_empty())
        .map(|d| (d.ip_address.as_deref().unwrap(), d.gateway_to.as_slice()))
        .collect();
    assert_eq!(leading, [("10.10.10.1", &["external".to_string()][..])]);

    let router = devices["10.10.10.1"].id;
    let outside: BTreeSet<String> = devices
        .values()
        .filter(|d| d.is_external)
        .map(|d| {
            assert_eq!(d.via, Some(router), "{:?}", d.ip_address);
            d.ip_address.clone().unwrap()
        })
        .collect();
    assert_eq!(outside, reached);
    assert!(outside.len() > 20, "{}", outside.len());
}

/// A tap on the link between two routers sees no device's own MAC, only the
/// routers': every frame from the plant side carries one, every frame from
/// the office side and from the Internet carries the other. Each address is
/// placed behind the router it arrived through. It is the rule a capture
/// taken at a workstation follows, so nobody has to say where a capture was
/// taken for it to be read right.
#[test]
fn a_tap_between_two_routers_puts_each_side_behind_its_router() {
    let plant_router = ([172, 16, 0, 1], ROUTER_MAC);
    let office_router = ([172, 16, 0, 2], LAPTOP_MAC);
    let plc = [10, 1, 1, 10];
    let drive = [10, 1, 1, 11];
    let historian = [10, 2, 2, 20];
    let desk = [10, 2, 2, 21];
    let vendor = [203, 0, 113, 9];
    // Plant side to office side and back, as the tap sees both.
    let east = |from: [u8; 4], to: [u8; 4], port: u16| {
        tcp_packet(plant_router.1, office_router.1, from, to, port, 502, &[1])
    };
    let west = |from: [u8; 4], to: [u8; 4], port: u16| {
        tcp_packet(office_router.1, plant_router.1, from, to, 502, port, &[2])
    };
    let frames: Vec<(f64, Vec<u8>)> = vec![
        arp_frame(true, plant_router, office_router, None),
        arp_frame(true, office_router, plant_router, None),
        east(plc, historian, 50_000),
        west(historian, plc, 50_000),
        east(drive, vendor, 50_001),
        west(vendor, drive, 50_001),
        west(desk, plc, 50_002),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();
    let (session, _) = import_bytes("transit", &write_pcap(&frames)).unwrap();
    let devices = devices(&session);

    let plant = &devices["172.16.0.1"];
    let office = &devices["172.16.0.2"];
    assert_eq!(plant.networks, ["172.16.0.0/24"]);
    assert_eq!(plant.gateway_to, ["10.1.1.0/24"]);
    assert_eq!(office.networks, ["172.16.0.0/24"]);
    assert_eq!(office.gateway_to, ["10.2.2.0/24", "external"]);

    for (address, network, router) in [
        ("10.1.1.10", Some("10.1.1.0/24"), plant.id),
        ("10.1.1.11", Some("10.1.1.0/24"), plant.id),
        ("10.2.2.20", Some("10.2.2.0/24"), office.id),
        ("10.2.2.21", Some("10.2.2.0/24"), office.id),
        ("203.0.113.9", None, office.id),
    ] {
        let device = &devices[address];
        assert_eq!(device.network.as_deref(), network, "{address}");
        assert_eq!(device.via, Some(router), "{address}");
        assert_eq!(device.gateway_to.len(), 0, "{address}");
    }
    let networks: Vec<(String, i64)> = session
        .networks()
        .unwrap()
        .into_iter()
        .map(|n| (n.cidr, n.devices))
        .collect();
    assert_eq!(
        networks,
        [
            ("10.1.1.0/24".to_string(), 2),
            ("10.2.2.0/24".to_string(), 2),
            ("172.16.0.0/24".to_string(), 2)
        ]
    );
}

/// The same network before anything says which IPv6 range is on the link:
/// no router advertisement, no neighbour advertisement.
fn capture_without_neighbour_discovery() -> Vec<(f64, Vec<u8>)> {
    let mut frames = dual_stack_capture();
    // The router advertisement and the laptop's neighbour advertisement.
    frames.drain(6..8);
    frames
}

/// Until something vouches for it, a device's own global IPv6 address
/// looks like an address out on the Internet that arrives with the
/// device's MAC. That must not turn the device into a router: it stays an
/// address nobody is known to forward for, and the picture is incomplete
/// rather than wrong.
#[test]
fn a_global_address_nobody_vouched_for_makes_no_router() {
    let frames = capture_without_neighbour_discovery();
    let (session, _) = import_bytes("no-nd", &write_pcap(&frames)).unwrap();
    let devices = devices(&session);
    // The gadget is known by its link-local address, on the laptop's link.
    let gadget = &devices["fe80::50"];
    assert_eq!(gadget.gateway_to.len(), 0);
    assert_eq!(gadget.network.as_deref(), Some("10.10.10.0/24"));
    let stray = &devices["2001:db8:10::50"];
    assert!(stray.is_external);
    assert_eq!(stray.via, None);
    // The router still fronts an IPv4 address and IPv6 ones from elsewhere,
    // so it is still the way out.
    assert_eq!(devices["10.10.10.1"].gateway_to, ["external"]);
    assert_eq!(devices["93.184.216.34"].via, Some(devices["10.10.10.1"].id));
    // The link-local range is still nobody's network.
    let networks = session.networks().unwrap();
    assert_eq!(networks.len(), 1, "{networks:?}");
    assert_eq!(networks[0].cidr, "10.10.10.0/24");
}

/// A live capture knows its own machine: the addresses the operating
/// system lists for the interface are one device from the first frame, and
/// that device is where the capture is taken from.
#[test]
fn a_live_capture_knows_its_own_machine() {
    let session = Session::empty().unwrap();
    let mut writer = session
        .live_writer(0.0)
        .unwrap()
        .with_min_analysis_interval(Duration::ZERO);
    writer
        .set_local_addresses(&[
            "10.10.10.23".into(),
            "fe80::23".into(),
            "2001:db8:10::23".into(),
            // An address the machine has but never used, and one that is
            // no address at all.
            "2001:db8:10::beef".into(),
            "not an address".into(),
        ])
        .unwrap();
    for batch in capture_without_neighbour_discovery().chunks(3) {
        let owned: Vec<OwnedFrame> = batch
            .iter()
            .map(|(timestamp, data)| OwnedFrame {
                timestamp: *timestamp,
                orig_len: data.len() as u32,
                data: data.clone(),
            })
            .collect();
        let clock = owned.last().map_or(0.0, |f| f.timestamp);
        writer
            .commit_batch(Linktype::ETHERNET, &owned, clock)
            .unwrap();
    }
    writer.finish().unwrap();

    let devices = devices(&session);
    let laptop = &devices["10.10.10.23"];
    assert_eq!(laptop.addresses, ["2001:db8:10::23", "fe80::23"]);
    assert!(!laptop.is_external);
    assert_eq!(laptop.networks, ["10.10.10.0/24"]);
    assert_eq!(laptop.gateway_to.len(), 0);
    assert!(!devices.contains_key("2001:db8:10::23"));
    assert_eq!(
        session.sources().unwrap()[0].vantage_host_id,
        Some(laptop.id)
    );
}

/// Two dual-stack devices that talk to each other over IPv4 and over IPv6
/// with the same ports are two conversation rows until the devices are
/// joined, and one conversation after: its packets and bytes add up, and no
/// packet is left pointing at a row that is gone.
fn twin_conversations() -> Vec<(f64, Vec<u8>)> {
    let mdns_mac = [0x33, 0x33, 0, 0, 0, 0xfb];
    let frames = vec![
        arp_frame(false, (LAPTOP, LAPTOP_MAC), (PHONE, [0; 6]), None),
        arp_frame(true, (PHONE, PHONE_MAC), (LAPTOP, LAPTOP_MAC), None),
        udp6_packet(
            LAPTOP_MAC,
            mdns_mac,
            v6("fe80::23"),
            v6("ff02::fb"),
            5353,
            5353,
            &[0; 12],
        ),
        udp6_packet(
            PHONE_MAC,
            mdns_mac,
            v6("fe80::40"),
            v6("ff02::fb"),
            5353,
            5353,
            &[0; 12],
        ),
        common::udp_packet(LAPTOP_MAC, PHONE_MAC, LAPTOP, PHONE, 5000, 6000, &[1; 10]),
        common::udp_packet(LAPTOP_MAC, PHONE_MAC, LAPTOP, PHONE, 5000, 6000, &[2; 10]),
        udp6_packet(
            LAPTOP_MAC,
            PHONE_MAC,
            v6("fe80::23"),
            v6("fe80::40"),
            5000,
            6000,
            &[3; 10],
        ),
    ];
    frames
        .into_iter()
        .enumerate()
        .map(|(i, frame)| (BASE_TS + i as f64, frame))
        .collect()
}

fn check_twins_folded(session: &Session) {
    let devices = devices(session);
    let (laptop, phone) = (&devices["10.10.10.23"], &devices["10.10.10.40"]);
    assert_eq!(laptop.addresses, ["fe80::23"]);
    assert_eq!(phone.addresses, ["fe80::40"]);
    let between: Vec<_> = session
        .connections()
        .unwrap()
        .into_iter()
        .filter(|c| c.src_host_id == laptop.id && c.dst_host_id == phone.id)
        .collect();
    assert_eq!(between.len(), 1, "{between:?}");
    assert_eq!((between[0].src_port, between[0].dst_port), (5000, 6000));
    assert_eq!(between[0].packet_count, 3);
    // Two IPv4 datagrams of 52 bytes on the wire and one IPv6 of 72.
    assert_eq!(between[0].byte_count, 52 + 52 + 72);
    assert_eq!(between[0].first_seen, BASE_TS + 4.0);
    assert_eq!(between[0].last_seen, BASE_TS + 6.0);
    // The device panel counts the same packets from the packet rows.
    let detail = session.host_detail(laptop.id).unwrap();
    let listed: Vec<_> = detail
        .connections
        .iter()
        .filter(|c| c.dst_port == 6000)
        .collect();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].packet_count, 3);
}

#[test]
fn conversations_that_become_the_same_are_one_conversation() {
    let (session, result) = import_bytes("twins", &write_pcap(&twin_conversations())).unwrap();
    assert_eq!(result.packet_count, 7);
    check_twins_folded(&session);
}

/// Captured live, the fold happens between batches, while the capture
/// still holds its own picture of the conversations.
#[test]
fn conversations_that_become_the_same_are_folded_while_capturing() {
    let frames = twin_conversations();
    let session = Session::empty().unwrap();
    let mut writer = session
        .live_writer(0.0)
        .unwrap()
        .with_min_analysis_interval(Duration::ZERO);
    for batch in frames.chunks(2) {
        let owned: Vec<OwnedFrame> = batch
            .iter()
            .map(|(timestamp, data)| OwnedFrame {
                timestamp: *timestamp,
                orig_len: data.len() as u32,
                data: data.clone(),
            })
            .collect();
        let clock = owned.last().map_or(0.0, |f| f.timestamp);
        writer
            .commit_batch(Linktype::ETHERNET, &owned, clock)
            .unwrap();
    }
    writer.finish().unwrap();
    check_twins_folded(&session);
}

/// Feed frames to a live run that knows `own` as its interface's addresses.
fn captured_live(own: &[&str], frames: &[(f64, Vec<u8>)]) -> Session {
    captured_live_beside(own, &[], frames)
}

/// The same, on a machine whose own neighbour table holds `neighbours`.
fn captured_live_beside(
    own: &[&str],
    neighbours: &[([u8; 4], [u8; 6])],
    frames: &[(f64, Vec<u8>)],
) -> Session {
    let session = Session::empty().unwrap();
    let mut writer = session
        .live_writer(0.0)
        .unwrap()
        .with_min_analysis_interval(Duration::ZERO);
    let own: Vec<String> = own.iter().map(ToString::to_string).collect();
    writer.set_local_addresses(&own).unwrap();
    let neighbours: Vec<(std::net::IpAddr, [u8; 6])> = neighbours
        .iter()
        .map(|&(ip, mac)| (Ipv4Addr::from(ip).into(), mac))
        .collect();
    writer.set_neighbours(&neighbours);
    let owned: Vec<OwnedFrame> = frames
        .iter()
        .map(|(timestamp, data)| OwnedFrame {
            timestamp: *timestamp,
            orig_len: data.len() as u32,
            data: data.clone(),
        })
        .collect();
    let clock = owned.last().map_or(0.0, |f| f.timestamp);
    writer
        .commit_batch(Linktype::ETHERNET, &owned, clock)
        .unwrap();
    writer.finish().unwrap();
    session
}

/// How large the captured network is cannot be seen in its traffic, but the
/// capturing interface knows: its netmask. A network wider than the /24
/// that would be assumed comes out as the one network it is, not as a
/// bubble per /24, and the interface's IPv6 prefix is the same link.
#[test]
fn a_live_capture_takes_the_size_of_its_network_from_the_interface() {
    let laptop: [u8; 4] = [10, 10, 2, 23];
    let printer: [u8; 4] = [10, 10, 3, 40];
    let router: [u8; 4] = [10, 10, 2, 1];
    let frames: Vec<(f64, Vec<u8>)> = vec![
        arp_frame(false, (laptop, LAPTOP_MAC), (router, [0; 6]), None),
        arp_frame(true, (router, ROUTER_MAC), (laptop, LAPTOP_MAC), None),
        arp_frame(false, (printer, PHONE_MAC), (router, [0; 6]), None),
        tcp_packet(LAPTOP_MAC, PHONE_MAC, laptop, printer, 50_000, 631, &[1]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();

    // Without the netmask the two halves of the /23 are two networks.
    let assumed = captured_live(&["10.10.2.23"], &frames);
    assert_eq!(assumed.networks().unwrap().len(), 2);

    let session = captured_live(
        &["10.10.2.23/23", "fe80::23/64", "2001:db8:10::23/64"],
        &frames,
    );
    let networks = session.networks().unwrap();
    assert_eq!(networks.len(), 1, "{networks:?}");
    assert_eq!(networks[0].cidr, "10.10.2.0/23");
    assert_eq!(networks[0].devices, 3);
    let devices = devices(&session);
    for address in ["10.10.2.1", "10.10.2.23", "10.10.3.40"] {
        assert_eq!(devices[address].networks, ["10.10.2.0/23"], "{address}");
    }
}

/// A site that uses public addresses on its own network is still a site:
/// what is inside the capturing interface's network is a neighbour, not an
/// address out on the Internet, and its frames carry its own MAC. A mask
/// that names no network (a single address, a link-local one) says nothing.
#[test]
fn the_interface_says_which_public_addresses_are_neighbours() {
    let laptop: [u8; 4] = [130, 10, 10, 5];
    let neighbour: [u8; 4] = [130, 10, 10, 9];
    let router: [u8; 4] = [130, 10, 10, 1];
    let far: [u8; 4] = [130, 10, 11, 9];
    let frames: Vec<(f64, Vec<u8>)> = vec![
        arp_frame(true, (router, ROUTER_MAC), (laptop, LAPTOP_MAC), None),
        // The neighbour is only ever seen in its own traffic, and in a
        // link-local announcement from the same interface.
        tcp_packet(PHONE_MAC, LAPTOP_MAC, neighbour, laptop, 50_000, 445, &[1]),
        udp6_packet(
            PHONE_MAC,
            [0x33, 0x33, 0, 0, 0, 0xfb],
            v6("fe80::9"),
            v6("ff02::fb"),
            5353,
            5353,
            &[0; 12],
        ),
        tcp_packet(LAPTOP_MAC, ROUTER_MAC, laptop, far, 50_001, 443, &[2]),
        tcp_packet(ROUTER_MAC, LAPTOP_MAC, far, laptop, 443, 50_001, &[3]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();

    let session = captured_live(&["130.10.10.5/24", "fe80::5/64", "192.0.2.7/32"], &frames);
    let devices = devices(&session);
    let neighbour = &devices["130.10.10.9"];
    assert!(!neighbour.is_external);
    assert_eq!(neighbour.networks, ["130.10.10.0/24"]);
    assert_eq!(neighbour.via, None);
    // Its frames carried its own MAC, so its link-local address is its own.
    assert_eq!(neighbour.addresses, ["fe80::9"]);

    let router = &devices["130.10.10.1"];
    assert_eq!(router.gateway_to, ["external"]);
    let far = &devices["130.10.11.9"];
    assert!(far.is_external);
    assert_eq!(far.via, Some(router.id));

    let networks = session.networks().unwrap();
    assert_eq!(networks.len(), 1, "{networks:?}");
    assert_eq!(networks[0].cidr, "130.10.10.0/24");
}

/// A router does not have to send an ARP to be known. Once the capturing
/// interface says which addresses are its neighbours, any packet from the
/// router's own address shows whose MAC the outside arrives with.
#[test]
fn a_router_is_known_from_its_own_traffic_on_the_captured_link() {
    let web: [u8; 4] = [203, 0, 113, 9];
    let frames: Vec<(f64, Vec<u8>)> = vec![
        // The router answers a name lookup from its own address.
        common::udp_packet(LAPTOP_MAC, ROUTER_MAC, LAPTOP, ROUTER, 50_000, 53, &[0; 12]),
        common::udp_packet(ROUTER_MAC, LAPTOP_MAC, ROUTER, LAPTOP, 53, 50_000, &[0; 12]),
        tcp_packet(LAPTOP_MAC, ROUTER_MAC, LAPTOP, web, 50_001, 443, &[1]),
        tcp_packet(ROUTER_MAC, LAPTOP_MAC, web, LAPTOP, 443, 50_001, &[2]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();

    // Read as a file nothing says how large the network is, but the
    // capture shows two MACs in it: it was taken there, so the router's
    // address is a neighbour here too.
    let (file, _) = import_bytes("quiet-router", &write_pcap(&frames)).unwrap();
    let from_file = devices(&file);
    assert_eq!(from_file.len(), 3);
    assert_eq!(from_file["10.10.10.1"].gateway_to, ["external"]);
    assert_eq!(
        from_file["203.0.113.9"].via,
        Some(from_file["10.10.10.1"].id)
    );

    let session = captured_live(&["10.10.10.23/24"], &frames);
    let devices = devices(&session);
    let router = &devices["10.10.10.1"];
    assert_eq!(router.gateway_to, ["external"]);
    assert_eq!(devices["203.0.113.9"].via, Some(router.id));
    assert_eq!(devices["10.10.10.23"].gateway_to.len(), 0);
    assert_eq!(devices["10.10.10.23"].via, None);
}

/// A router that stays silent forwards all the same, and the machine doing
/// the capture knows its address: it sends its own traffic through it. The
/// first frame that carries the router's MAC names the router, so the way
/// out is one device from the start. A neighbour the capture never sees is
/// not brought into the project by the table.
#[test]
fn a_silent_router_is_named_by_the_capturing_machines_own_neighbour_table() {
    let web: [u8; 4] = [203, 0, 113, 9];
    // A MAC no vendor list knows, so nothing but its forwarding names it.
    let router_mac = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01];
    let frames: Vec<(f64, Vec<u8>)> = vec![
        tcp_packet(LAPTOP_MAC, router_mac, LAPTOP, web, 50_001, 443, &[1]),
        tcp_packet(router_mac, LAPTOP_MAC, web, LAPTOP, 443, 50_001, &[2]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();

    // Without the table nothing says whose MAC the outside arrives with.
    let alone = captured_live(&["10.10.10.23/24"], &frames);
    assert!(!devices(&alone).contains_key("10.10.10.1"));

    let session = captured_live_beside(
        &["10.10.10.23/24"],
        &[
            (ROUTER, router_mac),
            (LAPTOP, LAPTOP_MAC),
            // In the table, never in the capture.
            ([10, 10, 10, 99], GADGET_MAC),
            // No device: a group address and an entry not resolved yet.
            ([224, 0, 0, 251], [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]),
            ([10, 10, 10, 98], [0; 6]),
        ],
        &frames,
    );
    let devices = devices(&session);
    let addresses: Vec<&str> = devices.keys().map(String::as_str).collect();
    assert_eq!(addresses, ["10.10.10.1", "10.10.10.23", "203.0.113.9"]);
    let router = &devices["10.10.10.1"];
    assert_eq!(router.networks, ["10.10.10.0/24"]);
    assert_eq!(router.gateway_to, ["external"]);
    assert_eq!(devices["203.0.113.9"].via, Some(router.id));
    assert_eq!(devices["10.10.10.23"].via, None);
    // Nothing else is known of it, and what it forwards makes it a router.
    assert_eq!(router.role, "network-gear");
    assert_eq!(
        router.role_evidence.as_deref(),
        Some("traffic from 1 address beyond its network arrives with its MAC")
    );
    // The panel says where the router's MAC is known from.
    let evidence = session.host_detail(router.id).unwrap().evidence;
    assert!(evidence
        .iter()
        .any(|e| e.kind == "mac" && e.source_protocol == "arp-table"));
}

/// Several neighbours behind one MAC (a wireless repeater, virtual
/// machines sharing a card) are not one device, and none of them is taken
/// for the owner of that MAC or for a router.
#[test]
fn neighbours_that_share_a_mac_name_no_router() {
    let other: [u8; 4] = [10, 10, 10, 77];
    let frames: Vec<(f64, Vec<u8>)> = vec![
        common::udp_packet(PHONE_MAC, LAPTOP_MAC, PHONE, LAPTOP, 5000, 6000, &[1]),
        common::udp_packet(PHONE_MAC, LAPTOP_MAC, other, LAPTOP, 5001, 6000, &[2]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();
    let session = captured_live(&["10.10.10.23/24"], &frames);
    let devices = devices(&session);
    let addresses: Vec<&str> = devices.keys().map(String::as_str).collect();
    assert_eq!(addresses, ["10.10.10.23", "10.10.10.40", "10.10.10.77"]);
    for device in devices.values() {
        assert_eq!(device.gateway_to.len(), 0, "{:?}", device.ip_address);
        assert_eq!(device.via, None, "{:?}", device.ip_address);
    }
}

/// When the outside arrives with that shared MAC as well, something at it
/// forwards: the repeater itself. It is a device of its own, known by its
/// MAC, and the way out; the neighbours behind it stay the devices they
/// are.
#[test]
fn what_forwards_behind_a_shared_mac_is_a_device_of_its_own() {
    let other: [u8; 4] = [10, 10, 10, 77];
    let web: [u8; 4] = [203, 0, 113, 9];
    let frames: Vec<(f64, Vec<u8>)> = vec![
        common::udp_packet(PHONE_MAC, LAPTOP_MAC, PHONE, LAPTOP, 5000, 6000, &[1]),
        common::udp_packet(PHONE_MAC, LAPTOP_MAC, other, LAPTOP, 5001, 6000, &[2]),
        tcp_packet(PHONE_MAC, LAPTOP_MAC, web, LAPTOP, 443, 50_001, &[3]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();
    let session = captured_live(&["10.10.10.23/24"], &frames);
    let devices = devices(&session);
    let repeater = &devices["00:0c:29:aa:bb:cc"];
    assert_eq!(repeater.ip_address, None);
    assert_eq!(repeater.networks, ["10.10.10.0/24"]);
    assert_eq!(repeater.gateway_to, ["external"]);
    assert_eq!(devices["203.0.113.9"].via, Some(repeater.id));
    for address in ["10.10.10.23", "10.10.10.40", "10.10.10.77"] {
        assert_eq!(devices[address].gateway_to.len(), 0, "{address}");
        assert_eq!(devices[address].via, None, "{address}");
    }
}

/// The MAC of a router that never says a word of its own, and how the app
/// writes it.
const SILENT_MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01];
const SILENT: &str = "02:00:5e:10:00:01";

/// A laptop and a phone say whose MAC is whose, then both talk to the
/// Internet through a router that only forwards: no ARP from it, no packet
/// from its own address.
fn silent_router_capture() -> Vec<(f64, Vec<u8>)> {
    let web: [u8; 4] = [203, 0, 113, 9];
    let names: [u8; 4] = [203, 0, 113, 53];
    vec![
        arp_frame(false, (LAPTOP, LAPTOP_MAC), (PHONE, [0; 6]), None),
        arp_frame(true, (PHONE, PHONE_MAC), (LAPTOP, LAPTOP_MAC), None),
        tcp_packet(LAPTOP_MAC, SILENT_MAC, LAPTOP, web, 50_001, 443, &[1]),
        tcp_packet(SILENT_MAC, LAPTOP_MAC, web, LAPTOP, 443, 50_001, &[2]),
        common::udp_packet(PHONE_MAC, SILENT_MAC, PHONE, names, 50_002, 53, &[3]),
        common::udp_packet(SILENT_MAC, PHONE_MAC, names, PHONE, 53, 50_002, &[4]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect()
}

/// A router that only forwards is still a device on the captured link:
/// everything from the outside arrives with its MAC. It is drawn by that
/// MAC, in the network the capture was taken in, as the one way out, so
/// the picture has one line to the outside and not one per device.
#[test]
fn a_router_that_never_shows_its_address_is_drawn_by_its_mac() {
    let (session, _) =
        import_bytes("silent-by-mac", &write_pcap(&silent_router_capture())).unwrap();
    let devices = devices(&session);
    let known: Vec<&str> = devices.keys().map(String::as_str).collect();
    assert_eq!(
        known,
        [
            SILENT,
            "10.10.10.23",
            "10.10.10.40",
            "203.0.113.53",
            "203.0.113.9"
        ]
    );
    let router = &devices[SILENT];
    assert_eq!(router.ip_address, None);
    assert_eq!(router.mac_address, SILENT);
    assert!(!router.is_external);
    assert!(router.observed);
    assert_eq!(router.network.as_deref(), Some("10.10.10.0/24"));
    assert_eq!(router.networks, ["10.10.10.0/24"]);
    assert_eq!(router.gateway_to, ["external"]);
    assert_eq!(router.role, "network-gear");
    assert_eq!(
        router.role_evidence.as_deref(),
        Some("traffic from 2 addresses beyond its network arrives with its MAC")
    );
    assert_eq!(router.first_seen, BASE_TS + 2.0);
    assert_eq!(router.last_seen, BASE_TS + 5.0);
    for outside in ["203.0.113.53", "203.0.113.9"] {
        assert_eq!(devices[outside].via, Some(router.id), "{outside}");
    }
    for inside in ["10.10.10.23", "10.10.10.40"] {
        assert_eq!(devices[inside].via, None, "{inside}");
        assert_eq!(devices[inside].gateway_to.len(), 0, "{inside}");
    }
    let networks = session.networks().unwrap();
    assert_eq!(networks.len(), 1, "{networks:?}");
    assert_eq!(networks[0].devices, 3);

    // More of the same capture point makes no second router of it.
    let more: Vec<(f64, Vec<u8>)> = silent_router_capture()
        .into_iter()
        .map(|(at, frame)| (at + 60.0, frame))
        .collect();
    append_bytes(&session, "silent-more", &write_pcap(&more)).unwrap();
    let again = self::devices(&session);
    assert_eq!(again.len(), 5);
    assert_eq!(again[SILENT].id, router.id);
    assert_eq!(again[SILENT].last_seen, BASE_TS + 65.0);
}

/// A capture that says nothing first hand at all (one device talking to the
/// Internet, no ARP in it) still places the router: it is a neighbour of the
/// device that sends through it under a MAC of its own.
#[test]
fn a_silent_router_sits_with_the_device_that_sends_through_it() {
    let web: [u8; 4] = [203, 0, 113, 9];
    let frames: Vec<(f64, Vec<u8>)> = vec![
        tcp_packet(LAPTOP_MAC, SILENT_MAC, LAPTOP, web, 50_001, 443, &[1]),
        tcp_packet(SILENT_MAC, LAPTOP_MAC, web, LAPTOP, 443, 50_001, &[2]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();
    let (session, _) = import_bytes("silent-lone", &write_pcap(&frames)).unwrap();
    let devices = devices(&session);
    assert_eq!(devices.len(), 3);
    let router = &devices[SILENT];
    assert_eq!(router.networks, ["10.10.10.0/24"]);
    assert_eq!(router.gateway_to, ["external"]);
    assert_eq!(devices["203.0.113.9"].via, Some(router.id));
    assert_eq!(devices["10.10.10.23"].via, None);
}

/// Two routers that both stay silent on the link between them: each side's
/// addresses share one MAC, so neither side is taken for the link, and the
/// one that leads outside is not placed in a network it is not in.
#[test]
fn silent_routers_on_a_link_between_them_are_placed_nowhere() {
    let other: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x02];
    let web: [u8; 4] = [203, 0, 113, 9];
    let east = |from: [u8; 4], to: [u8; 4], port: u16| {
        tcp_packet(other, SILENT_MAC, from, to, port, 502, &[1])
    };
    let west = |from: [u8; 4], to: [u8; 4], port: u16| {
        tcp_packet(SILENT_MAC, other, from, to, 502, port, &[2])
    };
    let frames: Vec<(f64, Vec<u8>)> = vec![
        east([10, 1, 1, 10], [10, 2, 2, 20], 50_000),
        west([10, 2, 2, 20], [10, 1, 1, 10], 50_000),
        east([10, 1, 1, 11], web, 50_001),
        west(web, [10, 1, 1, 11], 50_001),
        west([10, 2, 2, 21], [10, 1, 1, 10], 50_002),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();
    let (session, _) = import_bytes("silent-transit", &write_pcap(&frames)).unwrap();
    let devices = devices(&session);
    let router = &devices[SILENT];
    assert_eq!(router.network, None);
    assert_eq!(router.gateway_to, ["10.2.2.0/24", "external"]);
    assert_eq!(devices["203.0.113.9"].via, Some(router.id));
    // The other side shows two addresses of one network behind one MAC and
    // nothing else: that is not enough to call it a router.
    assert!(!devices.contains_key("02:00:5e:10:00:02"));
}

/// When the router does show its address, it is the same device: the row
/// it had by its MAC takes the address, with what the user had set on it.
#[test]
fn the_silent_router_takes_its_address_when_that_turns_up() {
    let (session, _) =
        import_bytes("silent-address", &write_pcap(&silent_router_capture())).unwrap();
    let by_mac = devices(&session)[SILENT].id;
    session
        .set_host_mark(&[by_mac], Some(Mark::Dimmed))
        .unwrap();

    let asks = arp_frame(false, (ROUTER, SILENT_MAC), (LAPTOP, [0; 6]), None);
    append_bytes(
        &session,
        "silent-shows",
        &write_pcap(&[(BASE_TS + 100.0, asks)]),
    )
    .unwrap();
    let devices = devices(&session);
    assert_eq!(devices.len(), 5);
    assert!(!devices.contains_key(SILENT));
    let router = &devices["10.10.10.1"];
    assert_eq!(router.mac_address, SILENT);
    assert_eq!(router.networks, ["10.10.10.0/24"]);
    assert_eq!(router.gateway_to, ["external"]);
    assert_eq!(router.mark, Some(Mark::Dimmed));
    for outside in ["203.0.113.53", "203.0.113.9"] {
        assert_eq!(devices[outside].via, Some(router.id), "{outside}");
    }
}

/// The router is known from one capture only, so it goes when that capture
/// is taken out of the project.
#[test]
fn taking_its_capture_out_takes_the_silent_router_with_it() {
    let neighbours: Vec<(f64, Vec<u8>)> = silent_router_capture().into_iter().take(2).collect();
    let (session, _) = import_bytes("silent-base", &write_pcap(&neighbours)).unwrap();
    assert_eq!(devices(&session).len(), 2);
    append_bytes(
        &session,
        "silent-routed",
        &write_pcap(&silent_router_capture()),
    )
    .unwrap();
    assert!(devices(&session).contains_key(SILENT));

    let routed = session.sources().unwrap()[1].id;
    session.remove_source(routed, &|_| {}).unwrap();
    let devices = devices(&session);
    let known: Vec<&str> = devices.keys().map(String::as_str).collect();
    assert_eq!(known, ["10.10.10.23", "10.10.10.40"]);
}

/// A device that is only ever seen in its own traffic has a MAC nobody
/// stated an owner of too. It is its own, not a router's: one address in
/// the captured network, and a global IPv6 address of its own that nothing
/// vouched for, make no device beside it.
#[test]
fn a_device_seen_only_in_its_own_frames_is_no_router() {
    let camera: [u8; 4] = [10, 10, 10, 60];
    let frames: Vec<(f64, Vec<u8>)> = vec![
        arp_frame(false, (LAPTOP, LAPTOP_MAC), (camera, [0; 6]), None),
        common::udp_packet(GADGET_MAC, LAPTOP_MAC, camera, LAPTOP, 554, 50_000, &[1]),
        tcp6_packet(
            GADGET_MAC,
            LAPTOP_MAC,
            v6("2001:db8:77::60"),
            v6("2001:db8:77::23"),
            554,
            50_001,
            &[2],
        ),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, frame)| (BASE_TS + i as f64, frame))
    .collect();
    let (session, _) = import_bytes("own-frames", &write_pcap(&frames)).unwrap();
    let devices = devices(&session);
    assert!(devices.values().all(|d| d.ip_address.is_some()));
    assert!(devices.values().all(|d| d.gateway_to.is_empty()));
    assert!(devices.values().all(|d| d.via.is_none()));
}

/// Two IPv4 addresses answered for by one MAC are a router speaking for
/// others, or a lease that moved. A capture does not decide which, and
/// does not make one device of them.
#[test]
fn two_ipv4_addresses_behind_one_mac_stay_two_devices() {
    let other: [u8; 4] = [10, 10, 10, 2];
    let frames = vec![
        (
            BASE_TS,
            arp_frame(true, (ROUTER, ROUTER_MAC), (LAPTOP, LAPTOP_MAC), None),
        ),
        (
            BASE_TS + 1.0,
            arp_frame(true, (other, ROUTER_MAC), (LAPTOP, LAPTOP_MAC), None),
        ),
        (
            BASE_TS + 2.0,
            udp6_packet(
                ROUTER_MAC,
                [0x33, 0x33, 0, 0, 0, 0xfb],
                v6("fe80::1"),
                v6("ff02::fb"),
                5353,
                5353,
                &[0; 12],
            ),
        ),
    ];
    let (session, _) = import_bytes("proxy-arp", &write_pcap(&frames)).unwrap();
    let devices = devices(&session);
    assert!(devices.contains_key("10.10.10.1"));
    assert!(devices.contains_key("10.10.10.2"));
    // And the link-local address is not handed to either by a coin toss.
    assert!(devices.contains_key("fe80::1"));
}
