//! Live ingest: frames arriving in batches through `LiveWriter` must leave
//! the session exactly as one import of the same frames would, and repeated
//! checkpoints must never count anything twice.

mod common;

use common::identity::{dhcp_ack_frame, dhcp_discover_frame, ROUTER_MAC, WS_IP, WS_MAC};
use common::*;
use purdungeon_core::ingest::Linktype;
use purdungeon_core::live::{LiveWriter, OwnedFrame, LIVE_GRACE_SECS};
use purdungeon_core::types::ImportResult;
use purdungeon_core::Session;
use std::time::{Duration, Instant};

/// libpcap hands over seconds and microseconds, the same resolution a pcap
/// file stores, so a stream quantises its timestamps the way a file does.
fn micros(ts: f64) -> f64 {
    let subsec = (ts.fract() * 1_000_000.0) as u32;
    ts.trunc() + f64::from(subsec) / 1_000_000.0
}

fn owned(frames: &[(f64, Vec<u8>)]) -> Vec<OwnedFrame> {
    frames
        .iter()
        .map(|(ts, data)| OwnedFrame {
            timestamp: micros(*ts),
            orig_len: data.len() as u32,
            data: data.clone(),
        })
        .collect()
}

/// The capture's wall clock when a batch is committed: a moment after its
/// newest frame.
fn clock_after(batch: &[OwnedFrame]) -> f64 {
    batch
        .iter()
        .map(|f| f.timestamp)
        .fold(f64::NEG_INFINITY, f64::max)
}

/// Stream `frames` through a fresh live session in batches of `chunk`.
fn stream(frames: &[(f64, Vec<u8>)], chunk: usize, grace: f64) -> (Session, ImportResult) {
    let session = Session::empty().unwrap();
    let mut writer: LiveWriter = session.live_writer(grace).unwrap();
    for batch in owned(frames).chunks(chunk) {
        writer
            .commit_batch(Linktype::ETHERNET, batch, clock_after(batch))
            .unwrap();
    }
    let result = writer.finish().unwrap();
    assert_reconciles(&result);
    (session, result)
}

#[test]
fn empty_session_answers_every_query() {
    let session = Session::empty().unwrap();
    assert!(session.hosts().unwrap().is_empty());
    assert!(session.connections().unwrap().is_empty());
    assert!(session.findings().unwrap().is_empty());
    assert_eq!(session.time_range().unwrap(), (0.0, 0.0));
    assert!(session.traffic_histogram(120).unwrap().is_empty());
}

/// Every decode path in small batches, attribution deferred to the end as a
/// file import defers it: the result must be the file import's, field for
/// field. (A finite grace window can legitimately differ when an exchange
/// straddles a batch; that is `grace_window_keeps_dhcp_client_whole`.)
#[test]
fn streaming_with_deferred_attribution_equals_one_shot() {
    let frames = mixed_capture();
    let (file_session, file_result) = import_bytes("live-oneshot", &write_pcap(&frames)).unwrap();
    let (live_session, live_result) = stream(&frames, 7, f64::INFINITY);

    assert_eq!(live_result.frames_read, file_result.frames_read);
    assert_eq!(live_result.packet_count, file_result.packet_count);
    assert_eq!(live_result.host_count, file_result.host_count);
    assert_eq!(live_result.connection_count, file_result.connection_count);
    assert_eq!(live_result.time_range, file_result.time_range);
    assert_eq!(
        format!("{:?}", live_result.skipped),
        format!("{:?}", file_result.skipped)
    );
    assert_eq!(
        session_fingerprint(&live_session),
        session_fingerprint(&file_session)
    );
}

/// A capture started over an open project joins it: the same devices and
/// conversations, counted on, with the run as one more source of the
/// project. Taking the run out again leaves the project as the file made it.
#[test]
fn a_live_run_joins_the_project_that_is_open() {
    let frames = mixed_capture();
    let (session, from_file) = import_bytes("live-joins", &write_pcap(&frames)).unwrap();
    let hosts_before: Vec<i64> = session.hosts().unwrap().iter().map(|h| h.id).collect();
    let connections_before = session.connections().unwrap();
    let before = session_fingerprint(&session);

    // The same traffic again, a while later, from the interface. A frame
    // without a timestamp stays without one.
    let later: Vec<(f64, Vec<u8>)> = frames
        .iter()
        .map(|(ts, data)| (if *ts > 0.0 { ts + 600.0 } else { *ts }, data.clone()))
        .collect();
    let mut writer: LiveWriter = session.live_writer(f64::INFINITY).unwrap();
    for batch in owned(&later).chunks(5) {
        writer
            .commit_batch(Linktype::ETHERNET, batch, clock_after(batch))
            .unwrap();
    }
    let live = writer.finish().unwrap();
    assert_eq!(live.packet_count, from_file.packet_count);

    // No device and no conversation was made twice.
    let hosts_after: Vec<i64> = session.hosts().unwrap().iter().map(|h| h.id).collect();
    assert_eq!(hosts_after, hosts_before);
    let connections_after = session.connections().unwrap();
    assert_eq!(connections_after.len(), connections_before.len());
    for (was, is) in connections_before.iter().zip(&connections_after) {
        assert_eq!(is.id, was.id);
        assert_eq!(is.packet_count, was.packet_count * 2);
        assert_eq!(is.first_seen, was.first_seen);
    }

    // The run is a source of the project like the file, with its own
    // frame accounting once it has stopped.
    let sources = session.sources().unwrap();
    let kinds: Vec<&str> = sources.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, ["capture", "live"]);
    let counted = sources[1].frames.expect("a finished run keeps its counts");
    assert_eq!(counted.packet_count, live.packet_count);

    session.remove_source(sources[1].id, &|_| {}).unwrap();
    assert_eq!(session_fingerprint(&session), before);
}

/// Two batches with a checkpoint between them must add up to one import:
/// flow counts, host ranges and evidence counts are deltas that restart.
#[test]
fn checkpoints_never_double_count() {
    let frames = polling_capture();
    let (file_session, _) = import_bytes("live-double", &write_pcap(&frames)).unwrap();
    let half = frames.len() / 2;
    let (live_session, _) = stream(&frames, half, 0.0);
    assert_eq!(
        session_fingerprint(&live_session),
        session_fingerprint(&file_session)
    );
}

/// A DHCP client is first seen by MAC alone (the Discover), and named by IP
/// only when the server answers. With a grace window the two land on one
/// host even when a batch boundary falls between them. Without it the
/// Discover becomes a MAC-only device first, and that device takes the
/// address when the answer ties the MAC to it: one device either way.
#[test]
fn grace_window_keeps_dhcp_client_whole() {
    let discover = vec![(BASE_TS, dhcp_discover_frame(WS_MAC, "ENG-WS-01"))];
    let ack = vec![(
        BASE_TS + 1.5,
        dhcp_ack_frame(ROUTER_MAC, WS_MAC, WS_IP, "plant.example"),
    )];
    let ws_mac = "00:50:56:01:02:03";

    let hosts_with = |grace: f64| {
        let session = Session::empty().unwrap();
        let mut writer = session.live_writer(grace).unwrap();
        writer
            .commit_batch(Linktype::ETHERNET, &owned(&discover), BASE_TS)
            .unwrap();
        writer
            .commit_batch(Linktype::ETHERNET, &owned(&ack), BASE_TS + 1.5)
            .unwrap();
        writer.finish().unwrap();
        let hosts: Vec<_> = session
            .hosts()
            .unwrap()
            .into_iter()
            // The Discover goes out from 0.0.0.0, which is a pseudo-host
            // row of its own (the UI never shows it); the device is the rest.
            .filter(|h| h.mac_address == ws_mac && h.ip_address.as_deref() != Some("0.0.0.0"))
            .collect();
        (session, hosts)
    };

    let (session, hosts) = hosts_with(LIVE_GRACE_SECS);
    assert_eq!(hosts.len(), 1, "one device: {hosts:?}");
    let ws = &hosts[0];
    assert_eq!(ws.ip_address.as_deref(), Some("192.168.10.77"));
    assert_eq!(ws.hostname.as_deref(), Some("ENG-WS-01"));
    let detail = session.host_detail(ws.id).unwrap();
    assert!(detail
        .evidence
        .iter()
        .any(|e| e.kind == "hostname" && e.value == "ENG-WS-01" && e.source_protocol == "dhcp"));

    // Attributed at once, the device is known by its MAC alone for a
    // moment. It is still one device in the end, with its name.
    let (_, hosts) = hosts_with(0.0);
    assert_eq!(hosts.len(), 1, "one device: {hosts:?}");
    assert_eq!(hosts[0].ip_address.as_deref(), Some("192.168.10.77"));
    assert_eq!(hosts[0].hostname.as_deref(), Some("ENG-WS-01"));
}

/// The analysis is a whole-dataset pass; it runs when a batch changed
/// something it reads (a host, a flow, evidence, a Modbus event, or a known
/// flow's packet count, which findings quote), no more often than its
/// interval allows, and not at all while nothing changes.
#[test]
fn analysis_follows_every_change_and_rests_when_idle() {
    const INTERVAL: Duration = Duration::from_millis(100);
    let session = Session::empty().unwrap();
    let mut writer = session
        .live_writer(LIVE_GRACE_SECS)
        .unwrap()
        .with_min_analysis_interval(INTERVAL);
    let web = |ts: f64| {
        (
            ts,
            tcp_packet(
                HMI_MAC,
                SCADA_MAC,
                HMI_IP,
                SCADA_IP,
                51000,
                8080,
                b"GET / HTTP/1.0",
            ),
        )
    };

    let first = writer
        .commit_batch(Linktype::ETHERNET, &owned(&[web(BASE_TS)]), BASE_TS)
        .unwrap();
    assert!(first.checkpoint.changed());
    assert!(first.analysed, "the first batch derives roles: {first:?}");
    assert_eq!(first.counts.host_count, 2);

    // More packets on the known flow: a change, but too soon to analyse.
    let again = writer
        .commit_batch(
            Linktype::ETHERNET,
            &owned(&[web(BASE_TS + 0.01)]),
            BASE_TS + 0.01,
        )
        .unwrap();
    assert!(again.checkpoint.changed());
    assert_eq!(again.checkpoint.packets, 1);
    assert!(!again.analysed, "held back by the interval: {again:?}");
    assert_eq!(again.counts.packet_count, 2);

    // The wire goes quiet. The change is still owed an analysis, and the
    // first batch the interval allows delivers it.
    let quiet = |writer: &mut LiveWriter| {
        std::thread::sleep(INTERVAL / 5);
        writer
            .commit_batch(Linktype::ETHERNET, &[], BASE_TS + 0.02)
            .unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let report = quiet(&mut writer);
        assert!(!report.checkpoint.changed());
        if report.analysed {
            break;
        }
        assert!(Instant::now() < deadline, "the owed analysis never ran");
    }

    // Nothing has changed since: idle batches never analyse.
    let idle_until = Instant::now() + INTERVAL * 3;
    while Instant::now() < idle_until {
        let report = quiet(&mut writer);
        assert!(!report.analysed, "nothing changed: {report:?}");
    }

    let result = writer.finish().unwrap();
    assert_reconciles(&result);
    let flows = session.connections().unwrap();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].packet_count, 2);
    assert_eq!(flows[0].app_protocol.as_deref(), Some("http"));
}

/// A device that announces itself by MAC alone (here a DHCP Discover that
/// is never answered) on an otherwise quiet link: no later frame moves the
/// newest timestamp on, so only the capture's own clock can close the grace
/// window. Empty batches carry that clock, and the device appears without
/// waiting for Stop.
#[test]
fn quiet_wire_still_closes_the_grace_window() {
    let ws_mac = "00:50:56:01:02:03";
    let session = Session::empty().unwrap();
    let mut writer = session.live_writer(LIVE_GRACE_SECS).unwrap();
    let devices = |session: &Session| -> Vec<_> {
        session
            .hosts()
            .unwrap()
            .into_iter()
            .filter(|h| h.mac_address == ws_mac && h.ip_address.as_deref() != Some("0.0.0.0"))
            .collect()
    };

    let discover = owned(&[(BASE_TS, dhcp_discover_frame(WS_MAC, "ENG-WS-01"))]);
    writer
        .commit_batch(Linktype::ETHERNET, &discover, BASE_TS)
        .unwrap();
    writer
        .commit_batch(Linktype::ETHERNET, &[], BASE_TS + LIVE_GRACE_SECS / 2.0)
        .unwrap();
    assert!(
        devices(&session).is_empty(),
        "still inside the window, waiting for an IP"
    );

    let expired = writer
        .commit_batch(Linktype::ETHERNET, &[], BASE_TS + LIVE_GRACE_SECS + 0.5)
        .unwrap();
    assert!(expired.checkpoint.changed(), "{expired:?}");
    let hosts = devices(&session);
    assert_eq!(hosts.len(), 1, "one MAC-only device: {hosts:?}");
    assert!(hosts[0].ip_address.is_none());
    let detail = session.host_detail(hosts[0].id).unwrap();
    assert!(detail
        .evidence
        .iter()
        .any(|e| e.kind == "hostname" && e.value == "ENG-WS-01" && e.source_protocol == "dhcp"));

    writer.finish().unwrap();
    let hosts = devices(&session);
    assert_eq!(hosts.len(), 1, "Stop adds no second one: {hosts:?}");
    assert_eq!(hosts[0].hostname.as_deref(), Some("ENG-WS-01"));
}

/// The spool a capture writes is a pcap the reader (and Wireshark) opens:
/// importing it gives the same session as importing the same frames written
/// by the test suite's own writer, and single records read back by offset.
#[test]
fn spool_round_trips_through_the_reader() {
    use purdungeon_core::live::{read_record, SpoolWriter};

    let frames = polling_capture();
    let path =
        std::env::temp_dir().join(format!("purdungeon-live-spool-{}.pcap", std::process::id()));
    let mut spool = SpoolWriter::create(&path, Linktype::ETHERNET, 65535).unwrap();
    let mut offsets = Vec::new();
    for (ts, data) in &frames {
        let seconds = ts.trunc() as u32;
        let micros = (ts.fract() * 1_000_000.0) as u32;
        offsets.push(
            spool
                .write(seconds, micros, data.len() as u32, data)
                .unwrap(),
        );
    }
    spool.flush().unwrap();

    let (from_spool, spool_result) = import_file(&path).unwrap();
    let (from_writer, writer_result) = import_bytes("live-spool", &write_pcap(&frames)).unwrap();
    assert_reconciles(&spool_result);
    assert_eq!(spool_result.packet_count, writer_result.packet_count);
    assert_eq!(spool_result.time_range, writer_result.time_range);
    assert_eq!(
        session_fingerprint(&from_spool),
        session_fingerprint(&from_writer)
    );

    let last = frames.len() - 1;
    let record = read_record(&path, offsets[last]).unwrap();
    assert_eq!(record.data, frames[last].1);
    assert_eq!(record.orig_len, frames[last].1.len() as u32);
    assert!((record.timestamp - micros(frames[last].0)).abs() < 1e-9);
    std::fs::remove_file(&path).ok();
}

/// The driver's error paths, which need no privileges: interfaces can be
/// listed, a bad name is reported as such, and a bad filter (or a lack of
/// permission, on a machine without BPF access) comes back from `start`
/// before any thread runs. On Windows without Npcap, every way in says the
/// driver is missing instead (and this binary starting at all shows that
/// `wpcap.dll` is delay-loaded). CI sets `PURDUNGEON_EXPECT_NO_NPCAP` on its
/// Npcap-less Windows runner so that path cannot pass by accident.
#[cfg(feature = "capture")]
#[test]
fn driver_reports_what_a_user_can_act_on() {
    use purdungeon_core::live::{list_interfaces, start, CaptureError, CaptureOptions};

    let expect_no_npcap = std::env::var_os("PURDUNGEON_EXPECT_NO_NPCAP").is_some();
    let listed = list_interfaces();
    if expect_no_npcap || (cfg!(windows) && matches!(listed, Err(CaptureError::DriverMissing))) {
        assert!(
            matches!(listed, Err(CaptureError::DriverMissing)),
            "{listed:?}"
        );
        let session = Session::empty().unwrap();
        let spool =
            std::env::temp_dir().join(format!("purdungeon-npcap-{}.pcap", std::process::id()));
        let options = CaptureOptions {
            interface: "anything".into(),
            filter: None,
            promiscuous: false,
        };
        let error = start(
            &options,
            session.live_writer(LIVE_GRACE_SECS).unwrap(),
            spool.clone(),
            Box::new(|_| {}),
        )
        .err()
        .expect("nothing starts without the driver");
        assert!(matches!(error, CaptureError::DriverMissing), "{error}");
        assert_eq!(error.code(), "driver-missing");
        assert!(!spool.exists());
        return;
    }

    let interfaces = listed.unwrap();
    #[cfg(target_os = "linux")]
    assert!(interfaces.iter().any(|i| i.name == "lo"), "{interfaces:?}");
    let loopback = interfaces
        .iter()
        .find(|i| i.is_loopback)
        .map_or_else(|| "lo0".into(), |i| i.name.clone());

    let session = Session::empty().unwrap();
    let spool = std::env::temp_dir().join(format!("purdungeon-driver-{}.pcap", std::process::id()));
    let missing = CaptureOptions {
        interface: "purdungeon-no-such-interface".into(),
        filter: None,
        promiscuous: false,
    };
    let error = start(
        &missing,
        session.live_writer(LIVE_GRACE_SECS).unwrap(),
        spool.clone(),
        Box::new(|_| {}),
    )
    .err()
    .expect("a nonexistent interface cannot be opened");
    assert!(
        matches!(
            error,
            CaptureError::NoSuchDevice(_) | CaptureError::PermissionDenied { .. }
        ),
        "{error}"
    );

    let bad_filter = CaptureOptions {
        interface: loopback,
        filter: Some("this is not bpf".into()),
        promiscuous: false,
    };
    let error = start(
        &bad_filter,
        session.live_writer(LIVE_GRACE_SECS).unwrap(),
        spool.clone(),
        Box::new(|_| {}),
    )
    .err()
    .expect("a bad filter cannot start a capture");
    assert!(
        matches!(
            error,
            CaptureError::BadFilter(_) | CaptureError::PermissionDenied { .. }
        ),
        "{error}"
    );
    assert_eq!(
        error.code(),
        if matches!(error, CaptureError::BadFilter(_)) {
            "bad-filter"
        } else {
            "permission-denied"
        }
    );
    assert!(
        !spool.exists(),
        "no spool is created for a capture that never started"
    );
}

/// Stop must come back promptly however quiet the interface is, and the
/// batch cadence must keep ticking meanwhile: the capture thread waits on
/// the wire itself, for at most a slice, never inside libpcap alone, which
/// on some platforms blocks until a packet arrives. Opening an interface
/// needs capture rights, so this is ignored by default; CI runs it as root
/// on Linux, and `sudo -E cargo test --features capture --test live --
/// --ignored` runs it anywhere.
#[cfg(feature = "capture")]
#[test]
#[ignore = "needs capture rights"]
fn stop_is_prompt_on_a_silent_interface() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use purdungeon_core::live::{list_interfaces, start, CaptureOptions, CaptureState};

    let loopback = list_interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.is_loopback)
        .expect("a loopback interface")
        .name;
    let session = Session::empty().unwrap();
    let spool = std::env::temp_dir().join(format!("purdungeon-silent-{}.pcap", std::process::id()));
    // Discard to discard: nothing sends that, so not one packet is read.
    let options = CaptureOptions {
        interface: loopback,
        filter: Some("udp src port 9 and udp dst port 9".into()),
        promiscuous: false,
    };
    let ticks = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&ticks);
    let mut handle = start(
        &options,
        session.live_writer(LIVE_GRACE_SECS).unwrap(),
        spool.clone(),
        Box::new(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
        }),
    )
    .unwrap();

    std::thread::sleep(Duration::from_millis(1600));
    assert!(
        ticks.load(Ordering::SeqCst) >= 2,
        "batches keep committing on a silent interface: {} ticks",
        ticks.load(Ordering::SeqCst)
    );

    let asked = Instant::now();
    let status = handle.stop().unwrap();
    let took = asked.elapsed();
    assert!(took < Duration::from_secs(2), "stop took {took:?}");
    assert_eq!(status.state, CaptureState::Stopped);
    assert_eq!(status.counts.frames_read, 0, "{status:?}");

    drop(handle);
    assert!(!spool.exists(), "dropping a capture removes its spool");
}

/// A real packet through the whole path: libpcap loaded at run time, the
/// nonblocking read and its wait, the header layout (timestamp and wire
/// length), the spool and the session. One UDP datagram over loopback,
/// filtered by its port so nothing else lands. Needs capture rights, like
/// the test above.
#[cfg(feature = "capture")]
#[test]
#[ignore = "needs capture rights"]
fn loopback_datagram_arrives_whole_and_on_time() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use purdungeon_core::live::{list_interfaces, start, CaptureOptions, CaptureState};

    let loopback = list_interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.is_loopback)
        .expect("a loopback interface")
        .name;
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = receiver.local_addr().unwrap().port();
    let session = Session::empty().unwrap();
    let spool = std::env::temp_dir().join(format!("purdungeon-loop-{}.pcap", std::process::id()));
    let frames = Arc::new(AtomicU64::new(0));
    let seen = Arc::clone(&frames);
    let mut handle = start(
        &CaptureOptions {
            interface: loopback,
            filter: Some(format!("udp dst port {port}")),
            promiscuous: false,
        },
        session.live_writer(LIVE_GRACE_SECS).unwrap(),
        spool.clone(),
        Box::new(move |status| seen.store(status.counts.frames_read as u64, Ordering::SeqCst)),
    )
    .unwrap();

    let payload = b"purdungeon loopback probe";
    let sent_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(payload, ("127.0.0.1", port)).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while frames.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = handle.stop().unwrap();
    assert_eq!(status.state, CaptureState::Stopped);
    assert_eq!(status.counts.frames_read, 1, "{status:?}");

    let page = handle.packets(0, 10, None);
    assert_eq!(page.rows.len(), 1, "{page:?}");
    let row = &page.rows[0];
    assert!(
        (row.timestamp - sent_at).abs() < 5.0,
        "stamped {} for a datagram sent at {sent_at}",
        row.timestamp
    );
    // IPv4 (20) + UDP (8) + payload, behind whatever link header loopback has.
    assert!(
        row.length as usize >= 28 + payload.len(),
        "wire length {}",
        row.length
    );
    let detail = handle.packet_detail(row.no).unwrap();
    assert!(
        format!("{detail:?}").contains(&port.to_string()),
        "{detail:?}"
    );

    drop(handle);
    assert!(!spool.exists());
}
