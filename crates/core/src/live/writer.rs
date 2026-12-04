//! Batches of live frames into the session database.
//!
//! A file import holds one transaction for the whole file and runs the
//! analysis once at the end. A live capture has no end, so the writer commits
//! every batch in a short transaction (the UI queries in between) and re-runs
//! the analysis when something it reads has changed, backing off while it is
//! slow so a long capture stays responsive.
//!
//! Pending identity facts are attributed with a grace window
//! ([`LIVE_GRACE_SECS`]) rather than at the end of the file. A device first
//! seen only by MAC (an LLDP or CDP announcement, a DHCP exchange that has
//! not completed) becomes a MAC-only device after the window; when an
//! address is later tied to that MAC first hand, the analysis makes one
//! device of the two (`identity::join_interfaces`). A file import defers
//! attribution to the end and never has the MAC-only device at all.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rusqlite::{Connection, TransactionBehavior};

use crate::analysis;
use crate::ingest::{CheckpointReport, Ingester, Linktype};
use crate::net::Cidr;
use crate::store::{schema, sources};
use crate::types::{FrameCounts, ImportResult};
use crate::CoreError;

/// How long the newest traffic keeps its DHCP and LLDP/CDP facts waiting
/// before they are attributed by MAC. A DHCP exchange completes within a
/// second or two; an LLDP sender's own IP traffic usually shows up well
/// within this.
pub const LIVE_GRACE_SECS: f64 = 5.0;

/// The analysis never runs more often than this by default ...
const ANALYSIS_MIN_INTERVAL: Duration = Duration::from_secs(2);
/// ... nor sooner than this many times its own last duration, so a capture
/// whose analysis has grown slow spends most of its time ingesting.
const ANALYSIS_BACKOFF: u32 = 5;

/// Whether an interface's netmask says something about the network around
/// it. A link-local or loopback address is in no network of the site, and a
/// mask that leaves no room for a neighbour (a point-to-point tunnel) or
/// covers everything names none either.
fn names_a_link(ip: IpAddr, network: Cidr) -> bool {
    let bits = if ip.is_ipv4() { 32 } else { 128 };
    let local = match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_unicast_link_local() || v6.is_loopback(),
    };
    !local && network.length() > 0 && network.length() < bits
}

/// One captured frame, owned so a batch can outlive the capture buffer.
#[derive(Debug, Clone)]
pub struct OwnedFrame {
    /// Epoch seconds.
    pub timestamp: f64,
    /// Length on the wire; `data` may be shorter when a snaplen cut it.
    pub orig_len: u32,
    pub data: Vec<u8>,
}

/// What one committed batch did.
#[derive(Debug, Clone)]
pub struct BatchReport {
    /// Cumulative counters for this writer's lifetime.
    pub counts: ImportResult,
    pub checkpoint: CheckpointReport,
    /// Whether roles, levels and findings were re-derived after this batch.
    pub analysed: bool,
    /// Time the session lock was held for the inserts and the checkpoint.
    pub db_ms: u32,
    /// Time the session lock was held for the analysis, when it ran.
    pub analysis_ms: u32,
}

/// Folds batches of live frames into a session.
pub struct LiveWriter {
    conn: Arc<Mutex<Connection>>,
    ingester: Ingester,
    /// This run's row in `sources`.
    source_id: i64,
    grace: f64,
    last_analysis: Option<(Instant, Duration)>,
    /// The analysis never runs more often than this.
    min_interval: Duration,
    /// Something the analysis reads changed since it last ran.
    dirty: bool,
}

fn lock(conn: &Mutex<Connection>) -> Result<MutexGuard<'_, Connection>, CoreError> {
    conn.lock().map_err(|e| CoreError::Internal(e.to_string()))
}

fn millis(elapsed: Duration) -> u32 {
    u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX)
}

impl LiveWriter {
    /// `grace_secs` is how long the newest traffic's identity facts wait
    /// before attribution (see [`LIVE_GRACE_SECS`]); `f64::INFINITY` defers
    /// everything to [`finish`](Self::finish).
    pub(crate) fn new(conn: Arc<Mutex<Connection>>, grace_secs: f64) -> Result<Self, CoreError> {
        let (ingester, source_id) = {
            let guard = lock(&conn)?;
            // A fresh session has no indexes yet; a live session keeps them,
            // because the UI queries between batches.
            schema::create_packet_indexes(&guard)?;
            // The run is a source like any file: its sightings and facts
            // are recorded against this row.
            let source_id = sources::insert_live(&guard, "live capture")?;
            (Ingester::begin(&guard, true, source_id)?, source_id)
        };
        Ok(Self {
            conn,
            ingester,
            source_id,
            grace: grace_secs,
            last_analysis: None,
            min_interval: ANALYSIS_MIN_INTERVAL,
            dirty: false,
        })
    }

    /// Name the run after the interface it reads, once that is known to
    /// have opened.
    pub fn name_source(&self, interface: &str) -> Result<(), CoreError> {
        lock(&self.conn)?.execute(
            "UPDATE sources SET label = ?1 WHERE id = ?2",
            rusqlite::params![interface, self.source_id],
        )?;
        Ok(())
    }

    /// Tell the session which addresses the capturing machine has on the
    /// interface, as its operating system lists them: `10.0.1.7`, or
    /// `10.0.1.7/22` where the netmask is known. They are one device, and
    /// that device is where the capture is taken from: known for certain,
    /// where traffic alone would take a while to show it. A netmask says how
    /// large the captured network is, which no amount of traffic does.
    pub fn set_local_addresses(&self, addresses: &[String]) -> Result<(), CoreError> {
        let guard = lock(&self.conn)?;
        let mut insert = guard.prepare_cached(
            "INSERT OR IGNORE INTO source_addresses (source_id, address, network)
             VALUES (?1, ?2, ?3)",
        )?;
        for address in addresses {
            let (address, length) = match address.split_once('/') {
                Some((address, length)) => (address, length.trim().parse::<u8>().ok()),
                None => (address.as_str(), None),
            };
            let Ok(ip) = address.trim().parse::<IpAddr>() else {
                continue;
            };
            let network = length
                .and_then(|length| Cidr::new(ip, length))
                .filter(|network| names_a_link(ip, *network));
            // Written the way hosts are, so the two compare as text.
            insert.execute(rusqlite::params![
                self.source_id,
                ip.to_string(),
                network.map(|n| n.to_string())
            ])?;
        }
        Ok(())
    }

    /// Hand over the capturing machine's own neighbour table for the
    /// interface (address and MAC), as its operating system holds it. It
    /// names the device behind a MAC the capture sees, a router above all,
    /// without waiting for that device to say so itself.
    pub fn set_neighbours(&mut self, neighbours: &[(IpAddr, [u8; 6])]) {
        self.ingester.set_neighbours(neighbours);
    }

    /// The capture never started: take its source back out of the session.
    pub fn abandon(self) {
        if let Ok(guard) = lock(&self.conn) {
            let _ = guard.execute(
                "DELETE FROM sources WHERE id = ?1",
                rusqlite::params![self.source_id],
            );
        }
    }

    /// Re-derive roles and findings at most this often (two seconds by
    /// default). The backoff on a slow analysis still applies on top.
    #[must_use]
    pub fn with_min_analysis_interval(mut self, interval: Duration) -> Self {
        self.min_interval = interval;
        self
    }

    /// Fold a batch into the session and commit it, then re-derive roles and
    /// findings if something they depend on changed and the backoff allows.
    /// The session lock is held only for those two windows.
    ///
    /// `clock` is the capture's wall clock in epoch seconds, the clock its
    /// frames are stamped with. It closes the grace window on pending
    /// identity facts while no frames arrive, so a batch may be empty and
    /// still attribute something.
    pub fn commit_batch(
        &mut self,
        linktype: Linktype,
        frames: &[OwnedFrame],
        clock: f64,
    ) -> Result<BatchReport, CoreError> {
        let started = Instant::now();
        let checkpoint = {
            let mut guard = lock(&self.conn)?;
            let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
            for frame in frames {
                self.ingester.push_frame(
                    &tx,
                    linktype,
                    &frame.data,
                    frame.orig_len,
                    frame.timestamp,
                )?;
            }
            let report = self.ingester.checkpoint_at(&tx, self.grace, clock)?;
            tx.commit()?;
            report
        };
        let db_ms = millis(started.elapsed());

        // Stays set across batches the backoff skips, so the next due one
        // catches up even if nothing new arrives by then.
        self.dirty |= checkpoint.changed();
        let mut analysed = false;
        let mut analysis_ms = 0;
        if self.dirty && self.analysis_due() {
            let took = self.run_analysis()?;
            self.last_analysis = Some((Instant::now(), took));
            self.dirty = false;
            analysed = true;
            analysis_ms = millis(took);
        }

        Ok(BatchReport {
            counts: self.ingester.result(),
            checkpoint,
            analysed,
            db_ms,
            analysis_ms,
        })
    }

    fn analysis_due(&self) -> bool {
        match self.last_analysis {
            None => true,
            Some((at, took)) => at.elapsed() >= self.min_interval.max(took * ANALYSIS_BACKOFF),
        }
    }

    /// The analysis runs inside a transaction so a reader never sees the
    /// findings table between its delete and its reinsert.
    fn run_analysis(&mut self) -> Result<Duration, CoreError> {
        let started = Instant::now();
        let mut guard = lock(&self.conn)?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let report = analysis::run(&tx, &|_| {})?;
        // The analysis found two rows to be one device and folded them. The
        // ingester's own picture of the hosts and flows names rows that are
        // gone; everything it had pending was written by the checkpoint
        // just before, so it can simply be read again.
        if report.joined > 0 || report.made > 0 {
            self.ingester.reload(&tx)?;
        }
        tx.commit()?;
        Ok(started.elapsed())
    }

    /// The capture has stopped: attribute every pending fact and re-derive
    /// everything one last time.
    pub fn finish(mut self) -> Result<ImportResult, CoreError> {
        let mut guard = lock(&self.conn)?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.ingester.checkpoint(&tx, 0.0)?;
        let result = self.ingester.result();
        sources::set_span(&tx, self.source_id, result.time_range)?;
        sources::set_frames(&tx, self.source_id, &FrameCounts::from(&result))?;
        analysis::run(&tx, &|_| {})?;
        tx.commit()?;
        Ok(result)
    }
}
