//! Evidence: one row per (device, kind, value, protocol or tool, file) fact,
//! accumulated in memory during a parse and written once at the end - the
//! same discipline as hosts and flows. Role inference and the panels read
//! these rows; no later stage looks at packets.

use std::collections::HashMap;

use rusqlite::params;

use crate::CoreError;

/// Evidence kinds. Values are free text; the kind says how to read them.
pub mod kind {
    pub const HOSTNAME: &str = "hostname";
    pub const MAC: &str = "mac";
    pub const OS: &str = "os";
    pub const VENDOR: &str = "vendor";
    pub const VENDOR_CLASS: &str = "vendor-class";
    pub const DHCP_FINGERPRINT: &str = "dhcp-fingerprint";
    pub const DOMAIN: &str = "domain";
    pub const DESCRIPTION: &str = "description";
    pub const MODEL: &str = "model";
    pub const SYS_OBJECT_ID: &str = "sysobjectid";
    pub const CAPABILITIES: &str = "capabilities";
    pub const PORT: &str = "port";
    pub const SERVICE: &str = "service";
    pub const MANAGEMENT_ADDRESS: &str = "management-address";
    pub const LOCATION: &str = "location";
    pub const CONTACT: &str = "contact";
    /// What kind of machine a scanner or an inventory says it is.
    pub const DEVICE_TYPE: &str = "device-type";
    /// A role someone stated outright (an inventory column).
    pub const ROLE: &str = "role";
    /// A Purdue level someone stated outright.
    pub const LEVEL: &str = "purdue-level";
    /// An address the device was seen at besides the one it is known by.
    pub const ADDRESS: &str = "address";
    pub const SERIAL: &str = "serial";
    /// The owner's own label for the device (an inventory's asset tag).
    pub const ASSET_TAG: &str = "asset-tag";
    pub const FIRMWARE: &str = "firmware";
    pub const CPE: &str = "cpe";
    /// The subnet an interface sits in, as the device itself reports it.
    pub const SUBNET: &str = "subnet";
    pub const VLAN: &str = "vlan";
    /// The device ran the scan or produced the table a source holds.
    pub const VANTAGE: &str = "vantage";
    /// An operating system a scanner offered as a guess. Its confidence is
    /// the scanner's own accuracy for that guess, not a trust figure: a
    /// scan lists several, and `os` is the one it settled on.
    pub const OS_GUESS: &str = "os-guess";
    /// How long the device has been up, as a scanner worked it out.
    pub const UPTIME: &str = "uptime";
    /// How many hops the device is from the scanner.
    pub const DISTANCE: &str = "distance";
    /// Whether a scan logged in to the device (`true`) or only looked at it
    /// from outside (`false`), and the protocol it logged in over.
    pub const CREDENTIALED_SCAN: &str = "credentialed-scan";
    pub const LOCAL_CHECKS: &str = "local-checks";
    /// Identifiers the machine or a management tool gives it.
    pub const BIOS_UUID: &str = "bios-uuid";
    pub const HOST_UUID: &str = "host-uuid";
    pub const EPO_GUID: &str = "epo-guid";
}

/// One thing a protocol said about a device, with how far to trust it.
#[derive(Debug, Clone, PartialEq)]
pub struct Fact {
    pub kind: &'static str,
    pub value: String,
    pub confidence: f64,
}

impl Fact {
    pub fn new(kind: &'static str, value: impl Into<String>, confidence: f64) -> Self {
        Self {
            kind,
            value: value.into(),
            confidence,
        }
    }
}

/// Push a fact unless the same kind and value is already in the list, so
/// one packet that repeats a name (A and AAAA records, say) counts once.
pub fn push_unique(facts: &mut Vec<Fact>, fact: Fact) {
    if !facts
        .iter()
        .any(|f| f.kind == fact.kind && f.value == fact.value)
    {
        facts.push(fact);
    }
}

struct Agg {
    first_seen: f64,
    last_seen: f64,
    count: i64,
    confidence: f64,
}

type Key = (i64, &'static str, String, &'static str);

/// Accumulates the facts one source contributes. Every row it writes names
/// that source, so a fact can be traced to the file that stated it.
pub(crate) struct EvidenceSink {
    source_id: i64,
    rows: HashMap<Key, Agg>,
}

impl EvidenceSink {
    pub fn new(source_id: i64) -> Self {
        Self {
            source_id,
            rows: HashMap::new(),
        }
    }

    pub fn record(&mut self, host_id: i64, source: &'static str, fact: Fact, timestamp: f64) {
        let key = (host_id, fact.kind, fact.value, source);
        match self.rows.get_mut(&key) {
            Some(agg) => {
                agg.first_seen = agg.first_seen.min(timestamp);
                agg.last_seen = agg.last_seen.max(timestamp);
                agg.count += 1;
                agg.confidence = agg.confidence.max(fact.confidence);
            }
            None => {
                self.rows.insert(
                    key,
                    Agg {
                        first_seen: timestamp,
                        last_seen: timestamp,
                        count: 1,
                        confidence: fact.confidence,
                    },
                );
            }
        }
    }

    pub fn record_all(
        &mut self,
        host_id: i64,
        source: &'static str,
        facts: Vec<Fact>,
        timestamp: f64,
    ) {
        for fact in facts {
            self.record(host_id, source, fact, timestamp);
        }
    }

    /// Write every accumulated row, merging into rows an earlier capture or
    /// checkpoint already stored, and start afresh so the next flush only
    /// adds what was seen since. Rows are written in key order so ids are
    /// stable. Returns how many rows were written.
    pub fn flush(&mut self, conn: &rusqlite::Connection) -> Result<usize, CoreError> {
        let mut keys: Vec<&Key> = self.rows.keys().collect();
        keys.sort();
        let mut stmt = conn.prepare_cached(
            "INSERT INTO evidence
                (host_id, kind, value, source_protocol, first_seen, last_seen, confidence, count,
                 source_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(host_id, kind, value, source_protocol, source_id) DO UPDATE SET
                first_seen = MIN(first_seen, excluded.first_seen),
                last_seen = MAX(last_seen, excluded.last_seen),
                confidence = MAX(confidence, excluded.confidence),
                count = count + excluded.count",
        )?;
        for key in keys {
            let agg = &self.rows[key];
            stmt.execute(params![
                key.0,
                key.1,
                key.2,
                key.3,
                agg.first_seen,
                agg.last_seen,
                agg.confidence,
                agg.count,
                self.source_id
            ])?;
        }
        let written = self.rows.len();
        self.rows.clear();
        Ok(written)
    }
}
