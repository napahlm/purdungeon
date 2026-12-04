//! Folding a [`Survey`] into the session: scan results, neighbour tables and
//! inventories, which describe devices rather than carry their traffic.
//!
//! Three things happen here that a capture never needs:
//!
//! - **Identity.** A record is matched to a device the session already has,
//!   MAC first, then address, then name (see [`Fold::place`]). The same
//!   device seen by several sources ends up as one row.
//! - **Provenance.** Every sighting, fact, open port and traced hop is
//!   written against the file's row in `sources`, so it can be traced to
//!   the tool and file that said it and taken out again with them.
//! - **Restraint.** Nothing here writes a conversation. A scan proves a port
//!   answers, not that anyone talks to it; open ports go to `services` and
//!   traced routes to `route_hops`.

use std::collections::{HashMap, HashSet};
use std::hash::Hasher;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::AtomicU64;

use rusqlite::{params, Connection, TransactionBehavior};

use crate::analysis::ports;
use crate::formats::model::{Device, Service, Survey};
use crate::formats::text::{is_device_address, is_shared_mac, parse_mac};
use crate::formats::{self, Format, ReadContext};
use crate::ingest::evidence::kind;
use crate::ingest::ingester::format_mac;
use crate::oui;
use crate::store::identity::{self, OWN_MAC_CONFIDENCE};
use crate::store::scans::{self, FindingWriter};
use crate::store::sources::{self, NewSource, RunInfo};
use crate::types::{ImportResult, Imported, LinkLayerCounts, SkippedPackets, SourceSummary};
use crate::CoreError;

/// A MAC that several records of one file carry as their own is not one
/// interface but something answering for many addresses: a router doing
/// proxy ARP, a NAT gateway, a load balancer. One IPv4 address per MAC is
/// the rule; IPv6 gives an interface a handful.
const MAX_V4_PER_MAC: usize = 1;
const MAX_V6_PER_MAC: usize = 4;

/// A MAC seen in passing (another interface of a multi-homed machine, or
/// one that fronts for several addresses): worth keeping, not an identity.
const WEAK_MAC_CONFIDENCE: f64 = 0.5;

/// A hop named by a traceroute: reverse DNS for a router's interface.
const HOP_NAME_CONFIDENCE: f64 = 0.6;

/// Names that identify nothing.
const GENERIC_NAMES: &[&str] = &["localhost", "unknown", "none", "n/a", "default"];

/// A name as two sources would agree on it: lower case, and only the host
/// part of a fully qualified name. `None` for names too generic to match on.
fn name_key(name: &str) -> Option<String> {
    let lower = name.trim().trim_end_matches('.').to_lowercase();
    if lower.parse::<IpAddr>().is_ok() {
        return None;
    }
    let host = if lower.contains(' ') {
        lower.as_str()
    } else {
        lower.split('.').next().unwrap_or(&lower)
    };
    (host.len() >= 3 && !GENERIC_NAMES.contains(&host)).then(|| host.to_string())
}

/// What the session knows about who is who, kept current while a survey is
/// folded in so that later records of the same file see earlier ones.
#[derive(Default)]
struct Known {
    /// Every address a device is known at, further addresses included.
    by_ip: HashMap<IpAddr, i64>,
    /// Devices known only by their MAC.
    mac_only: HashMap<[u8; 6], i64>,
    /// Hosts first-hand evidence says own a MAC (ARP, DHCP, LLDP/CDP, or a
    /// scan or table that asked).
    own_mac: HashMap<[u8; 6], Vec<i64>>,
    /// The MACs first-hand evidence binds to a host's *address*. LLDP and
    /// CDP are left out: a switch announces a port's MAC, not the one its
    /// management address answers ARP with.
    bound_macs: HashMap<i64, Vec<[u8; 6]>>,
    /// Name key to hosts, and the same for devices that have no address.
    names: HashMap<String, Vec<i64>>,
    addressless: HashSet<i64>,
}

fn push_unique<T: PartialEq>(list: &mut Vec<T>, value: T) {
    if !list.contains(&value) {
        list.push(value);
    }
}

impl Known {
    fn load(conn: &Connection) -> Result<Self, CoreError> {
        let mut known = Self::default();
        let mut stmt = conn.prepare("SELECT id, ip_address, mac_address FROM hosts")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (id, ip, mac) = row?;
            if let Some(ip) = ip {
                known.by_ip.insert(identity::parse_stored_ip(&ip)?, id);
            } else {
                known.addressless.insert(id);
                if let Some(mac) = parse_mac(&mac) {
                    known.mac_only.insert(mac, id);
                }
            }
        }
        let mut stmt = conn.prepare("SELECT address, host_id FROM host_addresses")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (address, id) = row?;
            known
                .by_ip
                .entry(identity::parse_stored_ip(&address)?)
                .or_insert(id);
        }
        let mut stmt = conn.prepare(
            "SELECT host_id, kind, value, source_protocol FROM evidence
             WHERE (kind = 'mac' AND confidence >= ?1) OR kind = 'hostname'
             ORDER BY id",
        )?;
        let rows = stmt.query_map(params![OWN_MAC_CONFIDENCE], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (id, kind, value, protocol) = row?;
            if kind == "hostname" {
                known.learn_name(id, &value);
            } else if let Some(mac) = parse_mac(&value) {
                known.learn_mac(id, mac, binds_address(&protocol));
            }
        }
        Ok(known)
    }

    fn learn_name(&mut self, id: i64, name: &str) {
        if let Some(key) = name_key(name) {
            push_unique(self.names.entry(key).or_default(), id);
        }
    }

    fn learn_mac(&mut self, id: i64, mac: [u8; 6], binds: bool) {
        push_unique(self.own_mac.entry(mac).or_default(), id);
        if binds {
            push_unique(self.bound_macs.entry(id).or_default(), mac);
        }
    }

    /// Whether `host`'s address is bound to MACs and `mac` is not one of
    /// them: the address has been two different interfaces.
    fn conflicts(&self, host: i64, mac: [u8; 6]) -> bool {
        self.bound_macs
            .get(&host)
            .is_some_and(|macs| !macs.is_empty() && !macs.contains(&mac))
    }

    /// Whether two hosts are bound to different MACs, so that a file
    /// listing both addresses for one device does not make them one.
    fn differ(&self, a: i64, b: i64) -> bool {
        match (self.bound_macs.get(&a), self.bound_macs.get(&b)) {
            (Some(x), Some(y)) => {
                !x.is_empty() && !y.is_empty() && !x.iter().any(|m| y.contains(m))
            }
            _ => false,
        }
    }

    /// Host `gone` has been merged into `kept`: point everything at `kept`.
    fn rekey(&mut self, gone: i64, kept: i64) {
        for id in self.by_ip.values_mut() {
            if *id == gone {
                *id = kept;
            }
        }
        self.mac_only.retain(|_, id| *id != gone);
        self.addressless.remove(&gone);
        for ids in self.own_mac.values_mut().chain(self.names.values_mut()) {
            let mut renamed = Vec::with_capacity(ids.len());
            for id in ids.drain(..) {
                push_unique(&mut renamed, if id == gone { kept } else { id });
            }
            *ids = renamed;
        }
        if let Some(macs) = self.bound_macs.remove(&gone) {
            let list = self.bound_macs.entry(kept).or_default();
            for mac in macs {
                push_unique(list, mac);
            }
        }
    }
}

/// Whether `mac` evidence from this protocol ties the MAC to the host's
/// address, as opposed to naming some interface of the device.
pub(crate) fn binds_address(protocol: &str) -> bool {
    !matches!(protocol, "lldp" | "cdp" | "announcement" | "ethernet")
}

/// Which MACs in a survey stand for many addresses, and which records are
/// one interface listed more than once.
fn fronting_macs(devices: &[Device]) -> HashSet<[u8; 6]> {
    let mut counts: HashMap<[u8; 6], (usize, usize)> = HashMap::new();
    for device in devices {
        let Some(mac) = device.macs.first() else {
            continue;
        };
        let entry = counts.entry(*mac).or_default();
        match device.addresses.first() {
            Some(IpAddr::V4(_)) => entry.0 += 1,
            Some(IpAddr::V6(_)) => entry.1 += 1,
            None => {}
        }
    }
    counts
        .into_iter()
        .filter(|(_, (v4, v6))| *v4 > MAX_V4_PER_MAC || *v6 > MAX_V6_PER_MAC)
        .map(|(mac, _)| mac)
        .collect()
}

/// Records that are one device become one record: those that share a MAC
/// which is one interface (an IPv4 address and its IPv6 ones in a neighbour
/// table), and those a file marks as where it was taken from. With them
/// comes, for each record given, which of the records returned it is part
/// of: a file's findings are about its records.
fn coalesce(devices: &[Device], fronting: &HashSet<[u8; 6]>) -> (Vec<Device>, Vec<usize>) {
    let mut out: Vec<Device> = Vec::with_capacity(devices.len());
    let mut became: Vec<usize> = Vec::with_capacity(devices.len());
    let mut by_mac: HashMap<[u8; 6], usize> = HashMap::new();
    let mut vantage: Option<usize> = None;
    for device in devices {
        // A file is taken on one machine: a router lists each of its own
        // interfaces in its ARP table, a scanner may answer for more than
        // one of its addresses.
        if device.is_vantage {
            if let Some(index) = vantage {
                out[index].absorb(device.clone());
                became.push(index);
                continue;
            }
            vantage = Some(out.len());
        }
        let identity = device
            .macs
            .first()
            .filter(|mac| !fronting.contains(*mac) && !is_shared_mac(**mac));
        if let Some(index) = identity.and_then(|mac| by_mac.get(mac).copied()) {
            out[index].absorb(device.clone());
            became.push(index);
        } else {
            if let Some(mac) = identity {
                by_mac.insert(*mac, out.len());
            }
            became.push(out.len());
            out.push(device.clone());
        }
    }
    // The address the device is known by: IPv4 before IPv6.
    for device in &mut out {
        device.addresses.sort_by_key(|ip| u8::from(ip.is_ipv6()));
    }
    (out, became)
}

/// One survey being folded into the session.
struct Fold<'a> {
    conn: &'a Connection,
    known: Known,
    source_id: i64,
    tool: &'static str,
    label: &'a str,
    fronting: HashSet<[u8; 6]>,
    /// The time to give a record that carries none.
    stamp: (f64, f64),
    devices: usize,
    new_devices: usize,
    services: usize,
    /// Records that name a device no source has an address or MAC for.
    unplaced: usize,
    vantage_set: bool,
    /// Devices this fold joined into others, by the one each became: a
    /// record placed on a device that a later record merged away is on the
    /// device that took it in.
    joined: HashMap<i64, i64>,
}

impl Fold<'_> {
    fn insert_host(
        &mut self,
        ip: Option<IpAddr>,
        mac: Option<[u8; 6]>,
        seen: (f64, f64),
    ) -> Result<i64, CoreError> {
        let vendor = mac.and_then(|m| oui::lookup_vendor(&m));
        self.conn
            .prepare_cached(
                "INSERT INTO hosts (mac_address, ip_address, vendor, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![
                format_mac(mac.as_ref()),
                ip.map(|ip| ip.to_string()),
                vendor,
                seen.0,
                seen.1
            ])?;
        let id = self.conn.last_insert_rowid();
        match (ip, mac) {
            (Some(ip), _) => {
                self.known.by_ip.insert(ip, id);
            }
            (None, Some(mac)) => {
                self.known.mac_only.insert(mac, id);
                self.known.addressless.insert(id);
            }
            (None, None) => {}
        }
        self.new_devices += 1;
        Ok(id)
    }

    fn merge(&mut self, keep: i64, absorb: i64) -> Result<(), CoreError> {
        identity::merge_hosts(self.conn, keep, absorb)?;
        self.known.rekey(absorb, keep);
        if keep != absorb {
            self.joined.insert(absorb, keep);
        }
        Ok(())
    }

    /// The device `host` is now, after whatever joins came later.
    fn current(&self, mut host: i64) -> i64 {
        while let Some(kept) = self.joined.get(&host) {
            host = *kept;
        }
        host
    }

    /// Make `address` one of `host`'s: its own if it has none yet, a
    /// further address otherwise.
    fn give_address(&mut self, host: i64, address: IpAddr) -> Result<(), CoreError> {
        if self.known.by_ip.contains_key(&address) {
            return Ok(());
        }
        identity::give_address(self.conn, host, &address.to_string())?;
        self.known.by_ip.insert(address, host);
        if self.known.addressless.remove(&host) {
            self.known.mac_only.retain(|_, id| *id != host);
        }
        Ok(())
    }

    /// The MAC that identifies a record's device, if it has one: its first
    /// MAC, unless that MAC is shared or fronts for several addresses.
    fn identity_mac(&self, device: &Device) -> Option<[u8; 6]> {
        device
            .macs
            .first()
            .copied()
            .filter(|mac| !is_shared_mac(*mac) && !self.fronting.contains(mac))
    }

    /// Find the device a record describes, or add it. The order is the
    /// order of trust:
    ///
    /// 1. **MAC.** A device already known only by this MAC is the same
    ///    device, now with an address - unless that address belongs to a
    ///    host bound to a different MAC, in which case the address has
    ///    changed hands and the two stay apart.
    /// 2. **Address.** A host at one of the record's addresses is the same
    ///    device; a host that owns the record's MAC at another address is
    ///    the same interface, moved or dual-stacked, and the two merge.
    /// 3. **MAC at another address**, when none of the record's addresses
    ///    is known: the device gains the address.
    /// 4. **Name**, only to join a side that has no address: a switch heard
    ///    in LLDP with its name, found by a scan under the same name.
    ///
    /// `None` when the record cannot be placed: it has neither an address
    /// nor a MAC, and no known device carries its name.
    fn place(&mut self, device: &Device, seen: (f64, f64)) -> Result<Option<i64>, CoreError> {
        let mac = self.identity_mac(device);
        let mut at_address: Vec<i64> = Vec::new();
        for address in &device.addresses {
            if let Some(id) = self.known.by_ip.get(address) {
                push_unique(&mut at_address, *id);
            }
        }

        if let Some(known_by_mac) = mac.and_then(|m| self.known.mac_only.get(&m).copied()) {
            let Some(&host) = at_address.first() else {
                return Ok(Some(known_by_mac));
            };
            if mac.is_some_and(|m| self.known.conflicts(host, m)) {
                return Ok(Some(known_by_mac));
            }
            self.merge(host, known_by_mac)?;
            return Ok(Some(host));
        }

        if let Some(&host) = at_address.first() {
            for &other in &at_address[1..] {
                if !self.known.differ(host, other) {
                    self.merge(host, other)?;
                }
            }
            return self.join_moved_interface(host, mac).map(Some);
        }

        if let Some(owner) = mac.and_then(|m| self.sole_owner(m)) {
            return Ok(Some(owner));
        }
        if let Some(named) = self.by_name(device) {
            return Ok(Some(named));
        }
        if device.addresses.is_empty() && mac.is_none() {
            return Ok(None);
        }
        self.insert_host(device.addresses.first().copied(), mac, seen)
            .map(Some)
    }

    /// The one host that owns `mac`, if exactly one does.
    fn sole_owner(&self, mac: [u8; 6]) -> Option<i64> {
        match self.known.own_mac.get(&mac).map(Vec::as_slice) {
            Some([only]) => Some(*only),
            _ => None,
        }
    }

    /// `host` is at the record's address. If the record's MAC is owned by
    /// one other host and does not contradict `host`'s own, the two rows
    /// are one interface seen at two addresses: merge them, keeping the
    /// older row.
    fn join_moved_interface(&mut self, host: i64, mac: Option<[u8; 6]>) -> Result<i64, CoreError> {
        let Some(mac) = mac else {
            return Ok(host);
        };
        let Some(owner) = self.sole_owner(mac).filter(|owner| *owner != host) else {
            return Ok(host);
        };
        if self.known.conflicts(host, mac) {
            return Ok(host);
        }
        let (keep, absorb) = (host.min(owner), host.max(owner));
        self.merge(keep, absorb)?;
        Ok(keep)
    }

    /// A known device with the record's name, when the name can decide:
    /// exactly one device carries it, and one of the two sides has no
    /// address to go by.
    fn by_name(&self, device: &Device) -> Option<i64> {
        let mut found: Vec<i64> = Vec::new();
        for claim in device.claims.iter().filter(|c| c.kind == kind::HOSTNAME) {
            let Some(key) = name_key(&claim.value) else {
                continue;
            };
            for id in self.known.names.get(&key).into_iter().flatten() {
                if device.addresses.is_empty() || self.known.addressless.contains(id) {
                    push_unique(&mut found, *id);
                }
            }
        }
        match found.as_slice() {
            [only] => Some(*only),
            _ => None,
        }
    }

    fn put_evidence(
        &self,
        host: i64,
        kind: &str,
        value: &str,
        protocol: &str,
        confidence: f64,
        seen: (f64, f64),
    ) -> Result<(), CoreError> {
        self.conn
            .prepare_cached(
                "INSERT INTO evidence
                    (host_id, kind, value, source_protocol, first_seen, last_seen, confidence,
                     count, source_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)
                 ON CONFLICT(host_id, kind, value, source_protocol, source_id) DO UPDATE SET
                    first_seen = MIN(first_seen, excluded.first_seen),
                    last_seen = MAX(last_seen, excluded.last_seen),
                    confidence = MAX(confidence, excluded.confidence)",
            )?
            .execute(params![
                host,
                kind,
                value,
                protocol,
                seen.0,
                seen.1,
                confidence,
                self.source_id
            ])?;
        Ok(())
    }

    fn sight(&self, host: i64, seen: (f64, f64)) -> Result<(), CoreError> {
        sources::sight(self.conn, host, self.source_id, seen.0, seen.1)?;
        self.conn
            .prepare_cached(
                "UPDATE hosts SET first_seen = MIN(first_seen, ?1), last_seen = MAX(last_seen, ?2)
                 WHERE id = ?3",
            )?
            .execute(params![seen.0, seen.1, host])?;
        Ok(())
    }

    fn put_service(
        &mut self,
        host: i64,
        service: &Service,
        seen: (f64, f64),
    ) -> Result<(), CoreError> {
        let app_protocol =
            ports::protocol_for_service(service.port, service.name.as_deref(), service.confidence);
        self.conn
            .prepare_cached(
                "INSERT INTO services
                    (host_id, source_id, port, transport, name, app_protocol, product, version,
                     extra, confidence, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(host_id, source_id, port, transport) DO UPDATE SET
                    name = COALESCE(name, excluded.name),
                    app_protocol = COALESCE(app_protocol, excluded.app_protocol),
                    product = COALESCE(product, excluded.product),
                    version = COALESCE(version, excluded.version),
                    extra = COALESCE(extra, excluded.extra),
                    confidence = MAX(confidence, excluded.confidence),
                    first_seen = MIN(first_seen, excluded.first_seen),
                    last_seen = MAX(last_seen, excluded.last_seen)",
            )?
            .execute(params![
                host,
                self.source_id,
                service.port,
                service.transport.name(),
                service.name,
                app_protocol,
                service.product,
                service.version,
                service.extra,
                service.confidence,
                seen.0,
                seen.1
            ])?;
        self.services += 1;
        Ok(())
    }

    /// The host at `address`, added if no source has seen it yet. A hop on
    /// a traced route and the machine a scan ran from are devices even when
    /// nothing else in the file describes them.
    fn host_at(&mut self, address: IpAddr, seen: (f64, f64)) -> Result<i64, CoreError> {
        let id = match self.known.by_ip.get(&address) {
            Some(id) => *id,
            None => self.insert_host(Some(address), None, seen)?,
        };
        self.sight(id, seen)?;
        Ok(id)
    }

    fn put_route(
        &mut self,
        target: i64,
        device: &Device,
        seen: (f64, f64),
    ) -> Result<(), CoreError> {
        for hop in &device.route {
            let Some(address) = hop.address.filter(|a| is_device_address(*a)) else {
                continue;
            };
            let hop_host = if device.addresses.contains(&address) {
                target
            } else {
                let id = self.host_at(address, seen)?;
                if let Some(name) = hop.name.as_deref() {
                    self.put_evidence(
                        id,
                        kind::HOSTNAME,
                        name,
                        self.tool,
                        HOP_NAME_CONFIDENCE,
                        seen,
                    )?;
                    self.known.learn_name(id, name);
                }
                id
            };
            self.conn
                .prepare_cached(
                    "INSERT OR IGNORE INTO route_hops
                        (source_id, target_host_id, ttl, hop_host_id, rtt_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?
                .execute(params![
                    self.source_id,
                    target,
                    i64::from(hop.ttl),
                    hop_host,
                    hop.rtt_ms
                ])?;
        }
        Ok(())
    }

    /// Note that `host` is where this file's scan or table was taken from.
    /// The first one a file names is the one its routes start at.
    fn mark_vantage(
        &mut self,
        host: i64,
        address: Option<IpAddr>,
        seen: (f64, f64),
    ) -> Result<(), CoreError> {
        self.put_evidence(host, kind::VANTAGE, self.label, self.tool, 1.0, seen)?;
        if !self.vantage_set {
            self.conn.execute(
                "UPDATE sources SET vantage_host_id = ?1, vantage_address = ?2 WHERE id = ?3",
                params![host, address.map(|a| a.to_string()), self.source_id],
            )?;
            self.vantage_set = true;
        }
        Ok(())
    }

    /// Record the MACs a record names for its device. The interface the
    /// record's address sits on is first-hand; any further ones (other
    /// adapters of a multi-homed machine, a MAC that fronts for several
    /// addresses) are kept without being treated as an identity.
    fn put_macs(&mut self, host: i64, device: &Device, seen: (f64, f64)) -> Result<(), CoreError> {
        let identity = self.identity_mac(device);
        for mac in device.macs.iter().filter(|m| !is_shared_mac(**m)) {
            let first_hand = identity == Some(*mac);
            let confidence = if first_hand {
                OWN_MAC_CONFIDENCE
            } else {
                WEAK_MAC_CONFIDENCE
            };
            let text = format_mac(Some(mac));
            self.put_evidence(host, kind::MAC, &text, self.tool, confidence, seen)?;
            if first_hand {
                self.known.learn_mac(host, *mac, true);
            }
        }
        Ok(())
    }

    /// What scripts printed about the device and about each of its ports.
    fn put_scripts(&self, host: i64, device: &Device) -> Result<(), CoreError> {
        for script in &device.scripts {
            scans::put_script(self.conn, host, self.source_id, 0, "", script)?;
        }
        for service in &device.services {
            for script in &service.scripts {
                scans::put_script(
                    self.conn,
                    host,
                    self.source_id,
                    service.port,
                    service.transport.name(),
                    script,
                )?;
            }
        }
        Ok(())
    }

    /// Fold one record in. Returns the device it was placed on, or `None`
    /// for a record that could not be placed.
    fn fold_device(&mut self, device: &Device) -> Result<Option<i64>, CoreError> {
        let seen = device.seen.unwrap_or(self.stamp);
        let Some(host) = self.place(device, seen)? else {
            self.unplaced += 1;
            return Ok(None);
        };
        self.devices += 1;
        self.sight(host, seen)?;

        // Addresses the record lists that the device is not yet known at.
        // One that belongs to a different device (the address changed
        // hands) is noted as where this source saw it, nothing more.
        for address in &device.addresses {
            match self.known.by_ip.get(address) {
                None => self.give_address(host, *address)?,
                Some(owner) if *owner != host => {
                    let text = address.to_string();
                    self.put_evidence(
                        host,
                        kind::ADDRESS,
                        &text,
                        self.tool,
                        OWN_MAC_CONFIDENCE,
                        seen,
                    )?;
                }
                Some(_) => {}
            }
        }
        self.put_macs(host, device, seen)?;
        for claim in &device.claims {
            let protocol = match &claim.via {
                Some(via) => format!("{}:{via}", self.tool),
                None => self.tool.to_string(),
            };
            self.put_evidence(
                host,
                claim.kind,
                claim.value.trim(),
                &protocol,
                claim.confidence,
                seen,
            )?;
            if claim.kind == kind::HOSTNAME {
                self.known.learn_name(host, &claim.value);
            }
        }
        for service in &device.services {
            self.put_service(host, service, seen)?;
        }
        self.put_scripts(host, device)?;
        self.put_route(host, device, seen)?;
        if device.is_vantage {
            self.mark_vantage(host, device.addresses.first().copied(), seen)?;
        }
        Ok(Some(host))
    }
}

/// What folding a survey in did.
struct Folded {
    devices: usize,
    new_devices: usize,
    services: usize,
    unplaced: usize,
    /// For each device of the survey, in its order, the device of the
    /// session it is; `None` for one that could not be placed.
    hosts: Vec<Option<i64>>,
}

/// Fold `survey` into the session as source `source_id`.
fn fold(
    conn: &Connection,
    survey: &Survey,
    source_id: i64,
    label: &str,
    file_time: f64,
) -> Result<Folded, CoreError> {
    let from = survey.run.started.unwrap_or(file_time);
    let stamp = (from, survey.run.finished.unwrap_or(from).max(from));
    let fronting = fronting_macs(&survey.devices);
    let (devices, became) = coalesce(&survey.devices, &fronting);
    let mut fold = Fold {
        conn,
        known: Known::load(conn)?,
        source_id,
        tool: survey.format.tool(),
        label,
        fronting,
        stamp,
        devices: 0,
        new_devices: 0,
        services: 0,
        unplaced: 0,
        vantage_set: false,
        joined: HashMap::new(),
    };
    let mut placed: Vec<Option<i64>> = Vec::with_capacity(devices.len());
    for device in &devices {
        placed.push(fold.fold_device(device)?);
    }
    // A vantage point the file names without describing (Nessus's
    // "Scanner IP") is still a machine on the network.
    for address in &survey.run.vantage {
        if is_device_address(*address)
            && !devices
                .iter()
                .any(|d| d.is_vantage && d.addresses.contains(address))
        {
            let host = fold.host_at(*address, stamp)?;
            fold.mark_vantage(host, Some(*address), stamp)?;
        }
    }
    sources::set_counts(conn, source_id, fold.devices, fold.services)?;
    let hosts = became
        .iter()
        .map(|record| placed[*record].map(|host| fold.current(host)))
        .collect();
    Ok(Folded {
        devices: fold.devices,
        new_devices: fold.new_devices,
        services: fold.services,
        unplaced: fold.unplaced,
        hosts,
    })
}

fn modified_time(path: &Path) -> f64 {
    let modified = std::fs::metadata(path).and_then(|m| m.modified());
    modified
        .ok()
        .or_else(|| Some(std::time::SystemTime::now()))
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0.0, |d| d.as_secs_f64())
}

/// A key for a file whose format records no run of its own: the same bytes
/// dropped twice are the same source.
fn content_key(format: Format, path: &Path) -> Result<String, CoreError> {
    let file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let hash = content_hash(file, len)?;
    Ok(format!("file|{}|{len}|{hash:016x}", format.id()))
}

/// The hash a byte slice holding all of `source` has, which is its length
/// and then its bytes, made a piece at a time: a report of hundreds of
/// megabytes is keyed without being held in memory. `len` is how many
/// bytes `source` will give.
fn content_hash(mut source: impl std::io::Read, len: u64) -> Result<u64, CoreError> {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    hasher.write_usize(len as usize);
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let read = source.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        hasher.write(&chunk[..read]);
    }
    Ok(hasher.finish())
}

fn session_totals(conn: &Connection) -> Result<(usize, usize), CoreError> {
    let count = |table: &str| -> Result<usize, CoreError> {
        let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
        Ok(n as usize)
    };
    Ok((count("hosts")?, count("connections")?))
}

fn outcome(conn: &Connection, source: SourceSummary) -> Result<Imported, CoreError> {
    let (host_count, connection_count) = session_totals(conn)?;
    Ok(Imported {
        frames: ImportResult {
            frames_read: 0,
            packet_count: 0,
            decoded: LinkLayerCounts::default(),
            skipped: SkippedPackets::default(),
            host_count,
            connection_count,
            time_range: (0.0, 0.0),
        },
        source,
    })
}

/// Decide what a file is to the source `same`, which the session already
/// has from the same run of the tool. `own` is the row the file was read
/// into. Returns the row its devices are to be folded in under, or `None`
/// when the session already has all of it and nothing of the file is kept
/// (`summary` then says which file covers it).
///
/// The richer file wins: a poorer or equal one adds nothing, a richer one
/// takes the poorer one's place. The exception is the same file as an
/// older build read it, which kept less of it than there is to keep: the
/// file is then read again into the row it already has, so the name the
/// user gave it, its place in the list and whether it is hidden stay as
/// they are. Its devices are found again by address and MAC, and what was
/// not kept before is added.
fn settle_same_run(
    tx: &Connection,
    same: sources::SameRun,
    format: Format,
    own: i64,
    has_devices: bool,
    summary: &mut SourceSummary,
) -> Result<Option<i64>, CoreError> {
    let known_richness = same.format.map_or(0, |f| f.info().richness);
    let outdated = same.format == Some(format) && same.reader < sources::READER;
    if known_richness >= format.info().richness && !outdated {
        summary.duplicate_of = Some(same.label);
        return Ok(None);
    }
    if outdated && has_devices {
        scans::adopt(tx, own, same.id)?;
        sources::discard(tx, own)?;
        sources::set_reader(tx, same.id)?;
        summary.notes.push(
            "This file was already in the project, read by an older purdungeon that kept less \
             of it. It was read again: what it says beyond devices and open ports is now there \
             too."
                .to_string(),
        );
        return Ok(Some(same.id));
    }
    sources::remove(tx, same.id)?;
    summary.replaced = Some(same.label);
    Ok(Some(own))
}

/// Read a scan result, table or inventory and fold it into the session. The
/// whole file is one transaction: a failure leaves the session as it was.
///
/// When the session already holds the same tool run from another of its
/// output files, the richer file wins: a poorer one arriving later adds
/// nothing and says which file covers it, a richer one takes the poorer
/// one's place.
///
/// The file's row in `sources` is written before the file is read. What a
/// vulnerability scan found is too much to hold until the end, so it is
/// written as it is read, and every row of it names its source; what the
/// row says of the run is filled in afterwards. A file that turns out to
/// add nothing takes the row back out with it.
pub fn import(
    path: &Path,
    format: Format,
    conn: &mut Connection,
    progress: &AtomicU64,
) -> Result<Imported, CoreError> {
    let file_time = modified_time(path);
    let label = sources::label_for(path);
    let info = format.info();

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let source_id = sources::insert(
        &tx,
        &NewSource {
            kind: info.kind,
            format: info.id,
            tool: info.tool,
            tool_version: None,
            label: &label,
            path: path.to_str(),
            args: None,
            run_key: None,
            started: Some(file_time),
            finished: Some(file_time),
            time_known: false,
        },
    )?;
    let mut survey = formats::read(
        format,
        path,
        &ReadContext {
            progress,
            file_time,
        },
        &mut FindingWriter::new(&tx, source_id),
    )?;
    let run_key = match survey.run.key.take() {
        Some(key) => key,
        None => content_key(format, path)?,
    };
    let mut summary = SourceSummary {
        id: None,
        format: info.id.to_string(),
        format_label: info.label.to_string(),
        kind: info.kind.id().to_string(),
        tool: info.tool.to_string(),
        devices: 0,
        new_devices: 0,
        services: 0,
        skipped: survey.skipped,
        duplicate_of: None,
        replaced: None,
        notes: std::mem::take(&mut survey.notes),
    };

    let alias = survey.run.alias.as_deref();
    let mut source_id = source_id;
    if let Some(same) = sources::find_run(&tx, &run_key, alias, info.id)? {
        let has_devices = !survey.devices.is_empty();
        match settle_same_run(&tx, same, format, source_id, has_devices, &mut summary)? {
            Some(id) => source_id = id,
            // Nothing of this file is kept: the transaction goes unfinished,
            // and with it the file's row and everything read into it.
            None => return outcome(&tx, summary),
        }
    }
    if survey.devices.is_empty() {
        sources::discard(&tx, source_id)?;
        tx.commit()?;
        return outcome(conn, summary);
    }
    sources::set_run(
        &tx,
        source_id,
        &RunInfo {
            tool_version: survey.run.tool_version.as_deref(),
            args: survey.run.args.as_deref(),
            run_key: &run_key,
            run_alias: alias,
            started: survey.run.started.or(Some(file_time)),
            finished: survey
                .run
                .finished
                .or(survey.run.started)
                .or(Some(file_time)),
            time_known: survey.run.started.is_some(),
        },
    )?;
    let folded = fold(&tx, &survey, source_id, &label, file_time)?;
    scans::place_findings(&tx, source_id, &survey.records, &folded.hosts)?;
    summary.id = Some(source_id);
    summary.devices = folded.devices;
    summary.new_devices = folded.new_devices;
    summary.services = folded.services;
    let unplaced = folded.unplaced;
    if unplaced > 0 {
        summary.skipped.empty += unplaced;
        summary.notes.push(format!(
            "{unplaced} record{} only a name that no other source has an address for, \
             and could not be placed.",
            if unplaced == 1 { " has" } else { "s have" }
        ));
    }
    tx.commit()?;
    outcome(conn, summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_compare_by_host_part() {
        assert_eq!(name_key("SW-CORE.plant.example."), Some("sw-core".into()));
        assert_eq!(name_key("sw-core"), Some("sw-core".into()));
        assert_eq!(name_key("SIMATIC 300(1)"), Some("simatic 300(1)".into()));
        assert_eq!(name_key("localhost"), None);
        assert_eq!(name_key("pc"), None);
        assert_eq!(name_key("192.168.10.1"), None);
    }

    fn at(address: &str, mac: [u8; 6]) -> Device {
        let mut device = Device::at(address.parse().unwrap());
        device.add_mac(mac);
        device
    }

    #[test]
    fn a_mac_answering_for_many_addresses_is_not_an_identity() {
        let router = [0x00, 0x1e, 0x14, 0, 0, 1];
        let nic = [0x00, 0x1b, 0x1b, 4, 5, 6];
        let devices = vec![
            at("192.168.10.1", router),
            at("192.168.10.2", router),
            at("192.168.10.3", router),
            at("192.168.10.50", nic),
            at("fe80::21b:1bff:fe04:506", nic),
        ];
        let fronting = fronting_macs(&devices);
        assert!(fronting.contains(&router));
        assert!(!fronting.contains(&nic));
        let (merged, became) = coalesce(&devices, &fronting);
        assert_eq!(merged.len(), 4, "the dual-stacked interface is one device");
        assert_eq!(merged[3].addresses.len(), 2);
        assert!(merged[3].addresses[0].is_ipv4());
        // Each record given is accounted for: the last two are one device.
        assert_eq!(became, [0, 1, 2, 3, 3]);
    }

    /// A file is keyed by its content so that the same file dropped twice
    /// is one source. The key is made without holding the file, and must
    /// be the key the file had when it was read whole: projects have it
    /// stored.
    #[test]
    fn a_file_is_keyed_by_its_content_a_piece_at_a_time() {
        use std::hash::Hash;

        /// Hands its bytes out a few at a time, as a file does not.
        struct Trickle<'a>(&'a [u8]);
        impl std::io::Read for Trickle<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.len().min(buf.len()).min(7);
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        for len in [0usize, 1, 7, 8, 9, 4096, 200_000] {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let mut whole = std::collections::hash_map::DefaultHasher::new();
            bytes.hash(&mut whole);
            let expected = whole.finish();
            assert_eq!(
                content_hash(&bytes[..], len as u64).unwrap(),
                expected,
                "{len} bytes"
            );
            assert_eq!(
                content_hash(Trickle(&bytes), len as u64).unwrap(),
                expected,
                "{len} bytes, a few at a time"
            );
        }
    }
}
