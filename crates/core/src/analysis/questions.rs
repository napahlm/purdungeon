//! Questions: the choices an import could not make from the files alone.
//!
//! A question is only raised when its answer changes the result and nothing
//! in the files settles it. Each has a default that is already in force, so
//! nothing ever waits on an answer; answering applies another option and
//! the answer is remembered (`decisions`) for whatever is imported later.
//! Like findings, the list itself is derived and rebuilt on every analysis
//! run.
//!
//! Three kinds:
//!
//! - `address-conflict`: one address, two interfaces. A scan or table names
//!   a MAC for an address that another source binds to a different one.
//!   Either the device's hardware changed (one device) or the address
//!   changed hands (two).
//! - `source-fit`: a file that may not describe this network at all: many
//!   of the addresses it shares with the rest have different hardware, or
//!   it was recorded long before or after. It can be left out.
//! - `scan-vantage`: a scan traced routes but does not say where it ran
//!   from, so its routes have no starting point.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use rusqlite::{params, Connection, OptionalExtension};

use crate::ingest::evidence::kind;
use crate::ingest::survey::binds_address;
use crate::store::identity::{self, OWN_MAC_CONFIDENCE};
use crate::store::sources;
use crate::types::QuestionOption;
use crate::CoreError;

/// Sources whose facts can be moved or removed: everything but captures.
fn movable(kind: &str) -> bool {
    !matches!(kind, "capture" | "live")
}

/// How far apart in time two sources may be before the same address is no
/// longer assumed to be the same device.
const FAR_APART_SECS: f64 = 30.0 * 86_400.0;
/// A file is taken for another network when at least this many of the
/// addresses it shares with the rest have different hardware ...
const MIN_MISMATCHES: usize = 3;
/// ... and they are at least this share of the ones that can be compared.
const MISMATCH_SHARE: f64 = 0.5;
/// How many devices a vantage question offers.
const MAX_VANTAGE_CANDIDATES: usize = 8;

#[derive(Clone)]
struct SourceRef {
    id: i64,
    label: String,
    kind: String,
}

/// One MAC bound to an address, and who says so.
struct MacGroup {
    mac: String,
    sources: Vec<SourceRef>,
    last_seen: f64,
}

/// An address that more than one interface has been seen at.
struct AddressConflict {
    address: String,
    /// The host known by the address.
    holder: i64,
    /// MACs bound to the holder, in the order they were first recorded.
    groups: Vec<MacGroup>,
    /// Devices known only by MAC that a source saw at this address: the
    /// conflict as it looks once split.
    split: Vec<(i64, String, Vec<SourceRef>)>,
}

impl AddressConflict {
    /// The interface that keeps the address: the one captures saw (their
    /// conversations cannot move), else the most recently seen.
    fn primary(&self) -> Option<&MacGroup> {
        self.groups
            .iter()
            .find(|g| g.sources.iter().any(|s| !movable(&s.kind)))
            .or_else(|| {
                self.groups
                    .iter()
                    .max_by(|a, b| a.last_seen.total_cmp(&b.last_seen))
            })
    }

    /// The interfaces that could become devices of their own: not the
    /// primary, and vouched for by a source whose facts can move.
    fn splittable(&self) -> Vec<&MacGroup> {
        let primary = self.primary().map(|g| g.mac.as_str());
        self.groups
            .iter()
            .filter(|g| Some(g.mac.as_str()) != primary)
            .filter(|g| g.sources.iter().any(|s| movable(&s.kind)))
            .collect()
    }

    fn is_open(&self) -> bool {
        !self.split.is_empty() || !self.splittable().is_empty()
    }

    /// `split` once every interface that can be is a device of its own.
    fn layout(&self) -> &'static str {
        if !self.split.is_empty() && self.splittable().is_empty() {
            "split"
        } else {
            "same"
        }
    }

    fn involves(&self, source: i64) -> bool {
        self.groups
            .iter()
            .flat_map(|g| g.sources.iter())
            .chain(self.split.iter().flat_map(|(_, _, s)| s.iter()))
            .any(|s| s.id == source)
    }

    fn enforce(&self, conn: &Connection, option: &str) -> Result<(), CoreError> {
        match option {
            "split" => {
                for group in self.splittable() {
                    identity::split_host(conn, self.holder, &group.mac)?;
                }
            }
            "same" => {
                for (device, _, _) in &self.split {
                    identity::merge_hosts(conn, self.holder, *device)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn push_source(list: &mut Vec<SourceRef>, source: SourceRef) {
    if !list.iter().any(|s| s.id == source.id) {
        list.push(source);
    }
}

/// Every address with more than one interface, in either layout.
fn address_conflicts(conn: &Connection) -> Result<Vec<AddressConflict>, CoreError> {
    let mut by_address: BTreeMap<String, AddressConflict> = BTreeMap::new();

    let mut stmt = conn.prepare(
        "SELECT h.id, h.ip_address, e.value, e.source_protocol, e.last_seen, s.id,
                COALESCE(s.name, s.label), s.kind
         FROM evidence e
         JOIN hosts h ON h.id = e.host_id
         JOIN sources s ON s.id = e.source_id
         WHERE e.kind = ?1 AND e.confidence >= ?2 AND h.ip_address IS NOT NULL
         ORDER BY e.id",
    )?;
    let mut rows = stmt.query(params![kind::MAC, OWN_MAC_CONFIDENCE])?;
    while let Some(row) = rows.next()? {
        let protocol: String = row.get(3)?;
        if !binds_address(&protocol) {
            continue;
        }
        let address: String = row.get(1)?;
        let mac: String = row.get(2)?;
        let last_seen: f64 = row.get(4)?;
        let source = SourceRef {
            id: row.get(5)?,
            label: row.get(6)?,
            kind: row.get(7)?,
        };
        let conflict = by_address
            .entry(address.clone())
            .or_insert(AddressConflict {
                address,
                holder: row.get(0)?,
                groups: Vec::new(),
                split: Vec::new(),
            });
        match conflict.groups.iter_mut().find(|g| g.mac == mac) {
            Some(group) => {
                group.last_seen = group.last_seen.max(last_seen);
                push_source(&mut group.sources, source);
            }
            None => conflict.groups.push(MacGroup {
                mac,
                sources: vec![source],
                last_seen,
            }),
        }
    }

    let mut stmt = conn.prepare(
        "SELECT d.id, d.mac_address, e.value, h.id, s.id, COALESCE(s.name, s.label), s.kind
         FROM evidence e
         JOIN hosts d ON d.id = e.host_id AND d.ip_address IS NULL
         JOIN hosts h ON h.ip_address = e.value
         JOIN sources s ON s.id = e.source_id
         WHERE e.kind = ?1
         ORDER BY e.id",
    )?;
    let mut rows = stmt.query(params![kind::ADDRESS])?;
    while let Some(row) = rows.next()? {
        let device: i64 = row.get(0)?;
        let mac: String = row.get(1)?;
        let address: String = row.get(2)?;
        let source = SourceRef {
            id: row.get(4)?,
            label: row.get(5)?,
            kind: row.get(6)?,
        };
        let conflict = by_address
            .entry(address.clone())
            .or_insert(AddressConflict {
                address,
                holder: row.get(3)?,
                groups: Vec::new(),
                split: Vec::new(),
            });
        match conflict.split.iter_mut().find(|(id, _, _)| *id == device) {
            Some((_, _, sources)) => push_source(sources, source),
            None => conflict.split.push((device, mac, vec![source])),
        }
    }

    Ok(by_address
        .into_values()
        .filter(|c| c.groups.len() + c.split.len() >= 2 && c.is_open())
        .collect())
}

fn decisions(conn: &Connection) -> Result<HashMap<String, String>, CoreError> {
    let mut stmt = conn.prepare("SELECT key, answer FROM decisions")?;
    let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect::<Result<_, _>>().map_err(CoreError::from)
}

fn host_exists(conn: &Connection, id: i64) -> Result<bool, CoreError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM hosts WHERE id = ?1)",
        params![id],
        |row| row.get(0),
    )
    .map_err(CoreError::from)
}

/// Make the session agree with what the user has already decided. Runs
/// before every analysis, so a file imported after an answer is treated the
/// way the answer says.
pub fn apply_decisions(conn: &Connection) -> Result<(), CoreError> {
    let decided = decisions(conn)?;
    if decided.is_empty() {
        return Ok(());
    }
    for conflict in address_conflicts(conn)? {
        let key = format!("address-conflict:{}", conflict.address);
        if let Some(answer) = decided.get(&key) {
            if conflict.layout() != answer {
                conflict.enforce(conn, answer)?;
            }
        }
    }
    for (key, answer) in &decided {
        let Some(source) = key
            .strip_prefix("scan-vantage:")
            .and_then(|id| id.parse::<i64>().ok())
        else {
            continue;
        };
        let host = answer
            .strip_prefix("host:")
            .and_then(|id| id.parse::<i64>().ok());
        let host = match host {
            Some(id) if host_exists(conn, id)? => Some(id),
            _ => None,
        };
        conn.execute(
            "UPDATE sources SET vantage_host_id = ?1 WHERE id = ?2 AND vantage_address IS NULL",
            params![host, source],
        )?;
    }
    Ok(())
}

struct Draft {
    key: String,
    kind: &'static str,
    title: String,
    detail: String,
    options: Vec<QuestionOption>,
    default_option: String,
    host_ids: Vec<i64>,
    source_id: Option<i64>,
}

fn option(id: &str, label: &str, description: impl Into<String>) -> QuestionOption {
    QuestionOption {
        id: id.to_string(),
        label: label.to_string(),
        description: description.into(),
    }
}

fn labels(sources: &[SourceRef]) -> String {
    sources
        .iter()
        .map(|s| s.label.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn mac_with_vendor(mac: &str) -> String {
    let vendor =
        crate::formats::text::parse_mac(mac).and_then(|bytes| crate::oui::lookup_vendor(&bytes));
    match vendor {
        Some(vendor) => format!("{mac} ({vendor})"),
        None => mac.to_string(),
    }
}

fn conflict_question(conflict: &AddressConflict) -> Draft {
    let mut seen: Vec<String> = conflict
        .groups
        .iter()
        .map(|g| format!("{} in {}", mac_with_vendor(&g.mac), labels(&g.sources)))
        .collect();
    seen.extend(
        conflict
            .split
            .iter()
            .map(|(_, mac, sources)| format!("{} in {}", mac_with_vendor(mac), labels(sources))),
    );
    let mut host_ids = vec![conflict.holder];
    host_ids.extend(conflict.split.iter().map(|(id, _, _)| *id));
    Draft {
        key: format!("address-conflict:{}", conflict.address),
        kind: "address-conflict",
        title: format!("{} has been two different interfaces", conflict.address),
        detail: format!("It was {}.", seen.join("; and ")),
        options: vec![
            option(
                "same",
                "One device",
                "Its hardware or active interface changed. Keep one device with every MAC address \
                 seen for it.",
            ),
            option(
                "split",
                "Two devices",
                "The address changed hands. The other interface becomes a device of its own, with \
                 what the scan said about it; conversations stay with the address.",
            ),
        ],
        default_option: conflict.layout().to_string(),
        host_ids,
        source_id: None,
    }
}

struct SourceRow {
    id: i64,
    label: String,
    kind: String,
    started: Option<f64>,
    finished: Option<f64>,
    /// The times are the source's own, not the date of its file.
    time_known: bool,
}

fn source_rows(conn: &Connection) -> Result<Vec<SourceRow>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, COALESCE(name, label), kind, started, finished, time_known
         FROM sources ORDER BY id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(SourceRow {
            id: row.get(0)?,
            label: row.get(1)?,
            kind: row.get(2)?,
            started: row.get(3)?,
            finished: row.get(4)?,
            time_known: row.get::<_, i64>(5)? != 0,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CoreError::from)
}

/// Hosts for which `source` and at least one other source each bind a MAC:
/// the addresses whose hardware can be compared at all.
fn comparable_hosts(conn: &Connection, source: i64) -> Result<usize, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT e.host_id, e.source_id, e.source_protocol FROM evidence e
         WHERE e.kind = ?1 AND e.confidence >= ?2 ORDER BY e.host_id",
    )?;
    let mut rows = stmt.query(params![kind::MAC, OWN_MAC_CONFIDENCE])?;
    let mut mine: HashSet<i64> = HashSet::new();
    let mut others: HashSet<i64> = HashSet::new();
    while let Some(row) = rows.next()? {
        if !binds_address(&row.get::<_, String>(2)?) {
            continue;
        }
        let host: i64 = row.get(0)?;
        if row.get::<_, i64>(1)? == source {
            mine.insert(host);
        } else {
            others.insert(host);
        }
    }
    Ok(mine.intersection(&others).count())
}

/// How many devices `source` saw that another source saw too.
fn shared_hosts(conn: &Connection, source: i64) -> Result<i64, CoreError> {
    conn.query_row(
        "SELECT COUNT(*) FROM host_sources a
         WHERE a.source_id = ?1 AND EXISTS (
            SELECT 1 FROM host_sources b WHERE b.host_id = a.host_id AND b.source_id != ?1)",
        params![source],
        |row| row.get(0),
    )
    .map_err(CoreError::from)
}

/// Seconds between a source's own time span and the nearest other source's.
/// Compared against captures and files added before it, so two files far
/// apart raise one question, about the later.
fn time_gap(source: &SourceRow, all: &[SourceRow]) -> Option<f64> {
    let (from, to) = (source.started?, source.finished.or(source.started)?);
    all.iter()
        .filter(|other| other.time_known)
        .filter(|other| other.id != source.id && (!movable(&other.kind) || other.id < source.id))
        .filter_map(|other| {
            let (a, b) = (other.started?, other.finished.or(other.started)?);
            Some(if to < a {
                a - to
            } else if b < from {
                from - b
            } else {
                0.0
            })
        })
        .min_by(f64::total_cmp)
}

fn span_words(seconds: f64) -> String {
    let days = (seconds / 86_400.0).round() as i64;
    if days >= 730 {
        format!("{} years", days / 365)
    } else if days >= 60 {
        format!("{} months", days / 30)
    } else {
        format!("{days} days")
    }
}

/// Whether a file looks like it belongs to another network or another time,
/// and why. Time only counts between sources that keep it themselves; a
/// table, an inventory or a CSV export is dated by its file, which says
/// little.
fn fit_question(
    conn: &Connection,
    source: &SourceRow,
    all: &[SourceRow],
    conflicts: &[AddressConflict],
) -> Result<Option<(Draft, bool)>, CoreError> {
    // Compared against captures, and against files added before this one,
    // so two files that disagree raise one question, about the later.
    let mismatches = conflicts
        .iter()
        .filter(|c| c.involves(source.id))
        .filter(|c| {
            all.iter()
                .filter(|o| o.id != source.id && (!movable(&o.kind) || o.id < source.id))
                .any(|o| c.involves(o.id))
        })
        .count();
    let comparable = comparable_hosts(conn, source.id)?.max(mismatches);
    let other_network =
        mismatches >= MIN_MISMATCHES && mismatches as f64 >= MISMATCH_SHARE * comparable as f64;
    let gap = if source.time_known && shared_hosts(conn, source.id)? > 0 {
        time_gap(source, all).filter(|gap| *gap > FAR_APART_SECS)
    } else {
        None
    };
    if !other_network && gap.is_none() {
        return Ok(None);
    }
    let mut reasons = Vec::new();
    if other_network {
        reasons.push(format!(
            "{mismatches} of the {comparable} addresses it shares with the rest have different \
             hardware behind them, which is what two sites using the same address range look like"
        ));
    }
    if let Some(gap) = gap {
        reasons.push(format!(
            "it was recorded {} apart from the rest, long enough for addresses to change hands",
            span_words(gap)
        ));
    }
    let title = if other_network {
        format!("{} may describe a different network", source.label)
    } else {
        format!("{} is from a different time", source.label)
    };
    let draft = Draft {
        key: format!("source-fit:{}", source.id),
        kind: "source-fit",
        title,
        detail: format!("{}.", capitalise(&reasons.join(", and "))),
        options: vec![
            option("keep", "Same network", "Keep it merged with the rest."),
            option(
                "remove",
                "Leave it out",
                format!(
                    "Take {} and everything only it reported out of this session.",
                    source.label
                ),
            ),
        ],
        default_option: "keep".to_string(),
        host_ids: Vec::new(),
        source_id: Some(source.id),
    };
    Ok(Some((draft, other_network)))
}

fn capitalise(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// The /24 (or /64) an address sits in: a guess at its subnet when no mask
/// is known, good enough to shortlist neighbours.
fn neighbourhood(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets()[..3].to_vec(),
        IpAddr::V6(v6) => v6.octets()[..8].to_vec(),
    }
}

/// A scan traced routes but nothing says where it ran from. The scanner
/// sits beside its first hop, so the devices offered are the ones in that
/// hop's neighbourhood that the scan did not itself scan.
fn vantage_question(conn: &Connection, source: &SourceRow) -> Result<Option<Draft>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT h.ip_address FROM route_hops r JOIN hosts h ON h.id = r.hop_host_id
         WHERE r.source_id = ?1 AND r.ttl = 1 AND r.hop_host_id != r.target_host_id
           AND h.ip_address IS NOT NULL",
    )?;
    let first_hops: Vec<String> = stmt
        .query_map(params![source.id], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let near: HashSet<Vec<u8>> = first_hops
        .iter()
        .filter_map(|ip| ip.parse::<IpAddr>().ok())
        .map(neighbourhood)
        .collect();
    if near.is_empty() {
        return Ok(None);
    }
    let mut stmt = conn.prepare(
        "SELECT h.id, h.ip_address, h.hostname FROM hosts h
         WHERE h.ip_address IS NOT NULL
           AND h.id NOT IN (SELECT host_id FROM host_sources WHERE source_id = ?1)
         ORDER BY h.id",
    )?;
    let rows = stmt.query_map(params![source.id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    let mut options = vec![option(
        "unknown",
        "Not on this map",
        "Leave its routes starting at their first hop.",
    )];
    let mut host_ids = Vec::new();
    for row in rows {
        let (id, address, name) = row?;
        let Ok(ip) = address.parse::<IpAddr>() else {
            continue;
        };
        if !near.contains(&neighbourhood(ip)) || host_ids.len() >= MAX_VANTAGE_CANDIDATES {
            continue;
        }
        let label = match name {
            Some(name) => format!("{address} ({name})"),
            None => address,
        };
        options.push(option(
            &format!("host:{id}"),
            &label,
            "Start the scan's routes at this device.",
        ));
        host_ids.push(id);
    }
    if host_ids.is_empty() {
        return Ok(None);
    }
    Ok(Some(Draft {
        key: format!("scan-vantage:{}", source.id),
        kind: "scan-vantage",
        title: format!("Where was {} run from?", source.label),
        detail: format!(
            "It traced routes through {} but does not name the machine that ran it, so those \
             routes have no starting point.",
            first_hops.join(", ")
        ),
        options,
        default_option: "unknown".to_string(),
        host_ids,
        source_id: Some(source.id),
    }))
}

/// Rebuild the question list from the session as it stands.
pub fn generate(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch("DELETE FROM questions")?;
    let all = source_rows(conn)?;
    if !all.iter().any(|s| movable(&s.kind)) {
        return Ok(());
    }
    let decided = decisions(conn)?;
    let conflicts = address_conflicts(conn)?;
    let mut drafts: Vec<Draft> = Vec::new();

    // A file that looks like another network explains its conflicts as a
    // whole; asking about each address as well would only bury that.
    let mut explained: HashSet<i64> = HashSet::new();
    for source in all.iter().filter(|s| movable(&s.kind)) {
        if let Some((draft, other_network)) = fit_question(conn, source, &all, &conflicts)? {
            if other_network && !decided.contains_key(&draft.key) {
                explained.insert(source.id);
            }
            drafts.push(draft);
        }
    }
    for conflict in &conflicts {
        if !explained.iter().any(|source| conflict.involves(*source)) {
            drafts.push(conflict_question(conflict));
        }
    }
    for source in all.iter().filter(|s| s.kind == "scan") {
        let key = format!("scan-vantage:{}", source.id);
        let known: Option<i64> = conn.query_row(
            "SELECT vantage_host_id FROM sources WHERE id = ?1",
            params![source.id],
            |row| row.get(0),
        )?;
        if known.is_some() && !decided.contains_key(&key) {
            continue;
        }
        if let Some(draft) = vantage_question(conn, source)? {
            drafts.push(draft);
        }
    }

    let mut insert = conn.prepare(
        "INSERT INTO questions
            (key, kind, title, detail, options, default_option, host_ids, source_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    for draft in drafts {
        let options = serde_json::to_string(&draft.options)
            .map_err(|e| CoreError::Internal(format!("question options: {e}")))?;
        let host_ids: Vec<String> = draft.host_ids.iter().map(i64::to_string).collect();
        insert.execute(params![
            draft.key,
            draft.kind,
            draft.title,
            draft.detail,
            options,
            draft.default_option,
            host_ids.join(","),
            draft.source_id,
        ])?;
    }
    Ok(())
}

/// Record the user's answer to a question and apply it. The caller re-runs
/// the analysis afterwards, which rebuilds roles, findings and this list.
pub fn answer(conn: &Connection, key: &str, choice: &str) -> Result<(), CoreError> {
    let options: Option<String> = conn
        .query_row(
            "SELECT options FROM questions WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    let Some(options) = options else {
        return Err(CoreError::Internal(format!("no open question {key:?}")));
    };
    let options: Vec<QuestionOption> = serde_json::from_str(&options)
        .map_err(|e| CoreError::Internal(format!("stored question options: {e}")))?;
    if !options.iter().any(|o| o.id == choice) {
        return Err(CoreError::Internal(format!(
            "{choice:?} is not an answer to {key:?}"
        )));
    }
    // Leaving a file out is done once and leaves nothing to remember.
    if let (Some(source), "remove") = (key.strip_prefix("source-fit:"), choice) {
        let source: i64 = source
            .parse()
            .map_err(|_| CoreError::Internal(format!("malformed question key {key:?}")))?;
        sources::remove(conn, source)?;
        conn.execute("DELETE FROM decisions WHERE key = ?1", params![key])?;
        return Ok(());
    }
    conn.execute(
        "INSERT INTO decisions (key, answer) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET answer = excluded.answer",
        params![key, choice],
    )?;
    apply_decisions(conn)
}
