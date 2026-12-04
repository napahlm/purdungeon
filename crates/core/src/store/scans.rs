//! What scans found on a device beyond its open ports: what scripts printed
//! about a port or the device (`scan_scripts`), and a vulnerability scan's
//! findings (`scan_plugins`, `scan_findings`).
//!
//! A report says the same long things about a plugin for every host it
//! fired on. So a plugin's texts are one row per file, and a finding is a
//! small row that points at it and holds only what is particular to the
//! device: where, how severe, and what the plugin printed there. Every row
//! names its source, like every other fact, so a file is taken out again
//! with exactly what it said.
//!
//! Findings are written while their file is still being read (see
//! [`FindingWriter`]), which is before the file's devices have been matched
//! to the session's. Until then a finding is filed under its host's number
//! in the file, as a negative `host_id`; [`place_findings`] gives each its
//! device once they are known.

use std::collections::{BTreeMap, HashMap};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::formats::findings::{Finding, FindingKind, FindingSink, Plugin};
use crate::formats::model::Script;
use crate::types::{Display, FindingDetail, FindingRow, ScriptOutput};
use crate::CoreError;

/// What is particular to one finding besides its output, kept as JSON: most
/// findings have none of it.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Extra {
    #[serde(skip_serializing_if = "Option::is_none")]
    actual_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_found: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_found: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
}

fn json_error(error: &serde_json::Error) -> CoreError {
    CoreError::Internal(format!("stored finding: {error}"))
}

/// The `host_id` a finding is filed under until its device is known.
fn placeholder(record: usize) -> i64 {
    -(record as i64) - 1
}

/// Writes the findings of one file into the session as the file is read.
pub struct FindingWriter<'c> {
    conn: &'c Connection,
    source_id: i64,
    /// For each plugin the reader has handed over, in order: its row, the
    /// scanner's number for it, and whether it is a compliance check.
    plugins: Vec<(i64, u32, bool)>,
}

impl<'c> FindingWriter<'c> {
    pub fn new(conn: &'c Connection, source_id: i64) -> Self {
        Self {
            conn,
            source_id,
            plugins: Vec::new(),
        }
    }
}

impl FindingSink for FindingWriter<'_> {
    fn plugin(&mut self, plugin: &Plugin) -> Result<(), CoreError> {
        let detail = serde_json::to_string(plugin).map_err(|e| json_error(&e))?;
        self.conn
            .prepare_cached(
                "INSERT INTO scan_plugins
                    (source_id, plugin_id, kind, name, family, cvss, exploit, unsupported, cves,
                     detail)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?
            .execute(params![
                self.source_id,
                plugin.plugin_id,
                plugin.kind.id(),
                plugin.name,
                plugin.family,
                plugin.cvss(),
                plugin.exploitable(),
                plugin.unsupported_by_vendor,
                plugin.cves.join(","),
                detail,
            ])?;
        self.plugins.push((
            self.conn.last_insert_rowid(),
            plugin.plugin_id,
            plugin.kind == FindingKind::Compliance,
        ));
        Ok(())
    }

    fn finding(&mut self, record: usize, finding: &Finding) -> Result<(), CoreError> {
        let Some((plugin_ref, plugin_id, compliance)) = self.plugins.get(finding.plugin) else {
            return Err(CoreError::Internal(format!(
                "a finding names plugin {} before the file described it",
                finding.plugin
            )));
        };
        let extra = Extra {
            actual_value: finding.actual_value.clone(),
            first_found: finding.first_found.clone(),
            last_found: finding.last_found.clone(),
            state: finding.state.clone(),
        };
        let extra = if extra == Extra::default() {
            None
        } else {
            Some(serde_json::to_string(&extra).map_err(|e| json_error(&e))?)
        };
        self.conn
            .prepare_cached(
                "INSERT INTO scan_findings
                    (host_id, source_id, plugin_ref, plugin_id, compliance, port, protocol,
                     service, severity, result, output, output_bytes, extra)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?
            .execute(params![
                placeholder(record),
                self.source_id,
                plugin_ref,
                plugin_id,
                compliance,
                finding.port,
                finding.protocol.as_deref().unwrap_or_default(),
                finding.service,
                finding.severity,
                finding.result,
                finding.output,
                finding.output_bytes as i64,
                extra,
            ])?;
        Ok(())
    }
}

/// Give the findings of source `source_id` their devices. `records` says
/// which of the file's devices each host record became, and `hosts` which
/// device of the session each of those is; a finding whose host was not
/// placed goes, and so does a plugin no finding is left for. Returns how
/// many findings the file now has in the session.
pub fn place_findings(
    conn: &Connection,
    source_id: i64,
    records: &[Option<usize>],
    hosts: &[Option<i64>],
) -> Result<usize, CoreError> {
    // Only the file being imported has findings filed under record numbers,
    // so the number alone finds them, by the index on `host_id`. (Asking for
    // the source as well would have the engine walk all of the source's
    // findings once per host.)
    let mut place =
        conn.prepare_cached("UPDATE scan_findings SET host_id = ?1 WHERE host_id = ?2")?;
    let mut drop = conn.prepare_cached("DELETE FROM scan_findings WHERE host_id = ?1")?;
    for (record, device) in records.iter().enumerate() {
        let host = device.and_then(|device| hosts.get(device).copied().flatten());
        match host {
            Some(host) => place.execute(params![host, placeholder(record)])?,
            None => drop.execute(params![placeholder(record)])?,
        };
    }
    // Anything still filed under a record number belongs to no record the
    // reader accounted for.
    conn.execute("DELETE FROM scan_findings WHERE host_id < 0", [])?;
    conn.execute(
        "DELETE FROM scan_plugins
         WHERE source_id = ?1
           AND id NOT IN (SELECT plugin_ref FROM scan_findings WHERE source_id = ?1)",
        params![source_id],
    )?;
    let kept: i64 = conn.query_row(
        "SELECT COUNT(*) FROM scan_findings WHERE source_id = ?1",
        params![source_id],
        |row| row.get(0),
    )?;
    Ok(kept as usize)
}

/// Record what a script printed about `port` of `host_id` (port 0 and no
/// transport for the device as a whole).
pub fn put_script(
    conn: &Connection,
    host_id: i64,
    source_id: i64,
    port: u16,
    transport: &str,
    script: &Script,
) -> Result<(), CoreError> {
    conn.prepare_cached(
        "INSERT OR IGNORE INTO scan_scripts
            (host_id, source_id, port, transport, script, output, output_bytes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?
    .execute(params![
        host_id,
        source_id,
        port,
        transport,
        script.id,
        script.output,
        script.bytes as i64,
    ])?;
    Ok(())
}

/// What `absorb` was found to have is `keep`'s now: the two rows are one
/// device.
pub fn follow_merge(conn: &Connection, keep: i64, absorb: i64) -> Result<(), CoreError> {
    conn.execute(
        "UPDATE scan_findings SET host_id = ?1 WHERE host_id = ?2",
        params![keep, absorb],
    )?;
    // A script both rows have from the same source and port is one script.
    conn.execute(
        "UPDATE OR IGNORE scan_scripts SET host_id = ?1 WHERE host_id = ?2",
        params![keep, absorb],
    )?;
    conn.execute(
        "DELETE FROM scan_scripts WHERE host_id = ?1",
        params![absorb],
    )?;
    Ok(())
}

/// What source `source` said about `from` is about `to`: the device was
/// split out of the address it had been taken for.
pub fn move_source_rows(
    conn: &Connection,
    from: i64,
    to: i64,
    source: i64,
) -> Result<(), CoreError> {
    for statement in [
        "UPDATE scan_findings SET host_id = ?1 WHERE host_id = ?2 AND source_id = ?3",
        "UPDATE OR IGNORE scan_scripts SET host_id = ?1 WHERE host_id = ?2 AND source_id = ?3",
        "DELETE FROM scan_scripts WHERE host_id = ?2 AND source_id = ?3",
    ] {
        conn.execute(statement, params![to, from, source])?;
    }
    Ok(())
}

/// Hand what was read into source `from` over to source `to`, in place of
/// whatever `to` had: the file was read again into the row it already has,
/// by a build that keeps more of it.
pub fn adopt(conn: &Connection, from: i64, to: i64) -> Result<(), CoreError> {
    remove_source(conn, to)?;
    for table in ["scan_findings", "scan_plugins"] {
        conn.execute(
            &format!("UPDATE {table} SET source_id = ?1 WHERE source_id = ?2"),
            params![to, from],
        )?;
    }
    Ok(())
}

/// Take out everything source `source_id` found.
pub fn remove_source(conn: &Connection, source_id: i64) -> Result<(), CoreError> {
    for table in ["scan_findings", "scan_plugins", "scan_scripts"] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE source_id = ?1"),
            params![source_id],
        )?;
    }
    Ok(())
}

fn push_distinct(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// What scripts printed about a device: about the device as a whole, and
/// about each of its ports by `(port, transport)`. The same output from
/// several files is listed once, with the files that have it.
pub type HostScripts = (Vec<ScriptOutput>, HashMap<(u16, String), Vec<ScriptOutput>>);

pub fn host_scripts(conn: &Connection, host_id: i64) -> Result<HostScripts, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT c.port, c.transport, c.script, c.output, c.output_bytes,
                COALESCE(s.name, s.label)
         FROM scan_scripts c JOIN sources s ON s.id = c.source_id
         WHERE c.host_id = ?1
         ORDER BY c.id",
    )?;
    let rows = stmt.query_map(params![host_id], |row| {
        Ok((
            row.get::<_, u16>(0)?,
            row.get::<_, String>(1)?,
            ScriptOutput {
                id: row.get(2)?,
                output: row.get(3)?,
                bytes: row.get(4)?,
                sources: vec![row.get(5)?],
            },
        ))
    })?;
    let mut of_host: Vec<ScriptOutput> = Vec::new();
    let mut of_ports: HashMap<(u16, String), Vec<ScriptOutput>> = HashMap::new();
    for row in rows {
        let (port, transport, script) = row?;
        let list = if port == 0 {
            &mut of_host
        } else {
            of_ports.entry((port, transport)).or_default()
        };
        match list
            .iter_mut()
            .find(|known| known.id == script.id && known.output == script.output)
        {
            Some(known) => {
                for source in script.sources {
                    push_distinct(&mut known.sources, source);
                }
            }
            None => list.push(script),
        }
    }
    Ok((of_host, of_ports))
}

/// What makes two rows the same finding on a device: the check's number,
/// the port and the protocol. A check on a port is one finding whichever
/// files report it. The checks of a compliance audit share one plugin and
/// are told apart by name, which is the last part (empty otherwise).
type FindingKey = (i64, u16, String, String);

/// What vulnerability scans found on a device, most severe first: one entry
/// per check and port however many files reported it, in the words of the
/// file that scanned last. A file that does not say when it scanned (a CSV
/// export carries the date of the file, which is when it was copied) comes
/// after every file that does. The rows are light; a finding's texts are
/// read by [`finding_detail`] when it is opened.
pub fn host_findings(conn: &Connection, host_id: i64) -> Result<Vec<FindingRow>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT f.id, f.plugin_id, p.kind, p.name, p.family, f.severity, f.port, f.protocol,
                f.service, p.cvss, p.exploit, p.cves, f.result, COALESCE(s.name, s.label),
                s.display
         FROM scan_findings f
         JOIN scan_plugins p ON p.id = f.plugin_ref
         JOIN sources s ON s.id = f.source_id
         WHERE f.host_id = ?1
         ORDER BY s.time_known DESC, COALESCE(s.finished, s.started, 0) DESC, s.id DESC, f.id",
    )?;
    let rows = stmt.query_map(params![host_id], |row| {
        let cves: String = row.get(11)?;
        Ok((
            FindingRow {
                id: row.get(0)?,
                plugin_id: row.get(1)?,
                kind: row.get(2)?,
                name: row.get(3)?,
                family: row.get(4)?,
                severity: row.get(5)?,
                port: row.get(6)?,
                protocol: row.get(7)?,
                service: row.get(8)?,
                cvss: row.get(9)?,
                exploit: row.get(10)?,
                cves: cves
                    .split(',')
                    .filter(|cve| !cve.is_empty())
                    .map(str::to_string)
                    .collect(),
                result: row.get(12)?,
                sources: vec![row.get(13)?],
                display: Display::Shown,
            },
            Display::from_id(&row.get::<_, String>(14)?),
        ))
    })?;
    let mut merged: BTreeMap<FindingKey, (FindingRow, Vec<Display>)> = BTreeMap::new();
    for row in rows {
        let (finding, display) = row?;
        let check = if finding.kind == FindingKind::Compliance.id() {
            finding.name.clone()
        } else {
            String::new()
        };
        let key = (
            finding.plugin_id,
            finding.port,
            finding.protocol.clone(),
            check,
        );
        match merged.get_mut(&key) {
            // Rows arrive latest scan first: that one speaks for the finding.
            Some((known, displays)) => {
                for source in finding.sources {
                    if !known.sources.contains(&source) {
                        known.sources.push(source);
                        displays.push(display);
                    }
                }
            }
            None => {
                merged.insert(key, (finding, vec![display]));
            }
        }
    }
    let mut findings: Vec<FindingRow> = merged
        .into_values()
        .map(|(mut finding, displays)| {
            let count = |how: Display| displays.iter().filter(|d| **d == how).count() as i64;
            finding.display = Display::resolve(
                None,
                displays.len() as i64,
                count(Display::Hidden),
                count(Display::Dimmed),
            );
            finding
        })
        .collect();
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.cvss.unwrap_or(-1.0).total_cmp(&a.cvss.unwrap_or(-1.0)))
            .then(a.name.cmp(&b.name))
            .then(a.port.cmp(&b.port))
            .then(a.id.cmp(&b.id))
    });
    Ok(findings)
}

/// Everything one finding says: the plugin's texts, scores and references,
/// and what it printed for the device.
pub fn finding_detail(conn: &Connection, id: i64) -> Result<FindingDetail, CoreError> {
    let found = conn
        .query_row(
            "SELECT f.host_id, f.severity, f.port, f.protocol, f.service, f.result, f.output,
                    f.output_bytes, f.extra, p.detail, COALESCE(s.name, s.label), s.tool
             FROM scan_findings f
             JOIN scan_plugins p ON p.id = f.plugin_ref
             JOIN sources s ON s.id = f.source_id
             WHERE f.id = ?1",
            params![id],
            |row| {
                Ok((
                    FindingDetail {
                        id,
                        host_id: row.get(0)?,
                        severity: row.get(1)?,
                        port: row.get(2)?,
                        protocol: row.get(3)?,
                        service: row.get(4)?,
                        result: row.get(5)?,
                        output: row.get(6)?,
                        output_bytes: row.get(7)?,
                        actual_value: None,
                        first_found: None,
                        last_found: None,
                        state: None,
                        plugin: Plugin::default(),
                        source: row.get(10)?,
                        tool: row.get(11)?,
                    },
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, String>(9)?,
                ))
            },
        )
        .optional()?;
    let Some((mut detail, extra, plugin)) = found else {
        return Err(CoreError::Invalid(
            "This finding is no longer in the project: the file it came from was taken out.".into(),
        ));
    };
    detail.plugin = serde_json::from_str(&plugin).map_err(|e| json_error(&e))?;
    if let Some(extra) = extra {
        let extra: Extra = serde_json::from_str(&extra).map_err(|e| json_error(&e))?;
        detail.actual_value = extra.actual_value;
        detail.first_found = extra.first_found;
        detail.last_found = extra.last_found;
        detail.state = extra.state;
    }
    Ok(detail)
}
