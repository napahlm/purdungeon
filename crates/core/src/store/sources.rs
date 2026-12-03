//! Sources: one row for everything stitched into the session, whether a
//! capture file, a live run, a scan result, a neighbour table or an
//! inventory. Every sighting of a device (`host_sources`) and every fact
//! about it (`evidence`, `services`, `route_hops`) names its source, which
//! is what makes a claim traceable to a file and a file removable again.

use rusqlite::{params, Connection, OptionalExtension};

use crate::formats::{Format, SourceKind};
use crate::types::SourceInfo;
use crate::CoreError;

/// What is known about a source when it is registered.
pub struct NewSource<'a> {
    pub kind: SourceKind,
    /// `Format::id()`, or `live` for an interface.
    pub format: &'a str,
    pub tool: &'a str,
    pub tool_version: Option<&'a str>,
    /// File name, or the interface of a live run.
    pub label: &'a str,
    pub path: Option<&'a str>,
    pub args: Option<&'a str>,
    pub run_key: Option<&'a str>,
    pub started: Option<f64>,
    pub finished: Option<f64>,
    /// Whether the times come from the source itself rather than from the
    /// date of its file.
    pub time_known: bool,
}

pub fn insert(conn: &Connection, source: &NewSource<'_>) -> Result<i64, CoreError> {
    conn.prepare_cached(
        "INSERT INTO sources
            (kind, format, tool, tool_version, label, path, args, run_key, started, finished,
             time_known)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?
    .execute(params![
        source.kind.id(),
        source.format,
        source.tool,
        source.tool_version,
        source.label,
        source.path,
        source.args,
        source.run_key,
        source.started,
        source.finished,
        i64::from(source.time_known),
    ])?;
    Ok(conn.last_insert_rowid())
}

/// Register a capture file. Its time span and counts are filled in by
/// [`finish_capture`] once it has been read.
pub fn insert_capture(
    conn: &Connection,
    label: &str,
    path: Option<&str>,
    format: &str,
) -> Result<i64, CoreError> {
    insert(
        conn,
        &NewSource {
            kind: SourceKind::Capture,
            format,
            tool: "capture",
            tool_version: None,
            label,
            path,
            args: None,
            run_key: None,
            started: None,
            finished: None,
            time_known: true,
        },
    )
}

/// Register a live run on an interface.
pub fn insert_live(conn: &Connection, interface: &str) -> Result<i64, CoreError> {
    insert(
        conn,
        &NewSource {
            kind: SourceKind::Live,
            format: "live",
            tool: "capture",
            tool_version: None,
            label: interface,
            path: None,
            args: None,
            run_key: None,
            started: None,
            finished: None,
            time_known: true,
        },
    )
}

/// Record how far a capture's traffic reaches in time. `(0, 0)` is what a
/// capture with no decodable frame reports, and is left as "unknown".
pub fn set_span(conn: &Connection, id: i64, range: (f64, f64)) -> Result<(), CoreError> {
    if range.0 > 0.0 {
        conn.prepare_cached("UPDATE sources SET started = ?1, finished = ?2 WHERE id = ?3")?
            .execute(params![range.0, range.1, id])?;
    }
    Ok(())
}

pub fn set_counts(
    conn: &Connection,
    id: i64,
    devices: usize,
    services: usize,
) -> Result<(), CoreError> {
    conn.execute(
        "UPDATE sources SET devices = ?1, services = ?2 WHERE id = ?3",
        params![devices as i64, services as i64, id],
    )?;
    Ok(())
}

/// Note that `source_id` saw `host_id` between `first` and `last`.
pub fn sight(
    conn: &Connection,
    host_id: i64,
    source_id: i64,
    first: f64,
    last: f64,
) -> Result<(), CoreError> {
    conn.prepare_cached(
        "INSERT INTO host_sources (host_id, source_id, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(host_id, source_id) DO UPDATE SET
            first_seen = MIN(first_seen, excluded.first_seen),
            last_seen = MAX(last_seen, excluded.last_seen)",
    )?
    .execute(params![host_id, source_id, first, last])?;
    Ok(())
}

/// A source already in the session that came from the same run of a tool.
pub struct SameRun {
    pub id: i64,
    pub format: Option<Format>,
    pub label: String,
}

pub fn find_run(conn: &Connection, run_key: &str) -> Result<Option<SameRun>, CoreError> {
    conn.query_row(
        "SELECT id, format, label FROM sources WHERE run_key = ?1 ORDER BY id LIMIT 1",
        params![run_key],
        |row| {
            Ok(SameRun {
                id: row.get(0)?,
                format: Format::from_id(&row.get::<_, String>(1)?),
                label: row.get(2)?,
            })
        },
    )
    .optional()
    .map_err(CoreError::from)
}

fn kind_of(conn: &Connection, id: i64) -> Result<Option<String>, CoreError> {
    conn.query_row(
        "SELECT kind FROM sources WHERE id = ?1",
        params![id],
        |row| row.get(0),
    )
    .optional()
    .map_err(CoreError::from)
}

/// Take a source out of the session: every fact and sighting it contributed
/// goes, and so does any device nothing else has seen. Devices other
/// sources also saw stay, with only what those sources said.
///
/// Captures cannot be removed: packets and conversations are aggregated
/// across files and do not record which one they came from.
pub fn remove(conn: &Connection, id: i64) -> Result<(), CoreError> {
    match kind_of(conn, id)?.as_deref() {
        None => return Err(CoreError::Internal(format!("no source {id}"))),
        Some("capture" | "live") => {
            return Err(CoreError::Internal(
                "a capture cannot be taken out of a session".into(),
            ))
        }
        Some(_) => {}
    }
    for table in ["evidence", "services", "route_hops", "host_sources"] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE source_id = ?1"),
            params![id],
        )?;
    }
    conn.execute("DELETE FROM sources WHERE id = ?1", params![id])?;
    conn.execute_batch(
        "DELETE FROM hosts
           WHERE id NOT IN (SELECT host_id FROM host_sources)
             AND id NOT IN (SELECT src_host_id FROM connections)
             AND id NOT IN (SELECT dst_host_id FROM connections);
         DELETE FROM host_addresses WHERE host_id NOT IN (SELECT id FROM hosts);
         DELETE FROM node_positions WHERE host_id NOT IN (SELECT id FROM hosts);
         DELETE FROM route_hops WHERE target_host_id NOT IN (SELECT id FROM hosts);
         UPDATE route_hops SET hop_host_id = NULL
           WHERE hop_host_id IS NOT NULL AND hop_host_id NOT IN (SELECT id FROM hosts);
         UPDATE sources SET vantage_host_id = NULL
           WHERE vantage_host_id IS NOT NULL AND vantage_host_id NOT IN (SELECT id FROM hosts);
         UPDATE hosts SET
            first_seen = (SELECT MIN(first_seen) FROM host_sources WHERE host_id = hosts.id),
            last_seen = (SELECT MAX(last_seen) FROM host_sources WHERE host_id = hosts.id)
           WHERE id IN (SELECT host_id FROM host_sources);",
    )?;
    Ok(())
}

/// Every source in the session, in the order it was added.
pub fn list(conn: &Connection) -> Result<Vec<SourceInfo>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, kind, format, tool, tool_version, label, args, started, finished,
                vantage_address, vantage_host_id, devices, services
         FROM sources ORDER BY id",
    )?;
    let rows = stmt.query_map([], |row| {
        let format: String = row.get(2)?;
        Ok(SourceInfo {
            id: row.get(0)?,
            kind: row.get(1)?,
            format_label: Format::from_id(&format)
                .map_or_else(|| "live capture".to_string(), |f| f.label().to_string()),
            format,
            tool: row.get(3)?,
            tool_version: row.get(4)?,
            label: row.get(5)?,
            args: row.get(6)?,
            started: row.get(7)?,
            finished: row.get(8)?,
            vantage_address: row.get(9)?,
            vantage_host_id: row.get(10)?,
            devices: row.get(11)?,
            services: row.get(12)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
}

/// The file name a path ends in, for a source's label.
#[must_use]
pub fn label_for(path: &std::path::Path) -> String {
    path.file_name().map_or_else(
        || path.to_string_lossy().into_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}
