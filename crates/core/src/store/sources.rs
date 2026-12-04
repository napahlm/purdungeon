//! Sources: one row for everything stitched into the session, whether a
//! capture file, a live run, a scan result, a neighbour table or an
//! inventory. Every sighting of a device (`host_sources`) and every fact
//! about it (`evidence`, `services`, `route_hops`) names its source, which
//! is what makes a claim traceable to a file and a file removable again.

use rusqlite::{params, Connection, OptionalExtension};

use super::schema;

use crate::formats::{Format, SourceKind};
use crate::ingest::ingester::link_names;
use crate::types::{Display, FrameCounts, SourceInfo};
use crate::CoreError;

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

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

/// Register a source at the end of the project's list.
pub fn insert(conn: &Connection, source: &NewSource<'_>) -> Result<i64, CoreError> {
    let size = source
        .path
        .and_then(|path| std::fs::metadata(path).ok())
        .map(|meta| i64::try_from(meta.len()).unwrap_or(i64::MAX));
    conn.prepare_cached(
        "INSERT INTO sources
            (kind, format, tool, tool_version, label, path, args, run_key, started, finished,
             time_known, added, size, position)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                 (SELECT COALESCE(MAX(position), 0) + 1 FROM sources))",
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
        now(),
        size,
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

/// Keep a capture's frame accounting with its source.
pub fn set_frames(conn: &Connection, id: i64, frames: &FrameCounts) -> Result<(), CoreError> {
    let json = serde_json::to_string(frames).map_err(|e| CoreError::Internal(e.to_string()))?;
    conn.execute(
        "UPDATE sources SET frames = ?1 WHERE id = ?2",
        params![json, id],
    )?;
    Ok(())
}

/// Note which link-layer protocols `source_id` saw `host_id` in, as the
/// ingester's bit flags.
pub fn sight_links(
    conn: &Connection,
    host_id: i64,
    source_id: i64,
    links: u8,
) -> Result<(), CoreError> {
    conn.prepare_cached(
        "UPDATE host_sources SET links = ?1 WHERE host_id = ?2 AND source_id = ?3",
    )?
    .execute(params![links, host_id, source_id])?;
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
        "SELECT id, format, COALESCE(name, label) FROM sources
         WHERE run_key = ?1 ORDER BY id LIMIT 1",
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

/// Take what a capture or a live run added to the traffic back out: its
/// packets and Modbus events go, and every conversation it took part in is
/// counted again from the packets the other captures saw. One nothing else
/// saw goes entirely.
fn remove_traffic(conn: &Connection, id: i64) -> Result<(), CoreError> {
    // The recount below looks packets up by conversation.
    schema::create_packet_indexes(conn)?;
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS touched_connections (id INTEGER PRIMARY KEY);
         DELETE FROM touched_connections;",
    )?;
    conn.execute(
        "INSERT INTO touched_connections
         SELECT DISTINCT connection_id FROM packets
         WHERE source_id = ?1 AND connection_id IS NOT NULL",
        params![id],
    )?;
    conn.execute("DELETE FROM packets WHERE source_id = ?1", params![id])?;
    conn.execute(
        "DELETE FROM connection_sources WHERE source_id = ?1",
        params![id],
    )?;
    conn.execute(
        "DELETE FROM modbus_events WHERE source_id = ?1",
        params![id],
    )?;
    conn.execute_batch(
        "DELETE FROM connections
           WHERE id IN (SELECT id FROM touched_connections)
             AND NOT EXISTS (SELECT 1 FROM packets p WHERE p.connection_id = connections.id);
         UPDATE connections SET
            packet_count = (SELECT COUNT(*) FROM packets p WHERE p.connection_id = connections.id),
            byte_count = (SELECT SUM(p.length) FROM packets p
                          WHERE p.connection_id = connections.id),
            first_seen = (SELECT MIN(p.timestamp) FROM packets p
                          WHERE p.connection_id = connections.id),
            last_seen = (SELECT MAX(p.timestamp) FROM packets p
                         WHERE p.connection_id = connections.id)
           WHERE id IN (SELECT id FROM touched_connections);
         DELETE FROM touched_connections;",
    )?;
    Ok(())
}

/// The link-layer protocols the remaining sources saw each of `hosts` in.
fn recount_link_protocols(conn: &Connection, hosts: &[i64]) -> Result<(), CoreError> {
    let mut read = conn.prepare_cached("SELECT links FROM host_sources WHERE host_id = ?1")?;
    let mut write = conn.prepare_cached("UPDATE hosts SET link_protocols = ?1 WHERE id = ?2")?;
    for host_id in hosts {
        let mut flags = 0;
        for links in read.query_map(params![host_id], |row| row.get::<_, u8>(0))? {
            flags |= links?;
        }
        write.execute(params![link_names(flags), host_id])?;
    }
    Ok(())
}

/// Take a source out of the project: every fact, sighting, packet and
/// conversation it contributed goes, and so does any device nothing else
/// has seen. Devices other sources also saw stay, with only what those
/// sources said. Callers re-run the analysis afterwards.
///
/// What is not undone: two records a file caused to be joined into one
/// device (it named the MAC behind an address, say) stay joined, because a
/// capture's conversations do not record which of the two they were with.
pub fn remove(conn: &Connection, id: i64) -> Result<(), CoreError> {
    let Some(kind) = kind_of(conn, id)? else {
        return Err(CoreError::Internal(format!("no source {id}")));
    };
    let sighted: Vec<i64> = conn
        .prepare("SELECT host_id FROM host_sources WHERE source_id = ?1")?
        .query_map(params![id], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    if matches!(kind.as_str(), "capture" | "live") {
        remove_traffic(conn, id)?;
    }
    // Devices this source vouched a MAC for: if nothing else does once it
    // is gone, the MAC goes with it.
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS vouched_macs (host_id INTEGER PRIMARY KEY);
         DELETE FROM vouched_macs;",
    )?;
    conn.execute(
        "INSERT INTO vouched_macs
         SELECT DISTINCT host_id FROM evidence WHERE kind = 'mac' AND source_id = ?1",
        params![id],
    )?;
    for table in ["evidence", "services", "route_hops", "host_sources"] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE source_id = ?1"),
            params![id],
        )?;
    }
    conn.execute("DELETE FROM sources WHERE id = ?1", params![id])?;
    conn.execute(
        "DELETE FROM source_addresses WHERE source_id = ?1",
        params![id],
    )?;
    // Answers about the file itself have nothing left to be about.
    conn.execute(
        "DELETE FROM decisions WHERE key IN (?1, ?2)",
        params![format!("source-fit:{id}"), format!("scan-vantage:{id}")],
    )?;
    conn.execute_batch(
        "DELETE FROM hosts
           WHERE id NOT IN (SELECT host_id FROM host_sources)
             AND id NOT IN (SELECT src_host_id FROM connections)
             AND id NOT IN (SELECT dst_host_id FROM connections);
         DELETE FROM host_addresses WHERE host_id NOT IN (SELECT id FROM hosts);
         DELETE FROM node_positions WHERE host_id NOT IN (SELECT id FROM hosts);
         DELETE FROM host_marks WHERE host_id NOT IN (SELECT id FROM hosts);
         DELETE FROM highlight_hosts WHERE host_id NOT IN (SELECT id FROM hosts);
         DELETE FROM highlight_links
           WHERE a_host_id NOT IN (SELECT id FROM hosts)
              OR b_host_id NOT IN (SELECT id FROM hosts);
         DELETE FROM route_hops WHERE target_host_id NOT IN (SELECT id FROM hosts);
         UPDATE route_hops SET hop_host_id = NULL
           WHERE hop_host_id IS NOT NULL AND hop_host_id NOT IN (SELECT id FROM hosts);
         UPDATE sources SET vantage_host_id = NULL
           WHERE vantage_host_id IS NOT NULL AND vantage_host_id NOT IN (SELECT id FROM hosts);
         UPDATE hosts SET
            first_seen = (SELECT MIN(first_seen) FROM host_sources WHERE host_id = hosts.id),
            last_seen = (SELECT MAX(last_seen) FROM host_sources WHERE host_id = hosts.id)
           WHERE id IN (SELECT host_id FROM host_sources);
         -- A MAC only the removed source vouched for goes with it. A device
         -- known only by its MAC is its MAC, and keeps it; so does one whose
         -- MAC was never a matter of evidence (a multicast address).
         UPDATE hosts SET mac_address = '', vendor = NULL
           WHERE ip_address IS NOT NULL AND mac_address != ''
             AND id IN (SELECT host_id FROM vouched_macs)
             AND id NOT IN (SELECT host_id FROM evidence WHERE kind = 'mac');
         DELETE FROM vouched_macs;",
    )?;
    recount_link_protocols(conn, &sighted)
}

/// Give a source a name of the user's own, or with `None` (or nothing but
/// spaces) go back to its file name.
pub fn rename(conn: &Connection, id: i64, name: Option<&str>) -> Result<(), CoreError> {
    let name = name.map(str::trim).filter(|n| !n.is_empty());
    let changed = conn.execute(
        "UPDATE sources SET name = ?1 WHERE id = ?2",
        params![name, id],
    )?;
    if changed == 0 {
        return Err(CoreError::Internal(format!("no source {id}")));
    }
    Ok(())
}

/// Show, grey out or hide a source on the canvas.
pub fn set_display(conn: &Connection, id: i64, display: Display) -> Result<(), CoreError> {
    let changed = conn.execute(
        "UPDATE sources SET display = ?1 WHERE id = ?2",
        params![display.id(), id],
    )?;
    if changed == 0 {
        return Err(CoreError::Internal(format!("no source {id}")));
    }
    Ok(())
}

/// Put the project's files in the order given. Ids the list leaves out
/// keep their order after the ones it names, so a list made a moment
/// before another file landed still applies.
pub fn reorder(conn: &Connection, ids: &[i64]) -> Result<(), CoreError> {
    let known: Vec<i64> = conn
        .prepare("SELECT id FROM sources ORDER BY position, id")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let mut order: Vec<i64> = Vec::with_capacity(known.len());
    for id in ids.iter().chain(&known) {
        if known.contains(id) && !order.contains(id) {
            order.push(*id);
        }
    }
    let mut update = conn.prepare_cached("UPDATE sources SET position = ?1 WHERE id = ?2")?;
    for (index, id) in order.iter().enumerate() {
        update.execute(params![index as i64 + 1, id])?;
    }
    Ok(())
}

/// Every source in the project, in the user's order.
pub fn list(conn: &Connection) -> Result<Vec<SourceInfo>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, kind, format, tool, tool_version, label, args, started, finished,
                vantage_address, vantage_host_id, devices, services, path, added, size, frames,
                time_known, name, display
         FROM sources ORDER BY position, id",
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
            time_known: row.get::<_, i64>(17)? != 0,
            name: row.get(18)?,
            display: Display::from_id(&row.get::<_, String>(19)?),
            path: row.get(13)?,
            added: row.get(14)?,
            size: row.get(15)?,
            // Accounting this build cannot read is left out, not an error.
            frames: row
                .get::<_, Option<String>>(16)?
                .and_then(|json| serde_json::from_str(&json).ok()),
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
