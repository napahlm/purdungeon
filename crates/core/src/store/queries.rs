use std::collections::{BTreeMap, HashMap};

use rusqlite::{params, Connection};

use super::scans;
use crate::types::{
    Connection as NetConnection, Display, Evidence, Host, HostConnection, HostDetail, HostSighting,
    Mark, ProjectSummary, Question, QuestionOption, RouteHop, RouteLink, ServiceInfo, ViewMode,
};
use crate::CoreError;

// ── Bulk-import helper: insert a first-sighted host and return its id ────────
//
// The parser's in-memory host cache (preloaded from the DB on append) is the
// authority on which hosts exist, so this is a plain insert - a UNIQUE
// violation here would mean the cache is out of sync and should surface.

pub fn insert_host(
    conn: &Connection,
    mac: &str,
    ip: Option<&str>,
    vendor: Option<&str>,
    timestamp: f64,
) -> Result<i64, CoreError> {
    conn.prepare_cached(
        "INSERT INTO hosts (mac_address, ip_address, vendor, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?4)",
    )?
    .execute(params![mac, ip, vendor, timestamp])?;
    Ok(conn.last_insert_rowid())
}

/// The last column is whether a capture or live run has sighted the host:
/// a device no traffic source has seen is known from scans alone.
const HOST_COLUMNS: &str = "id, mac_address, ip_address, hostname, vendor, role,
    role_confidence, role_evidence, purdue_level, role_override, level_override,
    protocols, is_external, first_seen, last_seen, link_protocols, services,
    EXISTS(SELECT 1 FROM host_sources hs JOIN sources s ON s.id = hs.source_id
           WHERE hs.host_id = hosts.id AND s.kind IN ('capture', 'live')),
    network";

fn host_from_row(row: &rusqlite::Row) -> Result<Host, rusqlite::Error> {
    Ok(Host {
        id: row.get(0)?,
        mac_address: row.get(1)?,
        ip_address: row.get(2)?,
        hostname: row.get(3)?,
        vendor: row.get(4)?,
        role: row.get(5)?,
        role_confidence: row.get(6)?,
        role_evidence: row.get(7)?,
        purdue_level: row.get(8)?,
        role_override: row.get(9)?,
        level_override: row.get(10)?,
        protocols: row.get(11)?,
        is_external: row.get::<_, i64>(12)? != 0,
        first_seen: row.get(13)?,
        last_seen: row.get(14)?,
        link_protocols: row.get(15)?,
        services: row.get(16)?,
        observed: row.get::<_, i64>(17)? != 0,
        network: row.get(18)?,
        addresses: Vec::new(),
        // Filled in by `decorate`, which reads them for all hosts at once.
        networks: Vec::new(),
        gateway_to: Vec::new(),
        via: None,
        mark: None,
        display: Display::Shown,
        open_ports: 0,
        open_ports_display: Display::Shown,
        findings_critical: 0,
        findings_high: 0,
        findings_display: Display::Shown,
    })
}

/// What scans found on each device that the canvas marks it with: how many
/// ports are open, and how many critical and high findings it has.
#[derive(Default, Clone, Copy)]
struct ScanMarks {
    open_ports: i64,
    open_ports_dimmed: bool,
    critical: i64,
    high: i64,
    findings_dimmed: bool,
}

/// How a mark is drawn: greyed when every file behind it is, as usual
/// otherwise. A mark only hidden files are behind is not there at all (its
/// count is zero).
fn greyed_if(dimmed: bool) -> Display {
    if dimmed {
        Display::Dimmed
    } else {
        Display::Shown
    }
}

/// The marks of every device that has any. They are part of the picture,
/// so they follow the files like everything else on it: what only hidden
/// files know is not counted, and a mark is greyed when every file left
/// behind it is. A port, and a check on a port, counts once however many
/// files report it. Compliance checks are not counted: an audit fails
/// hundreds of them on any device, which says nothing about this one.
fn scan_marks(conn: &Connection) -> Result<HashMap<i64, ScanMarks>, CoreError> {
    let mut marks: HashMap<i64, ScanMarks> = HashMap::new();
    let mut stmt = conn.prepare_cached(
        "SELECT v.host_id, COUNT(DISTINCT v.transport || '/' || v.port),
                SUM(s.display != 'dimmed')
         FROM services v JOIN sources s ON s.id = v.source_id
         WHERE s.display != 'hidden'
         GROUP BY v.host_id",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let entry = marks.entry(row.get(0)?).or_default();
        entry.open_ports = row.get(1)?;
        entry.open_ports_dimmed = row.get::<_, i64>(2)? == 0;
    }
    let mut stmt = conn.prepare_cached(
        "SELECT f.host_id,
                COUNT(DISTINCT CASE WHEN f.severity = 4
                    THEN f.plugin_id || '/' || f.port || '/' || f.protocol END),
                COUNT(DISTINCT CASE WHEN f.severity = 3
                    THEN f.plugin_id || '/' || f.port || '/' || f.protocol END),
                SUM(s.display != 'dimmed')
         FROM scan_findings f JOIN sources s ON s.id = f.source_id
         WHERE f.severity >= 3 AND f.compliance = 0 AND s.display != 'hidden'
         GROUP BY f.host_id",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let entry = marks.entry(row.get(0)?).or_default();
        entry.critical = row.get(1)?;
        entry.high = row.get(2)?;
        entry.findings_dimmed = row.get::<_, i64>(3)? == 0;
    }
    Ok(marks)
}

/// Rows of `(host id, text)` gathered per host, in the order the query
/// gives them.
fn per_host(conn: &Connection, sql: &str) -> Result<HashMap<i64, Vec<String>>, CoreError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut map: HashMap<i64, Vec<String>> = HashMap::new();
    for row in rows {
        let (host_id, text) = row?;
        map.entry(host_id).or_default().push(text);
    }
    Ok(map)
}

/// How many sources a thing is known from, and how many of them are
/// hidden and greyed out.
#[derive(Default, Clone, Copy)]
struct Shown {
    total: i64,
    hidden: i64,
    dimmed: i64,
}

/// Per id (a host's or a conversation's), how its sources are drawn.
/// `None` when every source is shown as usual, which is nearly always and
/// saves reading the whole table.
fn source_display(
    conn: &Connection,
    sql: &'static str,
) -> Result<Option<HashMap<i64, Shown>>, CoreError> {
    let any: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sources WHERE display != 'shown')",
        [],
        |row| row.get(0),
    )?;
    if !any {
        return Ok(None);
    }
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            Shown {
                total: row.get(1)?,
                hidden: row.get(2)?,
                dimmed: row.get(3)?,
            },
        ))
    })?;
    Ok(Some(rows.collect::<Result<_, _>>()?))
}

/// Fill in what a host row does not carry itself: its further addresses,
/// the networks it sits in and leads to, the user's mark on it, and how it
/// is drawn. Read for all hosts at once, whether `hosts` is all of them or
/// one.
fn decorate(conn: &Connection, hosts: &mut [Host]) -> Result<(), CoreError> {
    let mut addresses = per_host(
        conn,
        "SELECT host_id, address FROM host_addresses ORDER BY address",
    )?;
    let mut further_networks = per_host(
        conn,
        "SELECT DISTINCT host_id, network FROM host_addresses
         WHERE network IS NOT NULL ORDER BY network",
    )?;
    let mut gateways = per_host(
        conn,
        "SELECT host_id, network FROM host_gateways ORDER BY network",
    )?;
    let vias: HashMap<i64, i64> = conn
        .prepare("SELECT host_id, via_host_id FROM host_vias")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let marks = per_host(conn, "SELECT host_id, display FROM host_marks")?;
    let sources = source_display(
        conn,
        "SELECT hs.host_id, COUNT(*), SUM(s.display = 'hidden'), SUM(s.display = 'dimmed')
         FROM host_sources hs JOIN sources s ON s.id = hs.source_id GROUP BY hs.host_id",
    )?;
    let scans = scan_marks(conn)?;
    for host in hosts {
        if let Some(found) = scans.get(&host.id) {
            host.open_ports = found.open_ports;
            host.open_ports_display = greyed_if(found.open_ports_dimmed);
            host.findings_critical = found.critical;
            host.findings_high = found.high;
            host.findings_display = greyed_if(found.findings_dimmed);
        }
        host.addresses = addresses.remove(&host.id).unwrap_or_default();
        host.networks = host.network.iter().cloned().collect();
        for network in further_networks.remove(&host.id).unwrap_or_default() {
            if !host.networks.contains(&network) {
                host.networks.push(network);
            }
        }
        host.gateway_to = gateways.remove(&host.id).unwrap_or_default();
        host.via = vias.get(&host.id).copied();
        host.mark = marks
            .get(&host.id)
            .and_then(|mark| mark.first())
            .and_then(|mark| Mark::from_id(mark));
        let shown = sources
            .as_ref()
            .and_then(|by_host| by_host.get(&host.id))
            .copied()
            .unwrap_or_default();
        host.display = Display::resolve(host.mark, shown.total, shown.hidden, shown.dimmed);
    }
    Ok(())
}

pub fn get_all_hosts(conn: &Connection) -> Result<Vec<Host>, CoreError> {
    let mut stmt = conn.prepare(&format!("SELECT {HOST_COLUMNS} FROM hosts"))?;
    let mut hosts = stmt
        .query_map([], host_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    decorate(conn, &mut hosts)?;
    Ok(hosts)
}

pub fn get_findings(conn: &Connection) -> Result<Vec<crate::types::Finding>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, kind, severity, title, detail, host_ids, connection_ids
         FROM findings
         ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, id",
    )?;
    let parse_ids =
        |s: String| -> Vec<i64> { s.split(',').filter_map(|p| p.parse().ok()).collect() };
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
        ))
    })?;
    let mut findings = Vec::new();
    for row in rows {
        let (id, kind, severity, title, detail, host_ids, connection_ids) = row?;
        findings.push(crate::types::Finding {
            id,
            kind,
            severity,
            title,
            detail,
            host_ids: parse_ids(host_ids),
            connection_ids: parse_ids(connection_ids),
        });
    }
    Ok(findings)
}

pub fn set_role_override(
    conn: &Connection,
    host_id: i64,
    role: Option<&str>,
) -> Result<(), CoreError> {
    conn.execute(
        "UPDATE hosts SET role_override = ?1 WHERE id = ?2",
        params![role, host_id],
    )?;
    Ok(())
}

pub fn set_level_override(
    conn: &Connection,
    host_id: i64,
    level: Option<i64>,
) -> Result<(), CoreError> {
    conn.execute(
        "UPDATE hosts SET level_override = ?1 WHERE id = ?2",
        params![level, host_id],
    )?;
    Ok(())
}

pub fn get_all_connections(conn: &Connection) -> Result<Vec<NetConnection>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, src_host_id, dst_host_id, src_port, dst_port, protocol,
                app_protocol, packet_count, byte_count, first_seen, last_seen, vlan_id
         FROM connections",
    )?;
    let sources = source_display(
        conn,
        "SELECT cs.connection_id, COUNT(*), SUM(s.display = 'hidden'), SUM(s.display = 'dimmed')
         FROM connection_sources cs JOIN sources s ON s.id = cs.source_id
         GROUP BY cs.connection_id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(NetConnection {
            id: row.get(0)?,
            src_host_id: row.get(1)?,
            dst_host_id: row.get(2)?,
            src_port: row.get(3)?,
            dst_port: row.get(4)?,
            protocol: row.get(5)?,
            app_protocol: row.get(6)?,
            packet_count: row.get(7)?,
            byte_count: row.get(8)?,
            first_seen: row.get(9)?,
            last_seen: row.get(10)?,
            vlan_id: row.get(11)?,
            display: Display::Shown,
        })
    })?;
    let mut connections = Vec::new();
    for row in rows {
        let mut connection = row?;
        if let Some(shown) = sources.as_ref().and_then(|by_id| by_id.get(&connection.id)) {
            connection.display = Display::resolve(None, shown.total, shown.hidden, shown.dimmed);
        }
        connections.push(connection);
    }
    Ok(connections)
}

pub fn get_time_range(conn: &Connection) -> Result<(f64, f64), CoreError> {
    let mut stmt = conn
        .prepare("SELECT COALESCE(MIN(timestamp), 0), COALESCE(MAX(timestamp), 0) FROM packets")?;
    let range = stmt.query_row([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(range)
}

/// Traffic volume over time as a dense array of `buckets` equal slices of the
/// capture's span - zeros included, so the caller can draw it directly.
pub fn get_traffic_histogram(
    conn: &Connection,
    buckets: usize,
) -> Result<Vec<crate::types::HistogramBucket>, CoreError> {
    let (min_ts, max_ts) = get_time_range(conn)?;
    if buckets == 0 || max_ts <= min_ts {
        return Ok(Vec::new());
    }
    let width = (max_ts - min_ts) / buckets as f64;
    let mut out: Vec<crate::types::HistogramBucket> = (0..buckets)
        .map(|i| crate::types::HistogramBucket {
            start: min_ts + i as f64 * width,
            packet_count: 0,
            byte_count: 0,
        })
        .collect();

    let mut stmt = conn.prepare(
        "SELECT CAST((timestamp - ?1) / ?2 AS INTEGER), COUNT(*), COALESCE(SUM(length), 0)
         FROM packets GROUP BY 1",
    )?;
    let rows = stmt.query_map(params![min_ts, width], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    for row in rows {
        let (idx, packets, bytes) = row?;
        // The capture's last timestamp lands exactly on the upper edge -
        // clamp it into the final bucket.
        let idx = (idx.max(0) as usize).min(buckets - 1);
        out[idx].packet_count += packets;
        out[idx].byte_count += bytes;
    }
    Ok(out)
}

/// Remember where the user put a device in one view of the canvas.
pub fn save_node_position(
    conn: &Connection,
    host_id: i64,
    layout: ViewMode,
    x: f64,
    y: f64,
) -> Result<(), CoreError> {
    conn.execute(
        "INSERT INTO node_positions (host_id, layout, x, y) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(host_id, layout) DO UPDATE SET x = ?3, y = ?4",
        params![host_id, layout.id(), x, y],
    )?;
    Ok(())
}

/// The same for many devices at once: what the network view writes when
/// its layout has come to rest.
pub fn save_node_positions(
    conn: &Connection,
    layout: ViewMode,
    positions: &[(i64, f64, f64)],
) -> Result<(), CoreError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO node_positions (host_id, layout, x, y) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(host_id, layout) DO UPDATE SET x = ?3, y = ?4",
    )?;
    for (host_id, x, y) in positions {
        stmt.execute(params![host_id, layout.id(), x, y])?;
    }
    Ok(())
}

/// Where the user put each bubble of the network view, by key.
pub fn get_bubble_positions(conn: &Connection) -> Result<Vec<(String, f64, f64)>, CoreError> {
    let mut stmt = conn.prepare("SELECT key, x, y FROM bubble_positions ORDER BY key")?;
    let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    rows.collect::<Result<_, _>>().map_err(CoreError::from)
}

pub fn save_bubble_positions(
    conn: &Connection,
    positions: &[(String, f64, f64)],
) -> Result<(), CoreError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO bubble_positions (key, x, y) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET x = ?2, y = ?3",
    )?;
    for (key, x, y) in positions {
        stmt.execute(params![key, x, y])?;
    }
    Ok(())
}

pub fn get_node_positions(
    conn: &Connection,
    layout: ViewMode,
) -> Result<Vec<(i64, f64, f64)>, CoreError> {
    let mut stmt = conn.prepare("SELECT host_id, x, y FROM node_positions WHERE layout = ?1")?;
    let rows = stmt.query_map(params![layout.id()], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    })?;
    let mut positions = Vec::new();
    for row in rows {
        positions.push(row?);
    }
    Ok(positions)
}

pub fn get_host_detail(conn: &Connection, host_id: i64) -> Result<HostDetail, CoreError> {
    let mut host = conn.query_row(
        &format!("SELECT {HOST_COLUMNS} FROM hosts WHERE id = ?1"),
        params![host_id],
        host_from_row,
    )?;
    decorate(conn, std::slice::from_mut(&mut host))?;

    let mut stmt = conn.prepare(
        "SELECT c.id, COALESCE(h.ip_address, h.mac_address), h.mac_address,
                CASE WHEN c.src_host_id = ?1 THEN 'outbound' ELSE 'inbound' END,
                c.src_port, c.dst_port, c.protocol, c.app_protocol,
                c.packet_count, c.byte_count, c.first_seen, c.last_seen
         FROM connections c
         JOIN hosts h ON h.id = CASE WHEN c.src_host_id = ?1 THEN c.dst_host_id ELSE c.src_host_id END
         WHERE c.src_host_id = ?1 OR c.dst_host_id = ?1
         ORDER BY c.packet_count DESC",
    )?;
    let connections: Vec<HostConnection> = stmt
        .query_map(params![host_id], |row| {
            Ok(HostConnection {
                connection_id: row.get(0)?,
                peer_ip: row.get(1)?,
                peer_mac: row.get(2)?,
                direction: row.get(3)?,
                src_port: row.get(4)?,
                dst_port: row.get(5)?,
                protocol: row.get(6)?,
                app_protocol: row.get(7)?,
                packet_count: row.get(8)?,
                byte_count: row.get(9)?,
                first_seen: row.get(10)?,
                last_seen: row.get(11)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let (total_packets, total_bytes) = conn.query_row(
        "SELECT COALESCE(SUM(packet_count), 0), COALESCE(SUM(byte_count), 0)
         FROM connections WHERE src_host_id = ?1 OR dst_host_id = ?1",
        params![host_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;

    let mut stmt = conn.prepare(
        "SELECT DISTINCT vlan_id FROM connections
         WHERE vlan_id IS NOT NULL AND (src_host_id = ?1 OR dst_host_id = ?1)
         ORDER BY vlan_id",
    )?;
    let vlans: Vec<i64> = stmt
        .query_map(params![host_id], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;

    let evidence = get_host_evidence(conn, host_id)?;
    let (scripts, mut port_scripts) = scans::host_scripts(conn, host_id)?;
    let mut services = get_host_services(conn, host_id)?;
    for service in &mut services {
        let key = (service.port, service.transport.clone());
        service.scripts = port_scripts.remove(&key).unwrap_or_default();
    }
    let findings = scans::host_findings(conn, host_id)?;
    let sightings = get_host_sightings(conn, host_id)?;
    let route = get_route_to(conn, host_id)?;
    let routes_through = conn.query_row(
        "SELECT COUNT(DISTINCT target_host_id) FROM route_hops
         WHERE hop_host_id = ?1 AND target_host_id != ?1",
        params![host_id],
        |row| row.get(0),
    )?;

    Ok(HostDetail {
        host,
        connections,
        total_packets,
        total_bytes,
        vlans,
        evidence,
        services,
        scripts,
        findings,
        sightings,
        route,
        routes_through,
    })
}

/// Push `value` unless it is already there: source lists stay in the order
/// the sources were added.
fn push_distinct(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// Everything the sources said about a device, by kind then confidence.
/// A row is stored per file; the same fact from several files is shown once,
/// with the files that said it.
pub fn get_host_evidence(conn: &Connection, host_id: i64) -> Result<Vec<Evidence>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT e.id, e.kind, e.value, e.source_protocol, e.first_seen, e.last_seen,
                e.confidence, e.count, COALESCE(s.name, s.label)
         FROM evidence e LEFT JOIN sources s ON s.id = e.source_id
         WHERE e.host_id = ?1
         ORDER BY e.id",
    )?;
    let rows = stmt.query_map(params![host_id], |row| {
        Ok((
            Evidence {
                id: row.get(0)?,
                host_id,
                kind: row.get(1)?,
                value: row.get(2)?,
                source_protocol: row.get(3)?,
                first_seen: row.get(4)?,
                last_seen: row.get(5)?,
                confidence: row.get(6)?,
                count: row.get(7)?,
                sources: Vec::new(),
            },
            row.get::<_, Option<String>>(8)?,
        ))
    })?;
    let mut merged: Vec<Evidence> = Vec::new();
    let mut index: HashMap<(String, String, String), usize> = HashMap::new();
    for row in rows {
        let (fact, source) = row?;
        let key = (
            fact.kind.clone(),
            fact.value.clone(),
            fact.source_protocol.clone(),
        );
        let at = if let Some(&at) = index.get(&key) {
            let known = &mut merged[at];
            known.first_seen = known.first_seen.min(fact.first_seen);
            known.last_seen = known.last_seen.max(fact.last_seen);
            known.confidence = known.confidence.max(fact.confidence);
            known.count += fact.count;
            at
        } else {
            index.insert(key, merged.len());
            merged.push(fact);
            merged.len() - 1
        };
        if let Some(source) = source {
            push_distinct(&mut merged[at].sources, source);
        }
    }
    merged.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then(b.confidence.total_cmp(&a.confidence))
            .then(b.count.cmp(&a.count))
            .then(a.value.cmp(&b.value))
            .then(a.id.cmp(&b.id))
    });
    Ok(merged)
}

/// Ports scans found open on a device, one entry per port and transport
/// however many files reported it. The most confident report names it.
pub fn get_host_services(conn: &Connection, host_id: i64) -> Result<Vec<ServiceInfo>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT v.port, v.transport, v.name, v.app_protocol, v.product, v.version, v.extra,
                v.confidence, v.first_seen, v.last_seen, s.tool, COALESCE(s.name, s.label)
         FROM services v JOIN sources s ON s.id = v.source_id
         WHERE v.host_id = ?1
         ORDER BY v.confidence DESC, v.id",
    )?;
    let rows = stmt.query_map(params![host_id], |row| {
        Ok(ServiceInfo {
            port: row.get(0)?,
            transport: row.get(1)?,
            name: row.get(2)?,
            app_protocol: row.get(3)?,
            product: row.get(4)?,
            version: row.get(5)?,
            extra: row.get(6)?,
            confidence: row.get(7)?,
            first_seen: row.get(8)?,
            last_seen: row.get(9)?,
            tools: vec![row.get(10)?],
            sources: vec![row.get(11)?],
            // Filled in by `get_host_detail`, which reads them for the
            // whole device at once.
            scripts: Vec::new(),
        })
    })?;
    let mut merged: BTreeMap<(u16, String), ServiceInfo> = BTreeMap::new();
    for row in rows {
        let report = row?;
        let key = (report.port, report.transport.clone());
        let Some(known) = merged.get_mut(&key) else {
            merged.insert(key, report);
            continue;
        };
        // Rows arrive most confident first, so only gaps are filled in.
        known.name = known.name.take().or(report.name);
        known.app_protocol = known.app_protocol.take().or(report.app_protocol);
        known.product = known.product.take().or(report.product);
        known.version = known.version.take().or(report.version);
        known.extra = known.extra.take().or(report.extra);
        known.first_seen = known.first_seen.min(report.first_seen);
        known.last_seen = known.last_seen.max(report.last_seen);
        for tool in report.tools {
            push_distinct(&mut known.tools, tool);
        }
        for source in report.sources {
            push_distinct(&mut known.sources, source);
        }
    }
    Ok(merged.into_values().collect())
}

pub fn get_host_sightings(conn: &Connection, host_id: i64) -> Result<Vec<HostSighting>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT s.id, COALESCE(s.name, s.label), s.kind, s.tool, hs.first_seen, hs.last_seen
         FROM host_sources hs JOIN sources s ON s.id = hs.source_id
         WHERE hs.host_id = ?1 ORDER BY s.id",
    )?;
    let rows = stmt.query_map(params![host_id], |row| {
        Ok(HostSighting {
            source_id: row.get(0)?,
            label: row.get(1)?,
            kind: row.get(2)?,
            tool: row.get(3)?,
            first_seen: row.get(4)?,
            last_seen: row.get(5)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
}

/// The route traced to a device, from the first source that traced one.
/// Hops that did not answer are filled in as blanks so the list reads as
/// the path it is.
pub fn get_route_to(conn: &Connection, host_id: i64) -> Result<Vec<RouteHop>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT r.ttl, r.hop_host_id, r.rtt_ms,
                COALESCE(h.ip_address, h.hostname, h.mac_address, '')
         FROM route_hops r LEFT JOIN hosts h ON h.id = r.hop_host_id
         WHERE r.target_host_id = ?1
           AND r.source_id = (SELECT MIN(source_id) FROM route_hops WHERE target_host_id = ?1)
         ORDER BY r.ttl",
    )?;
    let rows = stmt.query_map(params![host_id], |row| {
        Ok(RouteHop {
            ttl: row.get(0)?,
            host_id: row.get(1)?,
            label: row.get(3)?,
            rtt_ms: row.get(2)?,
        })
    })?;
    let mut route: Vec<RouteHop> = Vec::new();
    for row in rows {
        let hop = row?;
        let mut expected = route.last().map_or(1, |last| last.ttl + 1);
        while expected < hop.ttl {
            route.push(RouteHop {
                ttl: expected,
                host_id: None,
                label: String::new(),
                rtt_ms: None,
            });
            expected += 1;
        }
        route.push(hop);
    }
    Ok(route)
}

/// One traced route as stored: `(source, target, vantage)` and its answered
/// hops in order.
struct TracedRoute {
    source: i64,
    display: Display,
    label: String,
    target: i64,
    vantage: Option<i64>,
    hops: Vec<(i64, i64)>,
}

fn traced_routes(conn: &Connection) -> Result<Vec<TracedRoute>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT r.source_id, r.target_host_id, r.ttl, r.hop_host_id, COALESCE(s.name, s.label),
                s.vantage_host_id, s.display
         FROM route_hops r JOIN sources s ON s.id = r.source_id
         WHERE r.hop_host_id IS NOT NULL
         ORDER BY r.source_id, r.target_host_id, r.ttl",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Option<i64>>(5)?,
            row.get::<_, String>(6)?,
        ))
    })?;
    let mut routes: Vec<TracedRoute> = Vec::new();
    let mut current: Option<(i64, i64)> = None;
    for row in rows {
        let (source, target, ttl, hop, label, vantage, display) = row?;
        if current != Some((source, target)) {
            current = Some((source, target));
            routes.push(TracedRoute {
                source,
                display: Display::from_id(&display),
                label,
                target,
                vantage,
                hops: Vec::new(),
            });
        }
        if let Some(route) = routes.last_mut() {
            route.hops.push((ttl, hop));
        }
    }
    Ok(routes)
}

/// The links traced routes imply: each pair of devices next to each other
/// on a route, from the vantage point (when it is known) through every
/// router to the target. A target with no router before it sits on the
/// scanner's own segment and gets no link: that it is reachable says
/// nothing about how the network is laid out.
pub fn get_route_links(conn: &Connection) -> Result<Vec<RouteLink>, CoreError> {
    let mut links: BTreeMap<(i64, i64), RouteLink> = BTreeMap::new();
    // Per link, how each file that traced it is drawn.
    let mut drawn: HashMap<(i64, i64), BTreeMap<i64, Display>> = HashMap::new();
    for route in traced_routes(conn)? {
        let routers = route
            .hops
            .iter()
            .filter(|(_, h)| *h != route.target)
            .count();
        if routers == 0 {
            continue;
        }
        let mut path: Vec<(i64, i64)> = Vec::with_capacity(route.hops.len() + 2);
        if let Some(vantage) = route.vantage {
            path.push((0, vantage));
        }
        path.extend(route.hops.iter().copied());
        // A trace that never reached its target still ends there: the
        // target is somewhere behind the last hop that answered.
        if let Some(&(ttl, last)) = path.last() {
            if last != route.target {
                path.push((ttl + 2, route.target));
            }
        }
        for pair in path.windows(2) {
            let ((ttl_a, from), (ttl_b, to)) = (pair[0], pair[1]);
            if from == to {
                continue;
            }
            let link = links.entry((from, to)).or_insert(RouteLink {
                from_host_id: from,
                to_host_id: to,
                routes: 0,
                silent_hops: 0,
                sources: Vec::new(),
                display: Display::Shown,
            });
            link.routes += 1;
            link.silent_hops = link.silent_hops.max(ttl_b - ttl_a - 1);
            push_distinct(&mut link.sources, route.label.clone());
            drawn
                .entry((from, to))
                .or_default()
                .insert(route.source, route.display);
        }
    }
    for (pair, link) in &mut links {
        let by_file = &drawn[pair];
        let count = |how: Display| by_file.values().filter(|d| **d == how).count() as i64;
        link.display = Display::resolve(
            None,
            by_file.len() as i64,
            count(Display::Hidden),
            count(Display::Dimmed),
        );
    }
    Ok(links.into_values().collect())
}

pub fn get_questions(conn: &Connection) -> Result<Vec<Question>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT q.id, q.key, q.kind, q.title, q.detail, q.options, q.default_option,
                d.answer, q.host_ids, q.source_id
         FROM questions q LEFT JOIN decisions d ON d.key = q.key
         ORDER BY q.id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            Question {
                id: row.get(0)?,
                key: row.get(1)?,
                kind: row.get(2)?,
                title: row.get(3)?,
                detail: row.get(4)?,
                options: Vec::new(),
                default_option: row.get(6)?,
                answer: row.get(7)?,
                host_ids: row
                    .get::<_, String>(8)?
                    .split(',')
                    .filter_map(|p| p.parse().ok())
                    .collect(),
                source_id: row.get(9)?,
            },
            row.get::<_, String>(5)?,
        ))
    })?;
    let mut questions = Vec::new();
    for row in rows {
        let (mut question, options) = row?;
        question.options = serde_json::from_str::<Vec<QuestionOption>>(&options)
            .map_err(|e| CoreError::Internal(format!("stored question options: {e}")))?;
        questions.push(question);
    }
    Ok(questions)
}

/// How much is in the project, for a list of recent ones. Devices are the
/// ones the canvas draws: broadcast and multicast pseudo-hosts are left out.
pub fn get_summary(conn: &Connection) -> Result<ProjectSummary, CoreError> {
    let files = conn.query_row("SELECT COUNT(*) FROM sources", [], |row| row.get(0))?;
    let devices = conn.query_row(
        "SELECT COUNT(*) FROM hosts WHERE COALESCE(role_override, role) != 'broadcast'",
        [],
        |row| row.get(0),
    )?;
    Ok(ProjectSummary { files, devices })
}
