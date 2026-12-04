//! Changing which rows are one device: merging two hosts that turned out to
//! be the same, and splitting one that turned out to be two. Both move
//! rows; neither invents or drops a fact.

use std::net::IpAddr;

use rusqlite::{params, Connection, OptionalExtension};

use crate::ingest::evidence::kind;
use crate::CoreError;

/// Evidence at or above this confidence names a device's own MAC address:
/// ARP, DHCP, LLDP/CDP, or a scan or table that asked the device itself. A
/// frame's source MAC (0.5) may be the last router's and does not count.
pub const OWN_MAC_CONFIDENCE: f64 = 0.9;

struct HostRow {
    ip: Option<String>,
    mac: String,
    link_protocols: String,
}

fn host_row(conn: &Connection, id: i64) -> Result<HostRow, CoreError> {
    conn.query_row(
        "SELECT ip_address, mac_address, link_protocols FROM hosts WHERE id = ?1",
        params![id],
        |row| {
            Ok(HostRow {
                ip: row.get(0)?,
                mac: row.get(1)?,
                link_protocols: row.get(2)?,
            })
        },
    )
    .map_err(CoreError::from)
}

/// The earliest source that saw a host, to credit a fact that predates the
/// evidence table's need for it.
fn first_source(conn: &Connection, host_id: i64) -> Result<i64, CoreError> {
    conn.query_row(
        "SELECT COALESCE(MIN(source_id), 0) FROM host_sources WHERE host_id = ?1",
        params![host_id],
        |row| row.get(0),
    )
    .map_err(CoreError::from)
}

/// A device known only by its MAC carries no `mac` evidence: its MAC is its
/// identity. Before it stops being a row of its own, write that MAC down as
/// evidence on the host that takes over, credited to the link-layer
/// protocol and source that announced it.
fn keep_mac_as_evidence(
    conn: &Connection,
    onto: i64,
    from: i64,
    row: &HostRow,
) -> Result<(), CoreError> {
    if row.ip.is_some() || row.mac.is_empty() {
        return Ok(());
    }
    // A scan that named the MAC already wrote it down, with better credit.
    let recorded: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM evidence WHERE host_id = ?1 AND kind = ?2 AND value = ?3)",
        params![from, kind::MAC, row.mac],
        |r| r.get(0),
    )?;
    if recorded {
        return Ok(());
    }
    let protocol = row
        .link_protocols
        .split(',')
        .find(|p| !p.is_empty())
        .unwrap_or("announcement");
    let (first, last): (f64, f64) = conn.query_row(
        "SELECT first_seen, last_seen FROM hosts WHERE id = ?1",
        params![from],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    conn.execute(
        "INSERT INTO evidence
            (host_id, kind, value, source_protocol, first_seen, last_seen, confidence, count,
             source_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)
         ON CONFLICT(host_id, kind, value, source_protocol, source_id) DO NOTHING",
        params![
            onto,
            kind::MAC,
            row.mac,
            protocol,
            first,
            last,
            OWN_MAC_CONFIDENCE,
            first_source(conn, from)?
        ],
    )?;
    Ok(())
}

/// Fold host `absorb` into host `keep`: every conversation, fact, service,
/// route and sighting of `absorb` becomes `keep`'s, `absorb`'s addresses
/// become further addresses of `keep`, and the `absorb` row goes. `keep`
/// stays known by its own address unless it had none.
pub fn merge_hosts(conn: &Connection, keep: i64, absorb: i64) -> Result<(), CoreError> {
    if keep == absorb {
        return Ok(());
    }
    let kept = host_row(conn, keep)?;
    let gone = host_row(conn, absorb)?;
    keep_mac_as_evidence(conn, keep, absorb, &gone)?;

    conn.execute(
        "INSERT INTO evidence
            (host_id, kind, value, source_protocol, first_seen, last_seen, confidence, count,
             source_id)
         SELECT ?1, kind, value, source_protocol, first_seen, last_seen, confidence, count,
                source_id
         FROM evidence WHERE host_id = ?2
         ON CONFLICT(host_id, kind, value, source_protocol, source_id) DO UPDATE SET
            first_seen = MIN(first_seen, excluded.first_seen),
            last_seen = MAX(last_seen, excluded.last_seen),
            confidence = MAX(confidence, excluded.confidence),
            count = count + excluded.count",
        params![keep, absorb],
    )?;
    conn.execute(
        "INSERT INTO host_sources (host_id, source_id, first_seen, last_seen, links)
         SELECT ?1, source_id, first_seen, last_seen, links FROM host_sources WHERE host_id = ?2
         ON CONFLICT(host_id, source_id) DO UPDATE SET
            first_seen = MIN(first_seen, excluded.first_seen),
            last_seen = MAX(last_seen, excluded.last_seen),
            links = links | excluded.links",
        params![keep, absorb],
    )?;
    // A port both rows list for the same source is the same port.
    conn.execute(
        "UPDATE OR IGNORE services SET host_id = ?1 WHERE host_id = ?2",
        params![keep, absorb],
    )?;
    conn.execute(
        "UPDATE OR IGNORE route_hops SET target_host_id = ?1 WHERE target_host_id = ?2",
        params![keep, absorb],
    )?;
    for statement in [
        "UPDATE route_hops SET hop_host_id = ?1 WHERE hop_host_id = ?2",
        "UPDATE connections SET src_host_id = ?1 WHERE src_host_id = ?2",
        "UPDATE connections SET dst_host_id = ?1 WHERE dst_host_id = ?2",
        "UPDATE modbus_events SET src_host_id = ?1 WHERE src_host_id = ?2",
        "UPDATE modbus_events SET dst_host_id = ?1 WHERE dst_host_id = ?2",
        "UPDATE host_addresses SET host_id = ?1 WHERE host_id = ?2",
        "UPDATE sources SET vantage_host_id = ?1 WHERE vantage_host_id = ?2",
    ] {
        conn.execute(statement, params![keep, absorb])?;
    }
    conn.execute(
        "UPDATE hosts SET
            first_seen = MIN(first_seen, (SELECT first_seen FROM hosts WHERE id = ?2)),
            last_seen = MAX(last_seen, (SELECT last_seen FROM hosts WHERE id = ?2)),
            role_override = COALESCE(role_override, (SELECT role_override FROM hosts WHERE id = ?2)),
            level_override = COALESCE(level_override, (SELECT level_override FROM hosts WHERE id = ?2)),
            link_protocols = ?3
         WHERE id = ?1",
        params![
            keep,
            absorb,
            union_csv(&kept.link_protocols, &gone.link_protocols)
        ],
    )?;
    super::marks::follow_merge(conn, keep, absorb)?;
    super::scans::follow_merge(conn, keep, absorb)?;
    // Where the user put the absorbed device stands in for the kept one
    // in any view the kept one was never placed in.
    conn.execute(
        "UPDATE OR IGNORE node_positions SET host_id = ?1 WHERE host_id = ?2",
        params![keep, absorb],
    )?;
    for table in ["evidence", "host_sources", "services", "node_positions"] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE host_id = ?1"),
            params![absorb],
        )?;
    }
    conn.execute(
        "DELETE FROM route_hops WHERE target_host_id = ?1",
        params![absorb],
    )?;
    conn.execute("DELETE FROM hosts WHERE id = ?1", params![absorb])?;

    // The address `absorb` was known by: `keep`'s own if it had none, a
    // further address otherwise.
    if let Some(address) = gone.ip {
        if kept.ip.is_none() {
            conn.execute(
                "UPDATE hosts SET ip_address = ?1 WHERE id = ?2",
                params![address, keep],
            )?;
        } else {
            add_address(conn, keep, &address)?;
        }
    }
    // A fact that the device was "also seen at" its own address says nothing.
    conn.execute(
        "DELETE FROM evidence WHERE host_id = ?1 AND kind = ?2
           AND value = (SELECT ip_address FROM hosts WHERE id = ?1)",
        params![keep, kind::ADDRESS],
    )?;
    fold_twin_connections(conn, keep)
}

/// After two devices became one, two conversation rows can describe the
/// same conversation (same ends, ports and protocol). Fold each such pair
/// into the older row: its packets and events move, its counts add up.
fn fold_twin_connections(conn: &Connection, host: i64) -> Result<(), CoreError> {
    let twins: Vec<(i64, i64)> = conn
        .prepare(
            "SELECT b.id, MIN(a.id) FROM connections a
             JOIN connections b
               ON b.src_host_id = a.src_host_id AND b.dst_host_id = a.dst_host_id
              AND b.src_port = a.src_port AND b.dst_port = a.dst_port
              AND b.protocol = a.protocol AND b.id > a.id
             WHERE a.src_host_id = ?1 OR a.dst_host_id = ?1
             GROUP BY b.id",
        )?
        .query_map(params![host], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (twin, into) in twins {
        conn.execute(
            "UPDATE connections SET
                packet_count = connections.packet_count + t.packet_count,
                byte_count = connections.byte_count + t.byte_count,
                first_seen = MIN(connections.first_seen, t.first_seen),
                last_seen = MAX(connections.last_seen, t.last_seen),
                app_protocol = COALESCE(connections.app_protocol, t.app_protocol),
                vlan_id = COALESCE(connections.vlan_id, t.vlan_id)
             FROM (SELECT * FROM connections WHERE id = ?2) AS t
             WHERE connections.id = ?1",
            params![into, twin],
        )?;
        for statement in [
            "UPDATE packets SET connection_id = ?1 WHERE connection_id = ?2",
            "UPDATE modbus_events SET connection_id = ?1 WHERE connection_id = ?2",
            "INSERT OR IGNORE INTO connection_sources (connection_id, source_id)
               SELECT ?1, source_id FROM connection_sources WHERE connection_id = ?2",
        ] {
            conn.execute(statement, params![into, twin])?;
        }
        conn.execute(
            "DELETE FROM connection_sources WHERE connection_id = ?1",
            params![twin],
        )?;
        conn.execute("DELETE FROM connections WHERE id = ?1", params![twin])?;
    }
    Ok(())
}

fn union_csv(a: &str, b: &str) -> String {
    let mut all: Vec<&str> = a
        .split(',')
        .chain(b.split(','))
        .filter(|p| !p.is_empty())
        .collect();
    all.sort_unstable();
    all.dedup();
    all.join(",")
}

/// Record a further address for a host. An address that is already some
/// host's own or further address is left where it is.
pub fn add_address(conn: &Connection, host_id: i64, address: &str) -> Result<(), CoreError> {
    let taken: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM hosts WHERE ip_address = ?1)
             OR EXISTS(SELECT 1 FROM host_addresses WHERE address = ?1)",
        params![address],
        |row| row.get(0),
    )?;
    if !taken {
        conn.execute(
            "INSERT INTO host_addresses (address, host_id) VALUES (?1, ?2)",
            params![address, host_id],
        )?;
    }
    Ok(())
}

/// Make `address` one of the host's: the address it is known by if it had
/// none (a device heard only by MAC until now), a further address
/// otherwise.
pub fn give_address(conn: &Connection, host_id: i64, address: &str) -> Result<(), CoreError> {
    let row = host_row(conn, host_id)?;
    if row.ip.is_some() {
        return add_address(conn, host_id, address);
    }
    keep_mac_as_evidence(conn, host_id, host_id, &row)?;
    conn.execute(
        "UPDATE hosts SET ip_address = ?1 WHERE id = ?2",
        params![address, host_id],
    )?;
    Ok(())
}

/// The host a MAC-only device row has, if there is one for `mac`.
pub fn mac_only_host(conn: &Connection, mac: &str) -> Result<Option<i64>, CoreError> {
    conn.query_row(
        "SELECT id FROM hosts WHERE ip_address IS NULL AND mac_address = ?1",
        params![mac],
        |row| row.get(0),
    )
    .optional()
    .map_err(CoreError::from)
}

/// Split the device with MAC `mac` out of host `host_id`, which more than
/// one MAC has been seen at: the address changed hands. The device becomes
/// a row of its own, known by its MAC, and takes with it everything the
/// scans, tables and inventories that named that MAC said about the
/// address. Conversations stay with the address: a capture does not record
/// which MAC each packet of a flow came from.
///
/// Returns the split-off host, or `None` when no source that can be moved
/// vouches for `mac` (only captures saw it).
pub fn split_host(conn: &Connection, host_id: i64, mac: &str) -> Result<Option<i64>, CoreError> {
    let address: Option<String> = conn.query_row(
        "SELECT ip_address FROM hosts WHERE id = ?1",
        params![host_id],
        |row| row.get(0),
    )?;
    let Some(address) = address else {
        return Ok(None);
    };
    // Sources that named this MAC first hand and no other for the address.
    let mut stmt = conn.prepare(
        "SELECT DISTINCT e.source_id FROM evidence e JOIN sources s ON s.id = e.source_id
         WHERE e.host_id = ?1 AND e.kind = ?2 AND e.value = ?3 AND e.confidence >= ?4
           AND s.kind NOT IN ('capture', 'live')
           AND NOT EXISTS (
               SELECT 1 FROM evidence o
               WHERE o.host_id = e.host_id AND o.kind = e.kind AND o.source_id = e.source_id
                 AND o.value != e.value AND o.confidence >= ?4)
         ORDER BY e.source_id",
    )?;
    let movable: Vec<i64> = stmt
        .query_map(
            params![host_id, kind::MAC, mac, OWN_MAC_CONFIDENCE],
            |row| row.get(0),
        )?
        .collect::<Result<_, _>>()?;
    if movable.is_empty() {
        return Ok(None);
    }

    let device = if let Some(id) = mac_only_host(conn, mac)? {
        id
    } else {
        let vendor = crate::formats::text::parse_mac(mac)
            .and_then(|bytes| crate::oui::lookup_vendor(&bytes));
        let (first, last): (f64, f64) = conn.query_row(
            "SELECT MIN(first_seen), MAX(last_seen) FROM evidence
             WHERE host_id = ?1 AND kind = ?2 AND value = ?3",
            params![host_id, kind::MAC, mac],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        conn.execute(
            "INSERT INTO hosts (mac_address, ip_address, vendor, first_seen, last_seen)
             VALUES (?1, NULL, ?2, ?3, ?4)",
            params![mac, vendor, first, last],
        )?;
        conn.last_insert_rowid()
    };
    for source in movable {
        move_source_rows(conn, host_id, device, source, &address)?;
    }
    Ok(Some(device))
}

/// Move what one source said about `from` over to `to`, and note on `to`
/// which address the source saw it at.
fn move_source_rows(
    conn: &Connection,
    from: i64,
    to: i64,
    source: i64,
    address: &str,
) -> Result<(), CoreError> {
    let tool: String = conn.query_row(
        "SELECT tool FROM sources WHERE id = ?1",
        params![source],
        |row| row.get(0),
    )?;
    let (first, last): (f64, f64) = conn
        .query_row(
            "SELECT first_seen, last_seen FROM host_sources WHERE host_id = ?1 AND source_id = ?2",
            params![from, source],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .unwrap_or((0.0, 0.0));
    for statement in [
        "UPDATE OR IGNORE evidence SET host_id = ?1 WHERE host_id = ?2 AND source_id = ?3",
        "DELETE FROM evidence WHERE host_id = ?2 AND source_id = ?3",
        "UPDATE OR IGNORE services SET host_id = ?1 WHERE host_id = ?2 AND source_id = ?3",
        "DELETE FROM services WHERE host_id = ?2 AND source_id = ?3",
        "UPDATE OR IGNORE host_sources SET host_id = ?1 WHERE host_id = ?2 AND source_id = ?3",
        "DELETE FROM host_sources WHERE host_id = ?2 AND source_id = ?3",
        "UPDATE OR IGNORE route_hops SET target_host_id = ?1
           WHERE target_host_id = ?2 AND source_id = ?3",
    ] {
        conn.execute(statement, params![to, from, source])?;
    }
    super::scans::move_source_rows(conn, from, to, source)?;
    conn.execute(
        "INSERT INTO evidence
            (host_id, kind, value, source_protocol, first_seen, last_seen, confidence, count,
             source_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)
         ON CONFLICT(host_id, kind, value, source_protocol, source_id) DO NOTHING",
        params![
            to,
            kind::ADDRESS,
            address,
            tool,
            first,
            last,
            OWN_MAC_CONFIDENCE,
            source
        ],
    )?;
    conn.execute(
        "UPDATE hosts SET first_seen = MIN(first_seen, ?2), last_seen = MAX(last_seen, ?3)
         WHERE id = ?1 AND ?2 > 0",
        params![to, first, last],
    )?;
    Ok(())
}

/// Addresses are only ever written by `IpAddr::to_string`, so a stored one
/// that fails to parse means the session is corrupt.
pub fn parse_stored_ip(text: &str) -> Result<IpAddr, CoreError> {
    text.parse().map_err(|_| {
        CoreError::Internal(format!("stored host address {text:?} is not an IP address"))
    })
}
