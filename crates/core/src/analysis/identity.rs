//! Resolve the identity columns on `hosts` from the evidence table: the best
//! hostname, and the best MAC. Frames seen beyond a router only carry the
//! router's MAC, so ARP, DHCP and LLDP/CDP - which name a device's own -
//! outrank them by confidence.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use rusqlite::{params, Connection};

use crate::formats::text::{is_device_address, is_shared_mac};
use crate::ingest::survey::binds_address;
use crate::oui;
use crate::store::identity::merge_hosts;
use crate::CoreError;

/// The highest-confidence value of `kind` per host (ties: most often seen,
/// then most recently seen). The same value from the same protocol in
/// several files counts as one claim, seen as often as all of them saw it.
fn best_by_host(conn: &Connection, kind: &str) -> Result<HashMap<i64, String>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT host_id, value FROM evidence WHERE kind = ?1
         GROUP BY host_id, value, source_protocol
         ORDER BY host_id, MAX(confidence) DESC, SUM(count) DESC, MAX(last_seen) DESC",
    )?;
    let rows = stmt.query_map(params![kind], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut best = HashMap::new();
    for row in rows {
        let (host_id, value) = row?;
        best.entry(host_id).or_insert(value);
    }
    Ok(best)
}

pub fn resolve(conn: &Connection) -> Result<(), CoreError> {
    let hostnames = best_by_host(conn, "hostname")?;
    let mut update = conn.prepare("UPDATE hosts SET hostname = ?1 WHERE id = ?2")?;
    for (host_id, name) in &hostnames {
        update.execute(params![name, host_id])?;
    }
    // A name that came only from a source since removed goes with it.
    conn.execute_batch(
        "UPDATE hosts SET hostname = NULL
         WHERE hostname IS NOT NULL
           AND id NOT IN (SELECT host_id FROM evidence WHERE kind = 'hostname')",
    )?;

    // Only hosts known by IP carry MAC evidence; a MAC-only host *is* its MAC.
    let macs = best_by_host(conn, "mac")?;
    let mut update = conn.prepare(
        "UPDATE hosts SET mac_address = ?1, vendor = ?2
         WHERE id = ?3 AND ip_address IS NOT NULL AND mac_address != ?1",
    )?;
    for (host_id, mac) in &macs {
        let vendor = parse_mac(mac).and_then(|bytes| oui::lookup_vendor(&bytes));
        update.execute(params![mac, vendor, host_id])?;
    }
    scanner_vendors(conn)
}

/// Where the bundled OUI table does not know a MAC's maker, take the one a
/// scanner looked up in its own, larger table.
fn scanner_vendors(conn: &Connection) -> Result<(), CoreError> {
    let mut stmt = conn.prepare(
        "SELECT e.host_id, e.value FROM evidence e
         JOIN sources s ON s.id = e.source_id
         JOIN hosts h ON h.id = e.host_id
         WHERE e.kind = 'vendor' AND h.vendor IS NULL AND s.kind NOT IN ('capture', 'live')
         ORDER BY e.host_id, e.confidence DESC, e.id",
    )?;
    let rows: Vec<(i64, String)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut update =
        conn.prepare("UPDATE hosts SET vendor = ?1 WHERE id = ?2 AND vendor IS NULL")?;
    for (host_id, vendor) in rows {
        update.execute(params![vendor, host_id])?;
    }
    Ok(())
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split(':');
    for slot in &mut out {
        *slot = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// How good an address is to know a device by: its IPv4 address first,
/// then a routable IPv6 one, a link-local address last.
fn address_rank(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v4) if !v4.is_link_local() => 0,
        IpAddr::V6(v6) if !v6.is_unicast_link_local() => 1,
        _ => 2,
    }
}

/// Join the addresses of one interface into one device.
///
/// A capture keys devices by address, so a dual-stack device first shows
/// up as several: its IPv4 address, its link-local IPv6 address, its global
/// one. They are one device when the same MAC is tied to each of them first
/// hand: by ARP or Neighbor Discovery, by being link-local (such an address
/// is never routed, so the MAC it travels with is its own), or by sitting
/// in a range known to be on the captured link, announced by its router or
/// given by the capturing interface's netmask (a neighbour's frames carry
/// its own MAC). A MAC seen only on frames proves nothing, since everything
/// from beyond a router carries the router's.
///
/// Two IPv4 addresses behind one MAC are left alone: that is a router
/// answering for others (proxy ARP) or a lease that moved, and neither is
/// this function's to decide.
///
/// Returns how many device rows were folded into others. A caller holding
/// its own picture of the hosts (a live capture's writer) must reread it
/// when that is not zero.
pub fn join_interfaces(conn: &Connection) -> Result<usize, CoreError> {
    let on_link = super::networks::on_link(conn)?;

    let mut stmt = conn.prepare(
        "SELECT e.host_id, e.value, e.source_protocol, h.ip_address
         FROM evidence e JOIN hosts h ON h.id = e.host_id
         WHERE e.kind = 'mac' AND h.ip_address IS NOT NULL",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))
    })?;
    // Per MAC, the devices it is tied to first hand, best address first.
    let mut interfaces: BTreeMap<[u8; 6], BTreeSet<(u8, i64, IpAddr)>> = BTreeMap::new();
    for row in rows {
        let (host_id, mac, protocol, ip) = row?;
        let (Some(mac), Ok(ip)) = (parse_mac(&mac), ip.parse::<IpAddr>()) else {
            continue;
        };
        // A frame's MAC is first hand for an address that cannot have come
        // through a router: a link-local one, or one in a range known to be
        // on the captured link. (Projects saved before link-local addresses were told
        // apart at ingest hold them as plain frame evidence.)
        let first_hand = if protocol == "ethernet" {
            is_link_local(ip) || on_link.iter().any(|prefix| prefix.contains(ip))
        } else {
            binds_address(&protocol)
        };
        if first_hand && !is_shared_mac(mac) && is_device_address(ip) {
            interfaces
                .entry(mac)
                .or_default()
                .insert((address_rank(ip), host_id, ip));
        }
    }
    drop(stmt);

    // A device already folded into another, and into which.
    let mut folded: HashMap<i64, i64> = HashMap::new();
    let now = |mut id: i64, folded: &HashMap<i64, i64>| {
        while let Some(&into) = folded.get(&id) {
            id = into;
        }
        id
    };
    for devices in interfaces.values() {
        let ipv4 = devices.iter().filter(|(_, _, ip)| ip.is_ipv4()).count();
        if devices.len() < 2 || ipv4 > 1 {
            continue;
        }
        let mut ids = devices.iter().map(|&(_, id, _)| now(id, &folded));
        let Some(keep) = ids.next() else { continue };
        for absorb in ids.collect::<Vec<_>>() {
            if absorb != keep && !folded.contains_key(&absorb) {
                merge_hosts(conn, keep, absorb)?;
                folded.insert(absorb, keep);
            }
        }
    }

    // A device known only by its MAC until now (heard in LLDP, or seen only
    // forwarding for others) is the device of the address that MAC has since
    // been tied to first hand.
    let lone: Vec<(i64, String)> = conn
        .prepare(
            "SELECT id, mac_address FROM hosts WHERE ip_address IS NULL AND mac_address != ''",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (lone, mac) in lone {
        let Some(devices) = parse_mac(&mac).and_then(|mac| interfaces.get(&mac)) else {
            continue;
        };
        if devices.iter().filter(|(_, _, ip)| ip.is_ipv4()).count() > 1 {
            continue;
        }
        let Some(&(_, owner, _)) = devices.iter().next() else {
            continue;
        };
        let keep = now(owner, &folded);
        if keep != lone && !folded.contains_key(&lone) {
            merge_hosts(conn, keep, lone)?;
            folded.insert(lone, keep);
        }
    }
    Ok(folded.len() + join_capturing_machines(conn)?)
}

/// The addresses a live capture's own machine has on its interface are one
/// device, by the operating system's word: no evidence from the traffic is
/// needed. That device is also where the capture was taken from.
fn join_capturing_machines(conn: &Connection) -> Result<usize, CoreError> {
    let rows: Vec<(i64, i64, String)> = conn
        .prepare(
            "SELECT a.source_id, h.id, h.ip_address
             FROM source_addresses a JOIN hosts h ON h.ip_address = a.address
             UNION
             SELECT a.source_id, f.host_id, f.address
             FROM source_addresses a JOIN host_addresses f ON f.address = a.address
             ORDER BY 1, 2",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<_, _>>()?;
    let mut machines: BTreeMap<i64, BTreeSet<(u8, i64)>> = BTreeMap::new();
    for (source, host, address) in rows {
        if let Ok(ip) = address.parse::<IpAddr>() {
            if is_device_address(ip) {
                machines
                    .entry(source)
                    .or_default()
                    .insert((address_rank(ip), host));
            }
        }
    }
    let mut folded = 0;
    let mut gone: HashMap<i64, i64> = HashMap::new();
    for (source, devices) in machines {
        let mut ids = devices
            .iter()
            .map(|&(_, id)| gone.get(&id).copied().unwrap_or(id));
        let Some(keep) = ids.next() else { continue };
        for absorb in ids.collect::<Vec<_>>() {
            if absorb != keep && !gone.contains_key(&absorb) {
                merge_hosts(conn, keep, absorb)?;
                gone.insert(absorb, keep);
                folded += 1;
            }
        }
        conn.execute(
            "UPDATE sources SET vantage_host_id = ?1 WHERE id = ?2",
            params![keep, source],
        )?;
    }
    Ok(folded)
}
