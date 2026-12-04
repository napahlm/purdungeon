//! Which network each device sits in.
//!
//! The network view groups devices by this, so it has to be right in the
//! order people trust it: what the user declared, then what a file states
//! (an inventory's subnet column, an address written with its prefix),
//! then a guess from the address alone. The guess is the conventional one,
//! a /24 for IPv4 and a /64 for IPv6: wrong for a plant on a /16 or a /22,
//! which is exactly what declaring a network is for.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rusqlite::{params, Connection};

use crate::ingest::evidence::kind;
use crate::net::Cidr;
use crate::store::settings;
use crate::types::NetworkInfo;
use crate::CoreError;

/// The network an address is assumed to be in when nothing says otherwise.
fn assumed(ip: IpAddr) -> Option<Cidr> {
    match ip {
        // Self-assigned addresses are one segment whatever follows.
        IpAddr::V4(v4) if v4.is_link_local() => Cidr::new(ip, 16),
        IpAddr::V4(_) => Cidr::new(ip, 24),
        IpAddr::V6(v6) if v6.is_unicast_link_local() => Cidr::new(ip, 10),
        IpAddr::V6(_) => Cidr::new(ip, 64),
    }
}

/// The most specific of `networks` that holds `ip`.
fn narrowest(networks: &[Cidr], ip: IpAddr) -> Option<Cidr> {
    networks
        .iter()
        .filter(|network| network.contains(ip))
        .max_by_key(|network| network.length())
        .copied()
}

/// Subnets the files state, wherever in the session they were said: a
/// subnet is a fact about the network, not only about the device whose row
/// mentioned it.
fn stated(conn: &Connection) -> Result<Vec<Cidr>, CoreError> {
    let mut stmt = conn.prepare("SELECT DISTINCT value FROM evidence WHERE kind = ?1")?;
    let rows = stmt.query_map(params![kind::SUBNET], |row| row.get::<_, String>(0))?;
    let mut networks = Vec::new();
    for row in rows {
        if let Some(cidr) = Cidr::parse(&row?) {
            networks.push(cidr);
        }
    }
    Ok(networks)
}

/// Write each device's network. Runs after role inference: an external
/// host and a broadcast pseudo-host sit in none.
pub fn assign(conn: &Connection) -> Result<(), CoreError> {
    let declared: Vec<Cidr> = settings::declared_networks(conn)?
        .into_iter()
        .map(|(cidr, _)| cidr)
        .collect();
    let stated = stated(conn)?;

    let mut stmt = conn.prepare("SELECT id, ip_address, role, is_external FROM hosts")?;
    let hosts: Vec<(i64, Option<String>, String, bool)> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, i64>(3)? != 0,
            ))
        })?
        .collect::<Result<_, _>>()?;

    let mut update = conn.prepare("UPDATE hosts SET network = ?1 WHERE id = ?2")?;
    for (id, ip, role, is_external) in hosts {
        let network = ip
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .filter(|_| !is_external && role != "broadcast")
            .and_then(|ip| {
                narrowest(&declared, ip)
                    .or_else(|| narrowest(&stated, ip))
                    .or_else(|| assumed(ip))
            });
        update.execute(params![network.map(|n| n.to_string()), id])?;
    }
    Ok(())
}

/// Every network of the project, in address order: the ones devices sit
/// in, and the ones the user declared whether or not anything is in them
/// yet.
pub fn list(conn: &Connection) -> Result<Vec<NetworkInfo>, CoreError> {
    let declared = settings::declared_networks(conn)?;
    let stated = stated(conn)?;

    let mut networks: BTreeMap<Cidr, i64> = declared.iter().map(|(cidr, _)| (*cidr, 0)).collect();
    let mut stmt = conn.prepare(
        "SELECT network, COUNT(*) FROM hosts WHERE network IS NOT NULL GROUP BY network",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (text, devices) = row?;
        if let Some(cidr) = Cidr::parse(&text) {
            networks.insert(cidr, devices);
        }
    }

    Ok(networks
        .into_iter()
        .map(|(cidr, devices)| {
            let name = declared
                .iter()
                .find(|(known, _)| *known == cidr)
                .map(|(_, name)| name.clone());
            NetworkInfo {
                cidr: cidr.to_string(),
                origin: if name.is_some() {
                    "declared"
                } else if stated.contains(&cidr) {
                    "stated"
                } else {
                    "inferred"
                },
                name: name.filter(|n| !n.is_empty()),
                devices,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    #[test]
    fn the_guess_is_a_24_or_a_64() {
        let assume = |ip: &str| assumed(ip.parse().unwrap()).unwrap().to_string();
        assert_eq!(assume("10.0.1.77"), "10.0.1.0/24");
        assert_eq!(assume("169.254.12.9"), "169.254.0.0/16");
        assert_eq!(assume("fd00:1:2:3:4::9"), "fd00:1:2:3::/64");
        assert_eq!(assume("fe80::1234"), "fe80::/10");
    }

    #[test]
    fn the_most_specific_network_wins() {
        let networks = [
            cidr("10.0.0.0/16"),
            cidr("10.0.1.0/24"),
            cidr("10.9.0.0/16"),
        ];
        let pick = |ip: &str| narrowest(&networks, ip.parse().unwrap()).map(|n| n.to_string());
        assert_eq!(pick("10.0.1.5").as_deref(), Some("10.0.1.0/24"));
        assert_eq!(pick("10.0.7.5").as_deref(), Some("10.0.0.0/16"));
        assert_eq!(pick("192.168.1.1"), None);
    }
}
