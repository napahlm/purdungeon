//! Which network each device sits in, and how the networks hang together.
//!
//! A network here is a **link**: one broadcast domain, the thing a bubble
//! of the network view stands for. A link can go by several address
//! ranges at once (the IPv4 subnet and the IPv6 prefix of a dual-stack
//! network), and they are one network, not two.
//!
//! The range an address falls in has to be right in the order people
//! trust it: what the user declared, then what a file or the network
//! itself states (an inventory's subnet column, a prefix a router
//! announced), then a guess from the address alone. The guess is the
//! conventional one, a /24 for IPv4 and a /64 for IPv6: wrong for a plant
//! on a /16 or a /22, which is exactly what declaring a network is for.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use rusqlite::{params, Connection};

use crate::ingest::evidence::kind;
use crate::net::Cidr;
use crate::store::settings;
use crate::types::NetworkInfo;
use crate::CoreError;

/// An address that names no network: every link has the same link-local
/// range, so it says nothing about which link the device is on.
fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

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

fn ranges(conn: &Connection, sql: &str) -> Result<Vec<Cidr>, CoreError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![kind::SUBNET], |row| row.get::<_, String>(0))?;
    let mut networks = Vec::new();
    for row in rows {
        if let Some(cidr) = Cidr::parse(&row?) {
            networks.push(cidr);
        }
    }
    Ok(networks)
}

/// Subnets the files state, wherever in the session they were said: a
/// subnet is a fact about the network, not only about the device whose row
/// mentioned it. The netmask of an interface a live capture ran on states
/// one too.
fn stated(conn: &Connection) -> Result<Vec<Cidr>, CoreError> {
    ranges(
        conn,
        "SELECT DISTINCT value FROM evidence WHERE kind = ?1
         UNION SELECT network FROM source_addresses WHERE network IS NOT NULL",
    )
}

/// Ranges known to be on the captured link itself: what a router announced
/// as on its own link (IPv6 router advertisements), and the networks the
/// capturing interface's own addresses are in by its netmask. An address in
/// one of them is a neighbour of whoever captured: on the site, and reached
/// without a router.
pub(super) fn on_link(conn: &Connection) -> Result<Vec<Cidr>, CoreError> {
    ranges(
        conn,
        "SELECT DISTINCT value FROM evidence WHERE kind = ?1 AND source_protocol = 'ndp'
         UNION SELECT network FROM source_addresses WHERE network IS NOT NULL",
    )
}

/// Address ranges grouped into links: ranges one interface holds together
/// are one link.
#[derive(Default)]
struct Links {
    parent: BTreeMap<Cidr, Cidr>,
}

impl Links {
    fn root(&self, mut range: Cidr) -> Cidr {
        while let Some(&up) = self.parent.get(&range) {
            if up == range {
                break;
            }
            range = up;
        }
        range
    }

    fn add(&mut self, range: Cidr) {
        self.parent.entry(range).or_insert(range);
    }

    /// The smaller range becomes the root, and an IPv4 range sorts before
    /// any IPv6 one: so a link is known by its IPv4 subnet when it has one.
    fn join(&mut self, a: Cidr, b: Cidr) {
        self.add(a);
        self.add(b);
        let (a, b) = (self.root(a), self.root(b));
        if a != b {
            self.parent.insert(a.max(b), a.min(b));
        }
    }

    /// The range each known range's link goes by.
    fn names(&self) -> BTreeMap<Cidr, Cidr> {
        self.parent
            .keys()
            .map(|&range| (range, self.root(range)))
            .collect()
    }
}

/// Where the on-site addresses of one device fall. A link-local address
/// falls in no range.
#[derive(Default)]
struct Seats {
    /// The range of the address the device goes by.
    primary: Option<Cidr>,
    /// The ranges of all its addresses.
    ranges: BTreeSet<Cidr>,
}

/// Write each device's network. Runs after role inference: an external
/// host and a broadcast pseudo-host sit in none.
pub fn assign(conn: &Connection) -> Result<(), CoreError> {
    let declared: Vec<Cidr> = settings::declared_networks(conn)?
        .into_iter()
        .map(|(cidr, _)| cidr)
        .collect();
    let stated = stated(conn)?;
    let announced = on_link(conn)?;
    let place = |ip: IpAddr| {
        if is_link_local(ip) {
            return None;
        }
        narrowest(&declared, ip)
            .or_else(|| narrowest(&stated, ip))
            .or_else(|| assumed(ip))
    };
    // An address outside the site, unless the user or a router says the
    // range is the site's own, is in no network of the site.
    let inside = |ip: IpAddr| {
        is_private(ip) || narrowest(&declared, ip).is_some() || narrowest(&announced, ip).is_some()
    };

    let hosts: Vec<(i64, Option<String>, String, bool)> = conn
        .prepare("SELECT id, ip_address, role, is_external FROM hosts")?
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, i64>(3)? != 0,
            ))
        })?
        .collect::<Result<_, _>>()?;
    let further: Vec<(String, i64)> = conn
        .prepare("SELECT address, host_id FROM host_addresses")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;

    // Where every on-site address of every device falls.
    let mut seats: HashMap<i64, Seats> = HashMap::new();
    for (id, ip, role, is_external) in &hosts {
        let ip = ip.as_deref().and_then(|ip| ip.parse::<IpAddr>().ok());
        if let Some(ip) = ip.filter(|_| !is_external && role != "broadcast") {
            let seat = seats.entry(*id).or_default();
            seat.primary = place(ip);
            seat.ranges.extend(seat.primary);
        }
    }
    let mut further_ranges: Vec<(String, i64, Option<Cidr>)> = Vec::new();
    for (address, host_id) in further {
        let range = address
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| inside(*ip))
            .and_then(place);
        if let Some(seat) = seats.get_mut(&host_id) {
            seat.ranges.extend(range);
        }
        further_ranges.push((address, host_id, range));
    }

    // One interface holds its IPv4 address and its IPv6 ones on the same
    // link, so the ranges of such a device are one link. A device with
    // addresses in two IPv4 networks is the opposite: what stands between
    // two links. Its ranges stay apart.
    let mut links = Links::default();
    for range in &declared {
        links.add(*range);
    }
    for seat in seats.values() {
        let ipv4 = seat.ranges.iter().filter(|r| r.is_ipv4()).count();
        let mut ranges = seat.ranges.iter().copied();
        let Some(first) = ranges.next() else { continue };
        links.add(first);
        for range in ranges {
            if ipv4 <= 1 {
                links.join(first, range);
            } else {
                links.add(range);
            }
        }
    }
    let names = links.names();
    let link_of = |range: Option<Cidr>| range.and_then(|r| names.get(&r).copied());

    conn.execute("DELETE FROM network_links", [])?;
    let mut insert = conn.prepare("INSERT INTO network_links (prefix, link) VALUES (?1, ?2)")?;
    for (range, link) in &names {
        insert.execute(params![range.to_string(), link.to_string()])?;
    }

    // A device known only by a link-local address is on whichever link its
    // capture was taken on. That is known when everything else the capture
    // saw first hand is on one link.
    let lone = lone_links(conn, &seats, &names)?;

    let mut update = conn.prepare("UPDATE hosts SET network = ?1 WHERE id = ?2")?;
    for (id, ip, _, _) in &hosts {
        let network = seats.get(id).and_then(|seat| {
            link_of(seat.primary)
                // Its other addresses say which link a link-local one is on.
                .or_else(|| link_of(seat.ranges.iter().next().copied()))
                .or_else(|| lone.get(id).copied())
                // Nothing says: the link-local range itself, as a last resort.
                .or_else(|| {
                    ip.as_deref()
                        .and_then(|ip| ip.parse().ok())
                        .and_then(assumed)
                })
        });
        update.execute(params![network.map(|n| n.to_string()), id])?;
    }
    let mut update = conn.prepare("UPDATE host_addresses SET network = ?1 WHERE address = ?2")?;
    for (address, _, range) in further_ranges {
        update.execute(params![link_of(range).map(|n| n.to_string()), address])?;
    }
    Ok(())
}

/// Addresses that belong on a private network, the same test the role
/// inference applies to a device's own address.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local() || v6.is_loopback(),
    }
}

/// For each device with nothing but a link-local address: the link of the
/// captures it was seen in, when those captures saw exactly one. A capture
/// point sits on one link, and what it hears first hand (ARP, Neighbor
/// Discovery, link-local traffic) is on that link; a capture of a trunk
/// carrying several says nothing here.
fn lone_links(
    conn: &Connection,
    seats: &HashMap<i64, Seats>,
    names: &BTreeMap<Cidr, Cidr>,
) -> Result<HashMap<i64, Cidr>, CoreError> {
    // A frame's own MAC counts as first hand for a link-local address,
    // which cannot have come through a router.
    let heard: Vec<(i64, i64)> = conn
        .prepare(
            "SELECT DISTINCT e.source_id, e.host_id, e.source_protocol, h.ip_address
             FROM evidence e JOIN hosts h ON h.id = e.host_id
             WHERE e.kind = 'mac'",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })?
        .filter_map(|row| match row {
            Ok((source, host, protocol, ip)) => {
                let link_local = ip
                    .and_then(|ip| ip.parse::<IpAddr>().ok())
                    .is_some_and(is_link_local);
                (protocol != "ethernet" || link_local).then_some(Ok((source, host)))
            }
            Err(e) => Some(Err(e)),
        })
        .collect::<Result<_, _>>()?;
    let link_of_host = |host: i64| {
        let seat = seats.get(&host)?;
        let range = seat.primary.or(seat.ranges.iter().next().copied())?;
        names.get(&range).copied()
    };
    let mut links_of_source: HashMap<i64, BTreeSet<Cidr>> = HashMap::new();
    let mut sources_of_host: HashMap<i64, Vec<i64>> = HashMap::new();
    for (source, host) in heard {
        match link_of_host(host) {
            Some(link) => {
                links_of_source.entry(source).or_default().insert(link);
            }
            None => sources_of_host.entry(host).or_default().push(source),
        }
    }
    let mut lone = HashMap::new();
    for (host, sources) in sources_of_host {
        let links: BTreeSet<Cidr> = sources
            .iter()
            .filter_map(|source| links_of_source.get(source))
            .flatten()
            .copied()
            .collect();
        if let (1, Some(link)) = (links.len(), links.first()) {
            lone.insert(host, *link);
        }
    }
    Ok(lone)
}

/// Work out which devices lead to networks they have no address in, which
/// is what makes a device a router in the picture even when only one of
/// its interfaces was ever seen, and which device each address beyond a
/// router was reached through. Two things say so:
///
/// - **Forwarding.** In a capture, everything from beyond a router arrives
///   in frames carrying the router's MAC. So a device that owns a MAC
///   first hand (ARP, Neighbor Discovery, DHCP, an announcement, a scan on
///   its segment), while other devices on other links are known by that
///   same MAC only from the frames they came in, forwards for those
///   devices' networks, and is the device they are reached through.
///   Where nothing stated whose a MAC is, an address known to be on the
///   captured link says so by itself: a neighbour's frames carry its own
///   MAC (see [`neighbour_owners`]).
/// - **Traced routes.** A hop on a route leads to the network of the hop
///   that answered right after it, the target included, when that is not
///   a network it sits in itself.
///
/// Everything outside the site is one place, written `external`.
/// Rebuilt whole on every run, after `assign`.
pub fn gateways(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "DELETE FROM host_gateways;
         DELETE FROM host_vias;

         -- Each MAC that exactly one device owns first hand.
         CREATE TEMP TABLE IF NOT EXISTS mac_owners (mac TEXT PRIMARY KEY, host_id INTEGER);
         DELETE FROM mac_owners;
         INSERT INTO mac_owners
         SELECT value, MIN(host_id) FROM evidence
         WHERE kind = 'mac' AND source_protocol != 'ethernet'
         GROUP BY value HAVING COUNT(DISTINCT host_id) = 1;

         -- The network each device is in, as a gateway would lead to it.
         CREATE TEMP TABLE IF NOT EXISTS host_places (host_id INTEGER PRIMARY KEY, place TEXT);
         DELETE FROM host_places;
         INSERT INTO host_places
         SELECT id, CASE WHEN is_external THEN 'external' ELSE network END
         FROM hosts WHERE role != 'broadcast';",
    )?;
    neighbour_owners(conn)?;
    forwarding(conn)?;
    conn.execute_batch(
        "-- Traced routes: each answering hop leads to where the next one
         -- sits (the target is the last hop of its own route). A gap of
         -- hops that did not answer says nothing about who is next to whom.
         INSERT OR IGNORE INTO host_gateways (host_id, network)
         SELECT r.hop_host_id, p.place
         FROM route_hops r
         JOIN route_hops next
           ON next.source_id = r.source_id AND next.target_host_id = r.target_host_id
          AND next.ttl = r.ttl + 1 AND next.hop_host_id IS NOT NULL
         JOIN host_places p ON p.host_id = next.hop_host_id
         WHERE r.hop_host_id IS NOT NULL AND r.hop_host_id != next.hop_host_id
           AND p.place IS NOT NULL;

         -- A network the device has an address in is one it sits in, not
         -- one it leads to.
         DELETE FROM host_gateways
         WHERE network IN (SELECT network FROM hosts
                           WHERE id = host_gateways.host_id AND network IS NOT NULL)
            OR network IN (SELECT network FROM host_addresses
                           WHERE host_id = host_gateways.host_id AND network IS NOT NULL);
         -- An outside address leads outside; that says nothing.
         DELETE FROM host_gateways
         WHERE network = 'external'
           AND host_id IN (SELECT id FROM hosts WHERE is_external);
         DELETE FROM mac_owners;
         DELETE FROM host_places;",
    )?;
    Ok(())
}

/// Owners for the MACs nothing stated an owner of. An address in a range
/// known to be on the captured link (announced by its router, or given by
/// the capturing interface's netmask) is a neighbour, and a neighbour's
/// frames carry its own MAC. So when exactly one such address was seen with
/// a MAC, that device owns it: a router that answered from its own address
/// is known without waiting for its ARP. Several neighbours behind one MAC
/// (a wireless repeater, virtual machines sharing a card) name no owner.
fn neighbour_owners(conn: &Connection) -> Result<(), CoreError> {
    let on_link = on_link(conn)?;
    if on_link.is_empty() {
        return Ok(());
    }
    let rows: Vec<(String, i64, String)> = conn
        .prepare(
            "SELECT e.value, e.host_id, h.ip_address
             FROM evidence e JOIN hosts h ON h.id = e.host_id
             WHERE e.kind = 'mac' AND e.source_protocol = 'ethernet'
               AND h.ip_address IS NOT NULL AND h.role != 'broadcast'
               AND e.value NOT IN (SELECT value FROM evidence
                                   WHERE kind = 'mac' AND source_protocol != 'ethernet')",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<_, _>>()?;
    let mut neighbours: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    for (mac, host, ip) in rows {
        let near = ip
            .parse::<IpAddr>()
            .is_ok_and(|ip| narrowest(&on_link, ip).is_some());
        if near {
            neighbours.entry(mac).or_default().insert(host);
        }
    }
    let mut insert =
        conn.prepare("INSERT OR IGNORE INTO mac_owners (mac, host_id) VALUES (?1, ?2)")?;
    for (mac, hosts) in neighbours {
        if let (1, Some(host)) = (hosts.len(), hosts.first()) {
            insert.execute(params![mac, host])?;
        }
    }
    Ok(())
}

/// An address known by a MAC only from the frames it came in, and the
/// device that owns that MAC.
struct Fronted {
    host: i64,
    ip: IpAddr,
    place: String,
    owner: i64,
}

/// The forwarding half of [`gateways`]: who is reached through whom.
///
/// Not every MAC seen on frames for another address means a router. A
/// device's own global IPv6 addresses arrive with its MAC too, and until
/// Neighbor Discovery or a router advertisement says they are its own they
/// look like addresses out on the Internet behind it. What tells the two
/// apart is spread: a router fronts addresses from many places, a device
/// only its own, which share one prefix. So a device is taken to forward
/// when it fronts an IPv4 address, or IPv6 addresses from more than one
/// /64. Short of that nothing is claimed, which leaves a picture that is
/// incomplete rather than one that invents a router.
fn forwarding(conn: &Connection) -> Result<(), CoreError> {
    let mut stmt = conn.prepare(
        "SELECT e.host_id, h.ip_address, p.place, o.host_id
         FROM evidence e
         JOIN mac_owners o ON o.mac = e.value AND o.host_id != e.host_id
         JOIN host_places p ON p.host_id = e.host_id
         JOIN hosts h ON h.id = e.host_id
         LEFT JOIN host_places op ON op.host_id = o.host_id
         WHERE e.kind = 'mac' AND e.source_protocol = 'ethernet'
           AND p.place IS NOT NULL AND h.ip_address IS NOT NULL
           AND (op.place IS NULL OR op.place != p.place)
           AND NOT EXISTS (
               SELECT 1 FROM evidence own
               WHERE own.host_id = e.host_id AND own.kind = 'mac'
                 AND own.source_protocol != 'ethernet')
           AND e.host_id NOT IN (SELECT host_id FROM mac_owners)
         ORDER BY o.host_id, e.host_id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut by_owner: BTreeMap<i64, Vec<Fronted>> = BTreeMap::new();
    for row in rows {
        let (host, ip, place, owner) = row?;
        if let Ok(ip) = ip.parse::<IpAddr>() {
            by_owner.entry(owner).or_default().push(Fronted {
                host,
                ip,
                place,
                owner,
            });
        }
    }

    let mut via = conn.prepare(
        // Where two captures disagree the older device stays, so the
        // answer does not change by itself.
        "INSERT OR IGNORE INTO host_vias (host_id, via_host_id) VALUES (?1, ?2)",
    )?;
    let mut leads =
        conn.prepare("INSERT OR IGNORE INTO host_gateways (host_id, network) VALUES (?1, ?2)")?;
    for fronted in by_owner.values() {
        let prefixes: BTreeSet<Cidr> = fronted
            .iter()
            .filter(|f| f.ip.is_ipv6())
            .filter_map(|f| Cidr::new(f.ip, 64))
            .collect();
        let forwards = fronted.iter().any(|f| f.ip.is_ipv4()) || prefixes.len() > 1;
        if !forwards {
            continue;
        }
        for f in fronted {
            via.execute(params![f.host, f.owner])?;
            leads.execute(params![f.owner, f.place])?;
        }
    }
    Ok(())
}

/// Every network of the project, in address order: the links devices sit
/// on, and the ranges the user declared whether or not anything is in them
/// yet.
pub fn list(conn: &Connection) -> Result<Vec<NetworkInfo>, CoreError> {
    let declared = settings::declared_networks(conn)?;
    let colors = settings::declared_colors(conn)?;
    let stated = stated(conn)?;

    // Each link, with every range it goes by.
    let mut links: BTreeMap<Cidr, BTreeSet<Cidr>> = BTreeMap::new();
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT prefix, link FROM network_links")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (range, link) in rows {
        if let (Some(range), Some(link)) = (Cidr::parse(&range), Cidr::parse(&link)) {
            links.entry(link).or_default().insert(range);
        }
    }
    let mut devices: HashMap<Cidr, i64> = HashMap::new();
    let rows: Vec<(String, i64)> = conn
        .prepare("SELECT network, COUNT(*) FROM hosts WHERE network IS NOT NULL GROUP BY network")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (network, count) in rows {
        if let Some(link) = Cidr::parse(&network) {
            devices.insert(link, count);
            links.entry(link).or_default().insert(link);
        }
    }
    // A declared range that is not part of a link yet stands by itself.
    for (range, _) in &declared {
        if !links.values().any(|ranges| ranges.contains(range)) {
            links.entry(*range).or_default().insert(*range);
        }
    }

    Ok(links
        .into_iter()
        .filter(|(link, ranges)| {
            // A range nothing sits in is only worth listing when the user
            // declared it.
            devices.contains_key(link) || ranges.iter().any(|r| declared.iter().any(|d| d.0 == *r))
        })
        .map(|(link, ranges)| {
            let declared_as = ranges
                .iter()
                .find_map(|range| declared.iter().find(|(known, _)| known == range));
            NetworkInfo {
                cidr: link.to_string(),
                also: ranges
                    .iter()
                    .filter(|range| **range != link)
                    .map(ToString::to_string)
                    .collect(),
                origin: if declared_as.is_some() {
                    "declared"
                } else if ranges.iter().any(|range| stated.contains(range)) {
                    "stated"
                } else {
                    "inferred"
                },
                name: declared_as
                    .map(|(_, name)| name.clone())
                    .filter(|name| !name.is_empty()),
                color: ranges.iter().find_map(|range| colors.get(range).cloned()),
                devices: devices.get(&link).copied().unwrap_or(0),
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

    #[test]
    fn a_link_goes_by_its_ipv4_range() {
        let mut links = Links::default();
        links.join(cidr("2001:db8:10::/64"), cidr("fd00:10::/64"));
        links.join(cidr("fd00:10::/64"), cidr("10.10.10.0/24"));
        links.add(cidr("192.168.1.0/24"));
        let names = links.names();
        for range in ["2001:db8:10::/64", "fd00:10::/64", "10.10.10.0/24"] {
            assert_eq!(names[&cidr(range)], cidr("10.10.10.0/24"), "{range}");
        }
        assert_eq!(names[&cidr("192.168.1.0/24")], cidr("192.168.1.0/24"));
    }
}
