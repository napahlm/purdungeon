//! Role and Purdue level inference.
//!
//! Every inference is a best guess with a confidence and a one-line piece of
//! evidence; the user can override both role and level from the UI without
//! losing the original inference.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

use rusqlite::{params, Connection};

use super::ports;
use crate::store::settings;
use crate::CoreError;

/// Vendors whose devices on the wire are usually controllers or field gear.
const OT_DEVICE_VENDORS: &[&str] = &[
    "Siemens",
    "Rockwell",
    "ABB",
    "Schneider",
    "Wago",
    "Beckhoff",
    "Phoenix Contact",
    "Omron",
    "Mitsubishi",
    "Honeywell",
    "Emerson",
    "Yokogawa",
    "GE Automation",
    "B&R Automation",
    "Bosch Rexroth",
    "Fanuc",
    "Yaskawa",
    "KUKA",
    "Festo",
    "Pilz",
    "Eaton",
    "Danfoss",
    "SEL",
    "Red Lion",
    "Turck",
    "IFM Electronic",
    "Pepperl+Fuchs",
    "Balluff",
    "SICK",
    "Keyence",
    "Endress+Hauser",
    "Weidmuller",
    "Lenze",
    "Parker",
];

/// Vendors that ship switches, routers, and industrial gateways.
const NETWORK_VENDORS: &[&str] = &[
    "Cisco",
    "Moxa",
    "Hirschmann",
    "Ruggedcom",
    "Westermo",
    "Belden",
    "NetModule",
    "Lantronix",
    "Digi International",
    "HMS Industrial",
    "Hilscher",
    "ProSoft",
];

#[derive(Debug, Default)]
pub struct HostProfile {
    pub mb_requests_sent: i64,
    pub mb_writes_sent: i64,
    pub mb_servers_polled: i64,
    pub mb_responses_sent: i64,
    pub mb_unit_ids_served: i64,
    pub protocols_served: HashSet<String>,
    pub protocols_used: HashSet<String>,
    pub peers_contacted: i64,
    pub ports_contacted: i64,
    pub vendor: Option<String>,
    /// The address is in a network the user declared, so it is inside the
    /// site even where it is a public one.
    pub declared_inside: bool,
    /// `None` for a device known only by its MAC (seen in LLDP/CDP/DHCP but
    /// never in IP traffic).
    pub ip: Option<String>,
    pub hostname: Option<String>,
    /// Comma-joined link-layer protocols the host was seen in (`arp`, …).
    pub link_protocols: String,
    /// Conversations the host takes part in, in either direction.
    pub flow_count: i64,
    /// Capabilities the device announced over LLDP or CDP (`bridge`, `router`, …).
    pub capabilities: Vec<String>,
    /// The best-evidenced operating system, with what named it (`dhcp`,
    /// `nmap`, ...).
    pub os: Option<(String, String)>,
    /// Self-descriptions - SNMP sysDescr, LLDP system description, CDP
    /// platform and software - each with the protocol that carried it.
    pub descriptions: Vec<(String, String)>,
    /// Vendor named by evidence (SNMP sysObjectID), with its source.
    pub evidence_vendor: Option<(String, String)>,
    /// Services scans found listening, by purdungeon's protocol name: one
    /// entry per protocol and tool that found it. Listening is weaker than
    /// serving: nobody was seen talking to it.
    pub listening: Vec<(String, String)>,
    /// What a scanner or an inventory calls the kind of machine, each with
    /// its source.
    pub device_types: Vec<(String, String)>,
    /// A role an inventory states outright, as written.
    pub stated_role: Option<String>,
    /// A Purdue level an inventory states outright.
    pub stated_level: Option<i64>,
    /// Traced routes to other devices that pass through this one.
    pub routes_through: i64,
    /// Whether a capture or live run has seen the device in traffic.
    pub observed: bool,
    /// The tools that described it without watching traffic.
    pub described_by: Vec<String>,
    /// The file whose scan or table was taken from this machine, if any.
    pub vantage_of: Option<String>,
}

/// How to write an evidence source in a sentence: protocols in capitals
/// (`SNMP`, `LLDP`), tools as they spell themselves (`nmap`), without the
/// script or plugin that follows a colon.
fn source_name(source: &str) -> String {
    let base = source.split(':').next().unwrap_or(source);
    if crate::formats::REGISTRY
        .iter()
        .any(|info| info.tool == base)
    {
        base.to_string()
    } else {
        base.to_uppercase()
    }
}

fn matches_vendor(vendor: Option<&str>, list: &[&str]) -> bool {
    vendor.is_some_and(|v| list.iter().any(|known| v.contains(known)))
}

/// Addresses that are unambiguously not hosts: IPv4 multicast (224/4) and
/// limited broadcast, IPv6 multicast (`ff00::/8`). An `x.x.x.255` suffix is
/// NOT enough - in a /23 or larger subnet that is a legitimate host address,
/// and misclassifying it would hide a real device.
fn is_multicast_or_broadcast(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_multicast() || v4.is_broadcast(),
        Ok(IpAddr::V6(v6)) => v6.is_multicast(),
        Err(_) => false,
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
}

/// `0.0.0.0` or `::` - a client that has no address yet (DHCP discovery).
fn is_unspecified(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(|a| a.is_unspecified())
}

/// Addresses that belong on a private network: RFC 1918, loopback and
/// link-local for IPv4; unique-local (`fc00::/7`), link-local (`fe80::/10`)
/// and loopback for IPv6, with IPv4-mapped addresses judged by the IPv4 inside.
/// Unparseable addresses are not flagged.
fn is_private(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => is_private_v4(v4),
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => is_private_v4(v4),
            None => {
                v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.is_loopback()
                    || v6.is_unspecified()
            }
        },
        Err(_) => true,
    }
}

/// Store the comma-joined set of application protocols each host touches.
pub fn collect_host_protocols(conn: &Connection) -> Result<(), CoreError> {
    let mut stmt = conn.prepare(
        "SELECT host_id, GROUP_CONCAT(DISTINCT app_protocol) FROM (
            SELECT src_host_id AS host_id, app_protocol FROM connections WHERE app_protocol IS NOT NULL
            UNION
            SELECT dst_host_id AS host_id, app_protocol FROM connections WHERE app_protocol IS NOT NULL
         ) GROUP BY host_id",
    )?;
    let rows: Vec<(i64, String)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;

    let mut update = conn.prepare("UPDATE hosts SET protocols = ?1 WHERE id = ?2")?;
    for (host_id, protocols) in rows {
        update.execute(params![protocols, host_id])?;
    }
    Ok(())
}

/// Store the comma-joined set of named services scans found on each host.
/// Rewritten whole, so a host whose scan was removed loses them again.
pub fn collect_host_services(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "UPDATE hosts SET services = COALESCE((
            SELECT GROUP_CONCAT(name) FROM (
                SELECT DISTINCT app_protocol AS name FROM services
                WHERE host_id = hosts.id AND app_protocol IS NOT NULL
                ORDER BY app_protocol)), '')",
    )?;
    Ok(())
}

/// `(id, ip_address, vendor, link_protocols, hostname)` as stored.
type HostRow = (i64, Option<String>, Option<String>, String, Option<String>);

pub fn build_profiles(conn: &Connection) -> Result<HashMap<i64, HostProfile>, CoreError> {
    let mut profiles: HashMap<i64, HostProfile> = HashMap::new();

    // Seed every host so unknowns still get a row
    let mut stmt =
        conn.prepare("SELECT id, ip_address, vendor, link_protocols, hostname FROM hosts")?;
    let hosts: Vec<HostRow> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    // A range the user declared is inside the site, whatever it looks
    // like: plants do run on public addresses that never reach the Internet.
    // So is one a router announced as being on its own link, which is how a
    // device's global IPv6 address is told from something on the Internet.
    let mut declared = settings::declared_networks(conn)?;
    declared.extend(
        super::networks::on_link(conn)?
            .into_iter()
            .map(|range| (range, String::new())),
    );
    for (id, ip, vendor, link_protocols, hostname) in hosts {
        let p = profiles.entry(id).or_default();
        p.declared_inside = ip
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_some_and(|ip| declared.iter().any(|(network, _)| network.contains(ip)));
        p.ip = ip;
        p.vendor = vendor;
        p.link_protocols = link_protocols;
        p.hostname = hostname;
    }
    load_evidence(conn, &mut profiles)?;

    // Modbus client activity
    let mut stmt = conn.prepare(
        "SELECT src_host_id, COUNT(*), SUM(is_write), COUNT(DISTINCT dst_host_id)
         FROM modbus_events WHERE is_request = 1 GROUP BY src_host_id",
    )?;
    let rows: Vec<(i64, i64, i64, i64)> = stmt
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, requests, writes, servers) in rows {
        let p = profiles.entry(id).or_default();
        p.mb_requests_sent = requests;
        p.mb_writes_sent = writes;
        p.mb_servers_polled = servers;
    }

    // Modbus server activity
    let mut stmt = conn.prepare(
        "SELECT src_host_id, COUNT(*), COUNT(DISTINCT unit_id)
         FROM modbus_events WHERE is_request = 0 GROUP BY src_host_id",
    )?;
    let rows: Vec<(i64, i64, i64)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, responses, unit_ids) in rows {
        let p = profiles.entry(id).or_default();
        p.mb_responses_sent = responses;
        p.mb_unit_ids_served = unit_ids;
    }

    load_served_protocols(conn, &mut profiles)?;

    // Fan-out, for scan-like behavior and master detection
    let mut stmt = conn.prepare(
        "SELECT src_host_id, COUNT(DISTINCT dst_host_id), COUNT(DISTINCT dst_port)
         FROM connections GROUP BY src_host_id",
    )?;
    let rows: Vec<(i64, i64, i64)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, peers, ports_contacted) in rows {
        let p = profiles.entry(id).or_default();
        p.peers_contacted = peers;
        p.ports_contacted = ports_contacted;
    }

    load_flow_counts(conn, &mut profiles)?;
    load_scan_knowledge(conn, &mut profiles)?;

    Ok(profiles)
}

/// What scans and tables add to a profile: listening services, how many
/// traced routes pass through the device, and who has seen it.
fn load_scan_knowledge(
    conn: &Connection,
    profiles: &mut HashMap<i64, HostProfile>,
) -> Result<(), CoreError> {
    // One entry per protocol and tool that found it, protocols in name
    // order and tools in the order their files were added.
    let mut stmt = conn.prepare(
        "SELECT v.host_id, v.app_protocol, s.tool, MIN(s.id)
         FROM services v JOIN sources s ON s.id = v.source_id
         WHERE v.app_protocol IS NOT NULL
         GROUP BY v.host_id, v.app_protocol, s.tool
         ORDER BY v.host_id, v.app_protocol, MIN(s.id)",
    )?;
    let rows: Vec<(i64, String, String)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<_, _>>()?;
    for (id, protocol, tool) in rows {
        profiles
            .entry(id)
            .or_default()
            .listening
            .push((protocol, tool));
    }

    let mut stmt = conn.prepare(
        "SELECT hop_host_id, COUNT(DISTINCT target_host_id) FROM route_hops
         WHERE hop_host_id IS NOT NULL AND hop_host_id != target_host_id
         GROUP BY hop_host_id",
    )?;
    let rows: Vec<(i64, i64)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (id, routes) in rows {
        profiles.entry(id).or_default().routes_through = routes;
    }

    let mut stmt = conn.prepare(
        "SELECT DISTINCT hs.host_id, s.kind, s.tool
         FROM host_sources hs JOIN sources s ON s.id = hs.source_id
         ORDER BY hs.host_id, s.id",
    )?;
    let rows: Vec<(i64, String, String)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<_, _>>()?;
    for (id, kind, tool) in rows {
        let p = profiles.entry(id).or_default();
        if kind == "capture" || kind == "live" {
            p.observed = true;
        } else if !p.described_by.contains(&tool) {
            p.described_by.push(tool);
        }
    }
    Ok(())
}

/// Which side of each named flow is the server: the side on the known port.
fn load_served_protocols(
    conn: &Connection,
    profiles: &mut HashMap<i64, HostProfile>,
) -> Result<(), CoreError> {
    let mut stmt = conn.prepare(
        "SELECT src_host_id, dst_host_id, src_port, dst_port, app_protocol
         FROM connections WHERE app_protocol IS NOT NULL",
    )?;
    let rows: Vec<(i64, i64, u16, u16, String)> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (src_id, dst_id, src_port, dst_port, proto) in rows {
        let dst_named = ports::protocol_for_port(dst_port) == Some(proto.as_str());
        let src_named = ports::protocol_for_port(src_port) == Some(proto.as_str());
        let (server, client) = match (dst_named, src_named) {
            (false, false) => continue,
            (true, false) => (dst_id, src_id),
            // Both ends sit on a named port (DHCP 67/68, NetBIOS 137/137):
            // the lower one is the service.
            (true, true) if dst_port <= src_port => (dst_id, src_id),
            (_, true) => (src_id, dst_id),
        };
        profiles
            .entry(server)
            .or_default()
            .protocols_served
            .insert(proto.clone());
        profiles
            .entry(client)
            .or_default()
            .protocols_used
            .insert(proto);
    }
    Ok(())
}

/// What the device said about itself, from the evidence table. Role
/// inference reads these rows, never packets.
fn load_evidence(
    conn: &Connection,
    profiles: &mut HashMap<i64, HostProfile>,
) -> Result<(), CoreError> {
    let mut stmt = conn.prepare(
        "SELECT host_id, kind, value, source_protocol FROM evidence
         WHERE kind IN ('capabilities', 'os', 'description', 'model', 'vendor',
                        'device-type', 'role', 'purdue-level', 'vantage')
         ORDER BY host_id, confidence DESC, count DESC",
    )?;
    let rows: Vec<(i64, String, String, String)> = stmt
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, kind, value, source) in rows {
        let p = profiles.entry(id).or_default();
        match kind.as_str() {
            "capabilities" => p.capabilities.extend(value.split(", ").map(str::to_string)),
            "os" if p.os.is_none() => p.os = Some((value, source)),
            // The same text from two files is one description.
            "description" | "model" => {
                if !p.descriptions.iter().any(|(_, known)| *known == value) {
                    p.descriptions.push((source, value));
                }
            }
            "device-type" => p.device_types.push((value, source)),
            "role" if p.stated_role.is_none() => p.stated_role = Some(value),
            "vantage" if p.vantage_of.is_none() => p.vantage_of = Some(value),
            "purdue-level" if p.stated_level.is_none() => {
                p.stated_level = value.trim().parse().ok().filter(|l| (0..=5).contains(l));
            }
            "vendor" if p.evidence_vendor.is_none() => {
                p.evidence_vendor = Some((source, value));
            }
            _ => {}
        }
    }
    Ok(())
}

/// How many conversations each host takes part in at all, so a host known
/// only from ARP can say so in its evidence.
fn load_flow_counts(
    conn: &Connection,
    profiles: &mut HashMap<i64, HostProfile>,
) -> Result<(), CoreError> {
    let mut stmt = conn.prepare(
        "SELECT host_id, COUNT(*) FROM (
            SELECT src_host_id AS host_id FROM connections
            UNION ALL
            SELECT dst_host_id AS host_id FROM connections
         ) GROUP BY host_id",
    )?;
    let rows: Vec<(i64, i64)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, flows) in rows {
        profiles.entry(id).or_default().flow_count = flows;
    }
    Ok(())
}

struct Inference {
    role: &'static str,
    confidence: f64,
    level: Option<i64>,
    evidence: String,
}

/// The role and level for a host. An inventory that states the Purdue level
/// outright settles the level whatever the role came from: where a device
/// sits is the owner's to say.
fn infer(profile: &HostProfile) -> Inference {
    let mut inference = infer_role(profile);
    if let Some(level) = profile.stated_level {
        if !matches!(inference.role, "broadcast" | "external") && inference.level != Some(level) {
            inference.level = Some(level);
            let _ = write!(inference.evidence, "; level {level} per the inventory");
        }
    }
    inference
}

fn infer_role(profile: &HostProfile) -> Inference {
    let vendor = profile.vendor.as_deref();
    let ot_vendor = matches_vendor(vendor, OT_DEVICE_VENDORS);
    let net_vendor = matches_vendor(vendor, NETWORK_VENDORS);

    if let Some(inference) = infer_from_address(profile) {
        return inference;
    }

    let ot_served: Vec<&str> = profile
        .protocols_served
        .iter()
        .map(String::as_str)
        .filter(|p| ports::is_ot_protocol(p))
        .collect();
    let mb_server = profile.mb_responses_sent > 0 || profile.protocols_served.contains("modbus");
    let mb_client = profile.mb_requests_sent > 0;
    let it_served = profile
        .protocols_served
        .iter()
        .any(|p| !ports::is_ot_protocol(p));

    // Answers control-protocol requests → controller or field device
    if (mb_server || !ot_served.is_empty()) && !mb_client {
        let proto_list = if ot_served.is_empty() {
            "modbus".to_string()
        } else {
            ot_served.join(", ")
        };
        let mut evidence = format!("answers {proto_list} requests");
        if profile.mb_unit_ids_served > 1 {
            let _ = write!(evidence, " for {} unit ids", profile.mb_unit_ids_served);
        }
        let confidence = if ot_vendor {
            let _ = write!(evidence, "; {} hardware", vendor.unwrap_or_default());
            0.85
        } else {
            0.6
        };
        return Inference {
            role: "plc",
            confidence,
            level: Some(1),
            evidence,
        };
    }

    // Speaks control protocols as a client → master of some kind
    if mb_client {
        if mb_server {
            return Inference {
                role: "plc",
                confidence: 0.5,
                level: Some(1),
                evidence: "both answers and issues modbus requests (gateway or chained controller)"
                    .into(),
            };
        }
        if profile.mb_servers_polled >= 3 {
            return Inference {
                role: "scada",
                confidence: 0.75,
                level: Some(2),
                evidence: format!("polls {} modbus devices", profile.mb_servers_polled),
            };
        }
        if profile.mb_writes_sent > 0 && profile.mb_writes_sent * 2 >= profile.mb_requests_sent {
            return Inference {
                role: "engineering-workstation",
                confidence: 0.5,
                level: Some(3),
                evidence: format!(
                    "mostly writes to controllers ({} of {} requests)",
                    profile.mb_writes_sent, profile.mb_requests_sent
                ),
            };
        }
        return Inference {
            role: "hmi",
            confidence: 0.55,
            level: Some(2),
            evidence: format!(
                "reads from {} modbus device{}",
                profile.mb_servers_polled,
                if profile.mb_servers_polled == 1 {
                    ""
                } else {
                    "s"
                }
            ),
        };
    }

    infer_without_control_traffic(profile, vendor, ot_vendor, net_vendor, it_served)
}

/// Addresses that settle the role by themselves: broadcast, multicast and
/// unspecified pseudo-hosts, and public addresses. A MAC-only device has
/// no address to judge.
fn infer_from_address(profile: &HostProfile) -> Option<Inference> {
    let ip = profile.ip.as_deref()?;
    if is_multicast_or_broadcast(ip) {
        return Some(Inference {
            role: "broadcast",
            confidence: 1.0,
            level: None,
            evidence: "broadcast or multicast address".into(),
        });
    }
    if is_unspecified(ip) {
        return Some(Inference {
            role: "broadcast",
            confidence: 1.0,
            level: None,
            evidence: "unspecified address (a client without an address yet)".into(),
        });
    }
    if !is_private(ip) && !profile.declared_inside {
        return Some(Inference {
            role: "external",
            confidence: 0.9,
            level: Some(5),
            evidence: "address outside private ranges".into(),
        });
    }
    None
}

/// Classification for hosts that show no control-protocol traffic at all.
/// In order of trust: what the owner's inventory says, what the device says
/// about itself, what a scan found, and only then vendor and IT-protocol
/// guesses.
fn infer_without_control_traffic(
    profile: &HostProfile,
    vendor: Option<&str>,
    ot_vendor: bool,
    net_vendor: bool,
    it_served: bool,
) -> Inference {
    if let Some(inference) = infer_from_inventory(profile) {
        return inference;
    }
    if let Some(inference) = infer_from_evidence(profile) {
        return inference;
    }
    if let Some(inference) = infer_from_scan(profile, vendor, ot_vendor) {
        return inference;
    }
    if net_vendor {
        return Inference {
            role: "network-gear",
            confidence: 0.6,
            level: Some(3),
            evidence: format!(
                "{} hardware, no control traffic",
                vendor.unwrap_or_default()
            ),
        };
    }
    if let Some(inference) = infer_it_role(profile, vendor, ot_vendor, it_served) {
        return inference;
    }
    infer_from_vendor_alone(profile, vendor, ot_vendor)
}

/// Roles for hosts that serve, listen on or use only IT protocols.
fn infer_it_role(
    profile: &HostProfile,
    vendor: Option<&str>,
    ot_vendor: bool,
    it_served: bool,
) -> Option<Inference> {
    const DATABASES: [&str; 4] = ["mssql", "oracle", "mysql", "postgres"];
    if DATABASES
        .iter()
        .any(|p| profile.protocols_served.contains(*p))
    {
        return Some(Inference {
            role: "historian",
            confidence: 0.5,
            level: Some(3),
            evidence: "serves a database on an OT segment".into(),
        });
    }
    if let Some(list) = listening_list(profile, |name| DATABASES.contains(&name)) {
        return Some(Inference {
            role: "historian",
            confidence: 0.4,
            level: Some(3),
            evidence: format!("listens on {list}; no database traffic seen"),
        });
    }
    if profile.protocols_served.contains("dns") || profile.protocols_served.contains("dhcp") {
        return Some(Inference {
            role: "network-gear",
            confidence: 0.45,
            level: Some(3),
            evidence: "provides network services (dns/dhcp)".into(),
        });
    }
    if let Some(inference) = infer_windows(profile) {
        return Some(inference);
    }
    if it_served {
        let served: Vec<&str> = profile
            .protocols_served
            .iter()
            .map(String::as_str)
            .collect();
        return Some(Inference {
            role: "server",
            confidence: 0.4,
            level: Some(4),
            evidence: format!("serves {}", served.join(", ")),
        });
    }
    if let Some(inference) = infer_from_listening(profile, vendor, ot_vendor) {
        return Some(inference);
    }
    if profile.protocols_used.is_empty() {
        return None;
    }
    if ot_vendor {
        return Some(Inference {
            role: "field-device",
            confidence: 0.4,
            level: Some(1),
            evidence: format!(
                "{} hardware, only initiates traffic",
                vendor.unwrap_or_default()
            ),
        });
    }
    Some(Inference {
        role: "workstation",
        confidence: 0.35,
        level: Some(4),
        evidence: "only initiates IT-protocol traffic".into(),
    })
}

/// `modbus, http (nmap, nessus)`: what a device listens on and who found it.
fn listening_list(profile: &HostProfile, keep: impl Fn(&str) -> bool) -> Option<String> {
    let mut names: Vec<&str> = Vec::new();
    let mut tools: Vec<&str> = Vec::new();
    for (name, tool) in &profile.listening {
        if !keep(name) {
            continue;
        }
        if !names.contains(&name.as_str()) {
            names.push(name);
        }
        if !tools.contains(&tool.as_str()) {
            tools.push(tool);
        }
    }
    if names.is_empty() {
        return None;
    }
    Some(format!("{} ({})", names.join(", "), tools.join(", ")))
}

/// IT services a scan found open, when no traffic says more. A scan proves
/// the port answers, not that it is used, so these rank below the same role
/// seen in traffic.
fn infer_from_listening(
    profile: &HostProfile,
    vendor: Option<&str>,
    ot_vendor: bool,
) -> Option<Inference> {
    let list = listening_list(profile, |name| !ports::is_ot_protocol(name))?;
    if ot_vendor {
        return Some(Inference {
            role: "field-device",
            confidence: 0.4,
            level: Some(1),
            evidence: format!(
                "{} hardware listening on {list}",
                vendor.unwrap_or_default()
            ),
        });
    }
    Some(Inference {
        role: "server",
        confidence: 0.35,
        level: Some(4),
        evidence: format!("listens on {list}"),
    })
}

/// What is left when nothing but the hardware vendor is known.
fn infer_from_vendor_alone(
    profile: &HostProfile,
    vendor: Option<&str>,
    ot_vendor: bool,
) -> Inference {
    // Seen only in link-layer announcements (ARP) with no IP conversation at
    // all: say so, because "not enough traffic" would suggest the capture
    // simply missed it.
    let link_only = profile.flow_count == 0 && !profile.link_protocols.is_empty();
    let link_list = || profile.link_protocols.to_uppercase().replace(',', ", ");
    if ot_vendor {
        let evidence = if link_only {
            format!(
                "{} hardware, seen only in {}",
                vendor.unwrap_or_default(),
                link_list()
            )
        } else {
            format!("{} hardware", vendor.unwrap_or_default())
        };
        return Inference {
            role: "field-device",
            confidence: 0.4,
            level: Some(1),
            evidence,
        };
    }

    Inference {
        role: "unknown",
        confidence: 0.0,
        level: None,
        evidence: if link_only {
            format!("seen only in {}; no IP traffic", link_list())
        } else if let Some(file) = &profile.vantage_of {
            format!("the machine {file} was taken from; nothing else is known about it")
        } else if !profile.observed && !profile.described_by.is_empty() {
            format!(
                "known from {} only; nothing it reports settles a role",
                profile.described_by.join(", ")
            )
        } else {
            "not enough traffic to classify".into()
        },
    }
}

/// What an inventory calls a device, as a role. Order matters: an
/// "engineering workstation" is not a workstation, a "SCADA server" not a
/// server.
const STATED_ROLES: &[(&[&str], &str, i64)] = &[
    (
        &["engineering", "ews", "programming"],
        "engineering-workstation",
        3,
    ),
    (
        &["hmi", "operator panel", "operator station", "panel"],
        "hmi",
        2,
    ),
    (&["scada", "master station", "mtu"], "scada", 2),
    (&["historian", "database"], "historian", 3),
    (&["plc", "controller", "rtu", "pac"], "plc", 1),
    (
        &[
            "switch",
            "router",
            "firewall",
            "gateway",
            "access point",
            "network",
        ],
        "network-gear",
        3,
    ),
    (
        &[
            "remote i/o",
            "remote io",
            "i/o",
            "drive",
            "vfd",
            "sensor",
            "actuator",
            "field device",
            "ied",
            "relay",
            "meter",
            "instrument",
        ],
        "field-device",
        1,
    ),
    (&["server"], "server", 4),
    (
        &["workstation", "desktop", "laptop", "client", "pc"],
        "workstation",
        4,
    ),
];

/// The role a free-text description names, matching whole words so that
/// "pc" does not fire inside another word.
fn role_named(text: &str) -> Option<(&'static str, i64)> {
    let lower = text.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_alphanumeric() || c == '/'))
        .filter(|w| !w.is_empty())
        .collect();
    let has = |keyword: &str| {
        if keyword.contains(' ') {
            lower.contains(keyword)
        } else {
            words.contains(&keyword)
        }
    };
    STATED_ROLES
        .iter()
        .find(|(keywords, _, _)| keywords.iter().any(|k| has(k)))
        .map(|(_, role, level)| (*role, *level))
}

/// What the owner's inventory says the device is: a role column, or failing
/// that its device-type column.
fn infer_from_inventory(profile: &HostProfile) -> Option<Inference> {
    let stated = profile.stated_role.as_deref().into_iter().chain(
        profile
            .device_types
            .iter()
            .filter(|(_, source)| source.starts_with("inventory"))
            .map(|(value, _)| value.as_str()),
    );
    for text in stated {
        if let Some((role, level)) = role_named(text) {
            return Some(Inference {
                role,
                confidence: 0.8,
                level: Some(level),
                evidence: format!("listed as \"{text}\" in the inventory"),
            });
        }
    }
    None
}

/// Operating systems that run on general-purpose machines, as scanners
/// name them.
fn is_desktop_os(os: &str) -> bool {
    let lower = os.to_lowercase();
    [
        "windows", "linux", "ubuntu", "debian", "red hat", "centos", "macos", "mac os",
    ]
    .iter()
    .any(|name| lower.contains(name))
}

/// Device types scanners report that mean "forwards traffic".
const FORWARDING_TYPES: &[&str] = &[
    "router",
    "switch",
    "firewall",
    "bridge",
    "wap",
    "access point",
    "load balancer",
    "hub",
];

/// What scans found, when nothing the device said settles it: the kind of
/// machine a fingerprint names, its place on traced routes, and control
/// protocols it listens on.
fn infer_from_scan(
    profile: &HostProfile,
    vendor: Option<&str>,
    ot_vendor: bool,
) -> Option<Inference> {
    for (device_type, source) in &profile.device_types {
        let lower = device_type.to_lowercase();
        let tool = source.split(':').next().unwrap_or(source);
        let named = |role, confidence, level| {
            Some(Inference {
                role,
                confidence,
                level: Some(level),
                evidence: format!("{tool} identifies it as \"{device_type}\""),
            })
        };
        if contains_any(&lower, FORWARDING_TYPES) {
            return named("network-gear", 0.7, 3);
        }
        if lower.contains("programmable logic controller") || lower == "plc" {
            return named("plc", 0.75, 1);
        }
        if lower.contains("human-machine interface") || lower == "hmi" {
            return named("hmi", 0.7, 2);
        }
    }
    if profile.routes_through > 0 {
        return Some(Inference {
            role: "network-gear",
            confidence: 0.75,
            level: Some(3),
            evidence: format!(
                "a hop on the traced route to {} other device{}",
                profile.routes_through,
                if profile.routes_through == 1 { "" } else { "s" }
            ),
        });
    }
    if let Some(list) = listening_list(profile, ports::is_ot_protocol) {
        // A general-purpose machine with a control protocol open is the
        // software side of it: a SCADA or OPC server, not a controller.
        if let Some((os, _)) = profile.os.as_ref().filter(|(os, _)| is_desktop_os(os)) {
            return Some(Inference {
                role: "scada",
                confidence: 0.45,
                level: Some(2),
                evidence: format!("{os} host listening on {list}"),
            });
        }
        let mut evidence = format!("listens on {list}; not seen answering requests");
        let confidence = if ot_vendor {
            let _ = write!(evidence, "; {} hardware", vendor.unwrap_or_default());
            0.7
        } else {
            0.5
        };
        return Some(Inference {
            role: "plc",
            confidence,
            level: Some(1),
            evidence,
        });
    }
    let embedded = profile.device_types.iter().any(|(t, _)| {
        let lower = t.to_lowercase();
        lower == "embedded" || lower == "specialized"
    });
    if embedded && ot_vendor {
        return Some(Inference {
            role: "field-device",
            confidence: 0.45,
            level: Some(1),
            evidence: format!(
                "{} hardware fingerprinted as an embedded device",
                vendor.unwrap_or_default()
            ),
        });
    }
    None
}

/// Self-descriptions that name a switch or router operating system.
const NETWORK_OS_KEYWORDS: &[&str] = &[
    "cisco ios",
    "ios software",
    "ios-xe",
    "nx-os",
    "catalyst",
    "ruggedcom",
    "hirschmann",
    "moxa",
    "westermo",
    "procurve",
    "aruba",
    "junos",
    "extremexos",
    "scalance",
    "stratix",
    "fl switch",
    "ethernet switch",
];

/// Self-descriptions that name a controller family.
const CONTROLLER_KEYWORDS: &[&str] = &[
    "simatic s7",
    "s7-1",
    "s7-3",
    "s7-4",
    "controllogix",
    "compactlogix",
    "micrologix",
    "guardlogix",
    "modicon",
    "melsec",
    "sysmac",
];

/// Self-descriptions that name an operator panel.
const HMI_KEYWORDS: &[&str] = &[
    "simatic hmi",
    "panelview",
    "magelis",
    "got1000",
    "got2000",
    "wincc",
];

/// Capabilities announced over LLDP/CDP that mean "I forward frames".
const FORWARDING_CAPABILITIES: &[&str] = &[
    "bridge",
    "switch",
    "router",
    "transparent-bridge",
    "source-route-bridge",
    "wlan-access-point",
    "repeater",
];

fn contains_any(text: &str, keywords: &[&str]) -> bool {
    keywords.iter().any(|k| text.contains(k))
}

/// What the device said about itself, when that settles the role.
/// Descriptions come first: a controller with a built-in two-port switch
/// announces the bridge capability too, and its description is what tells
/// the two apart.
fn infer_from_evidence(profile: &HostProfile) -> Option<Inference> {
    for (source, text) in &profile.descriptions {
        let lower = text.to_lowercase();
        let quoted = || {
            let short: String = text.chars().take(60).collect();
            format!("describes itself as \"{short}\" ({})", source_name(source))
        };
        if contains_any(&lower, NETWORK_OS_KEYWORDS) {
            return Some(Inference {
                role: "network-gear",
                confidence: 0.8,
                level: Some(3),
                evidence: quoted(),
            });
        }
        if contains_any(&lower, CONTROLLER_KEYWORDS) {
            return Some(Inference {
                role: "plc",
                confidence: 0.7,
                level: Some(1),
                evidence: quoted(),
            });
        }
        if contains_any(&lower, HMI_KEYWORDS) {
            return Some(Inference {
                role: "hmi",
                confidence: 0.7,
                level: Some(2),
                evidence: quoted(),
            });
        }
    }
    let forwarding: Vec<&str> = profile
        .capabilities
        .iter()
        .map(String::as_str)
        .filter(|c| FORWARDING_CAPABILITIES.contains(c))
        .collect();
    if !forwarding.is_empty() {
        return Some(Inference {
            role: "network-gear",
            confidence: 0.85,
            level: Some(3),
            evidence: format!("announces {} capability (LLDP/CDP)", forwarding.join("/")),
        });
    }
    if let Some((source, vendor)) = &profile.evidence_vendor {
        if matches_vendor(Some(vendor), NETWORK_VENDORS) {
            return Some(Inference {
                role: "network-gear",
                confidence: 0.7,
                level: Some(3),
                evidence: format!("{vendor} device ({})", source_name(source)),
            });
        }
    }
    None
}

/// A Windows box is a workstation unless it serves something a workstation
/// would not; SMB, `NetBIOS`, RPC and RDP are on by default. Services a scan
/// found listening count as served here: on Windows an open port is a
/// running service.
fn infer_windows(profile: &HostProfile) -> Option<Inference> {
    let (os, source) = profile.os.as_ref()?;
    if !os.contains("Windows") {
        return None;
    }
    let source_name = source_name(source);
    let mut served: Vec<&str> = profile
        .protocols_served
        .iter()
        .map(String::as_str)
        .chain(profile.listening.iter().map(|(name, _)| name.as_str()))
        .collect();
    served.sort_unstable();
    served.dedup();
    let serves_more = served
        .iter()
        .any(|p| !matches!(*p, "smb" | "netbios" | "msrpc" | "rdp"));
    if serves_more || os.contains("Server") {
        let what = if served.is_empty() {
            String::new()
        } else {
            format!(" serving {}", served.join(", "))
        };
        return Some(Inference {
            role: "server",
            confidence: 0.5,
            level: Some(4),
            evidence: format!("{os} host{what}"),
        });
    }
    Some(Inference {
        role: "workstation",
        confidence: 0.55,
        level: Some(4),
        evidence: format!("{os} host ({source_name})"),
    })
}

/// A device that nothing else gave a role, but that other addresses are
/// reached through, is network gear: what it forwards says so. Runs after
/// the gateways are worked out. A device with a role of its own keeps it (a
/// workstation that routes for its virtual machines is still a
/// workstation).
pub fn name_forwarders(conn: &Connection) -> Result<(), CoreError> {
    conn.execute(
        "UPDATE hosts SET
            role = 'network-gear', role_confidence = 0.7, purdue_level = 3,
            role_evidence = (
                SELECT 'traffic from ' || COUNT(*)
                       || CASE COUNT(*) WHEN 1 THEN ' address' ELSE ' addresses' END
                       || ' beyond its network arrives with its MAC'
                FROM host_vias v WHERE v.via_host_id = hosts.id)
         WHERE role = 'unknown' AND id IN (SELECT via_host_id FROM host_vias)",
        [],
    )?;
    Ok(())
}

pub fn infer_and_store(
    conn: &Connection,
    profiles: &HashMap<i64, HostProfile>,
) -> Result<(), CoreError> {
    let mut update = conn.prepare(
        "UPDATE hosts SET role = ?1, role_confidence = ?2, role_evidence = ?3,
                          purdue_level = ?4, is_external = ?5
         WHERE id = ?6",
    )?;
    for (host_id, profile) in profiles {
        let inference = infer(profile);
        update.execute(params![
            inference.role,
            inference.confidence,
            inference.evidence,
            inference.level,
            i64::from(inference.role == "external"),
            host_id,
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modbus_responder_is_a_plc() {
        let profile = HostProfile {
            ip: Some("192.168.1.10".into()),
            mb_responses_sent: 500,
            vendor: Some("Siemens".into()),
            ..Default::default()
        };
        let inf = infer(&profile);
        assert_eq!(inf.role, "plc");
        assert_eq!(inf.level, Some(1));
        assert!(inf.confidence > 0.8);
    }

    #[test]
    fn wide_poller_is_scada() {
        let profile = HostProfile {
            ip: Some("192.168.1.100".into()),
            mb_requests_sent: 10_000,
            mb_servers_polled: 8,
            ..Default::default()
        };
        let inf = infer(&profile);
        assert_eq!(inf.role, "scada");
        assert_eq!(inf.level, Some(2));
    }

    #[test]
    fn public_address_is_external() {
        let profile = HostProfile {
            ip: Some("8.8.8.8".into()),
            ..Default::default()
        };
        let inf = infer(&profile);
        assert_eq!(inf.role, "external");
        assert_eq!(inf.level, Some(5));
    }

    #[test]
    fn multicast_is_not_an_asset() {
        let profile = HostProfile {
            ip: Some("239.255.255.250".into()),
            ..Default::default()
        };
        assert_eq!(infer(&profile).role, "broadcast");
    }

    #[test]
    fn writer_is_engineering_workstation() {
        let profile = HostProfile {
            ip: Some("10.0.0.5".into()),
            mb_requests_sent: 10,
            mb_writes_sent: 9,
            mb_servers_polled: 1,
            ..Default::default()
        };
        let inf = infer(&profile);
        assert_eq!(inf.role, "engineering-workstation");
        assert_eq!(inf.level, Some(3));
    }
}

#[cfg(test)]
mod address_tests {
    use super::{is_multicast_or_broadcast, is_private};

    #[test]
    fn ipv6_private_ranges() {
        assert!(is_private("fe80::1"));
        assert!(is_private("fd12:3456::1"));
        assert!(is_private("::1"));
        assert!(is_private("::ffff:10.0.0.1"));
        assert!(!is_private("2001:db8::1"));
        assert!(!is_private("::ffff:8.8.8.8"));
    }

    #[test]
    fn multicast_in_both_families_is_not_an_asset() {
        assert!(is_multicast_or_broadcast("ff02::1"));
        assert!(is_multicast_or_broadcast("ff02::fb"));
        assert!(!is_multicast_or_broadcast("fe80::1"));
        assert!(is_multicast_or_broadcast("239.255.255.250"));
        assert!(is_multicast_or_broadcast("255.255.255.255"));
        assert!(!is_multicast_or_broadcast("192.168.1.255"));
    }
}
