//! Nessus reports: the `.nessus` export, whose root is `NessusClientData_v2`.
//!
//! The document is one `<Policy>` (the scan's settings: large, and not
//! read) and one `<Report>` holding a `<ReportHost>` per target. A host is
//! its `<HostProperties>`, a list of `<tag name="...">value</tag>` facts
//! Nessus worked out about it, followed by one `<ReportItem>` per plugin
//! that had something to say, carrying the port it spoke about and the
//! plugin's texts.
//!
//! Two things are read. How the network is set up: the devices (address,
//! MAC, vendor, names, operating system, type), their open ports and
//! services, the routes traced to them, and where the scan was run from.
//! And what the scan found on each device: every `<ReportItem>` is a
//! finding, with its plugin's name, severity, scores, CVEs, texts and
//! references, and what the plugin printed for that host. The two are kept
//! apart. What a device *is* comes from the host tags and from the handful
//! of plugins that describe the device or the scan (see [`apply_plugin`]),
//! never from the text of a finding.
//!
//! The file is streamed, because a report runs to hundreds of megabytes and
//! nearly all of it is plugin text said again for every host. The devices
//! come back as a survey; the findings do not wait in memory for the end of
//! the file but are handed to a [`FindingSink`] one at a time, and a plugin
//! the file has described before is not handed over again (see
//! [`PluginIndex`]). What the reader holds at any moment is the devices so
//! far, one item, and a number per distinct plugin. Every text is collected
//! up to a cap (see [`Capped`]), so no element can cost more than that.

use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use quick_xml::events::{BytesStart, Event};

use super::findings::{severity, Capped, Finding, FindingKind, FindingSink, Plugin, PluginIndex};
use super::model::{
    clip, Claim, Device, Hop, Run, Service, Survey, Transport, LOOKUP_CONFIDENCE, OUTPUT_CAP,
    PROBED_CONFIDENCE, TEXT_CAP,
};
use super::text::{epoch, is_device_address, non_empty, parse_asctime, parse_ip, parse_mac};
use super::xml::{self, attr, attr_number};
use super::Format;
use crate::ingest::evidence::kind;
use crate::CoreError;

/// The root element of a version 2 report.
const ROOT: &str = "NessusClientData_v2";

/// The plugins whose output says what a device is, by id. They describe
/// the device or the scan itself; no other plugin's text becomes a fact
/// about the device.
mod plugin {
    /// Nessus Scan Information: the scanner's version and its address.
    pub const SCAN_INFORMATION: u32 = 19506;
    /// Traceroute Information: the path from the scanner to the host.
    pub const TRACEROUTE: u32 = 10287;
    /// OS Identification: the best guess and how sure Nessus is of it.
    pub const OS_IDENTIFICATION: u32 = 11936;
    /// Device Type: router, embedded, general-purpose, ...
    pub const DEVICE_TYPE: u32 = 54615;
    /// SNMP Query System Information Disclosure: the MIB-II system group.
    pub const SNMP_SYSTEM: u32 = 10800;
    /// Windows `NetBIOS` / SMB Remote Host Information Disclosure.
    pub const NETBIOS: u32 = 10150;
    /// Ethernet Card Manufacturer Detection.
    pub const CARD_MANUFACTURER: u32 = 35716;
    /// Ethernet MAC Addresses.
    pub const MAC_ADDRESSES: u32 = 86420;
    /// HTTP Server Type and Version.
    pub const HTTP_SERVER: u32 = 10107;
    /// SSH Server Type and Version.
    pub const SSH_SERVER: u32 = 10267;
}

/// Whether [`apply_plugin`] reads this plugin's output. The XML reader asks
/// before it collects a `plugin_output`: these are read whole, every other
/// only as far as it is kept.
pub(super) fn reads_plugin(plugin_id: u32) -> bool {
    matches!(
        plugin_id,
        plugin::SCAN_INFORMATION
            | plugin::TRACEROUTE
            | plugin::OS_IDENTIFICATION
            | plugin::DEVICE_TYPE
            | plugin::SNMP_SYSTEM
            | plugin::NETBIOS
            | plugin::CARD_MANUFACTURER
            | plugin::MAC_ADDRESSES
            | plugin::HTTP_SERVER
            | plugin::SSH_SERVER
    )
}

/// How far the name a scan was pointed at can be trusted: the scanner
/// resolved it itself, so it is what DNS calls the address, and DNS records
/// go stale.
pub(super) const TARGET_NAME_CONFIDENCE: f64 = 0.6;

/// What a scan target, the `name` of a `<ReportHost>` or the `Host` of a CSV
/// row, turns out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Target {
    /// An address a device can have.
    Address(IpAddr),
    /// A name the scanner was given and resolved itself.
    Name(String),
    /// The scanner pointed at itself over loopback: nothing on the network.
    Local,
    /// Neither an address nor anything that could be a host name.
    Unreadable,
}

/// Work out what a scan target is.
pub(super) fn target(text: &str) -> Target {
    let text = text.trim();
    if let Some(address) = parse_ip(text) {
        return if is_device_address(address) {
            Target::Address(address)
        } else {
            Target::Local
        };
    }
    if is_local_name(text) {
        return Target::Local;
    }
    // Letters, digits and the punctuation DNS and NetBIOS names use, with
    // at least one letter: `192.168.10` is a mistyped address, not a name.
    let plausible = !text.is_empty()
        && text.len() <= 253
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '.' | '_'))
        && text.chars().any(char::is_alphabetic);
    if plausible {
        Target::Name(text.to_string())
    } else {
        Target::Unreadable
    }
}

/// `localhost` and `localhost.localdomain` name whichever machine is asked.
fn is_local_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "localhost" || lower.starts_with("localhost.")
}

/// Record a claim, with the plugin that made it when one did. A host name
/// that is no name is left out: Nessus writes the address itself into
/// `host-rdns` when there is no PTR record, and an SNMP agent left at its
/// defaults calls itself `localhost`.
fn claim(
    device: &mut Device,
    what: &'static str,
    value: &str,
    confidence: f64,
    plugin_id: Option<u32>,
) {
    let value = value.trim();
    if what == kind::HOSTNAME && (parse_ip(value).is_some() || is_local_name(value)) {
        return;
    }
    let claim = Claim::new(what, value, confidence);
    device.claim(match plugin_id {
        Some(id) => claim.via(id.to_string()),
        None => claim,
    });
}

/// Nessus rates its operating-system and device-type guesses from 0 to 100.
/// Even a certain one is the scanner's reading of the device and not the
/// device's own word, so it tops out at 0.8; a guess that comes with no
/// rating is taken at 0.6.
fn guess_confidence(level: Option<i32>) -> f64 {
    level.map_or(0.6, |level| {
        (0.8 * f64::from(level) / 100.0).clamp(0.0, 0.8)
    })
}

/// What Nessus prints when it has no guess to offer.
fn is_placeholder(value: &str) -> bool {
    value.is_empty() || value.eq_ignore_ascii_case("unknown")
}

/// A MAC address as Nessus prints it, colon separated, possibly as an item
/// of a list (`  - 00:1b:1b:44:55:66`). The colon is required so that a
/// twelve-letter word in a plugin's prose is not taken for one.
fn printed_mac(text: &str) -> Option<[u8; 6]> {
    let text = text.trim().trim_start_matches(['-', ' ']);
    text.contains(':').then(|| parse_mac(text)).flatten()
}

/// The `Label : value` lines of a plugin's output, both sides trimmed. The
/// split is at the first colon, so a value may hold colons of its own (an
/// IPv6 address, a `sysDescr`).
fn pairs(output: &str) -> impl Iterator<Item = (&str, &str)> {
    output.lines().filter_map(|line| {
        let (label, value) = line.split_once(':')?;
        Some((label.trim(), value.trim()))
    })
}

/// Plugin 19506 prints the scan's settings on every host, among them the
/// address the scanner used to reach it. A scanner with several interfaces
/// reports a different one per segment, and each is kept once.
fn scan_information(run: &mut Run, output: &str) {
    for (label, value) in pairs(output) {
        match label {
            "Scanner IP" => {
                let address = parse_ip(value).filter(|ip| is_device_address(*ip));
                if let Some(address) = address.filter(|ip| !run.vantage.contains(ip)) {
                    run.vantage.push(address);
                }
            }
            "Nessus version" if run.tool_version.is_none() => {
                run.tool_version = non_empty(value);
            }
            // The CSV export has no report element to take the name from.
            "Scan name" if run.name.is_none() => run.name = non_empty(value),
            // Printed for every host; the earliest is when the scan began.
            "Scan Start Date" => {
                if let Some(start) = stated_date(value) {
                    let earliest = run.stated_start.map_or(start, |known| known.min(start));
                    run.stated_start = Some(earliest);
                    run.stated_hosts += 1;
                }
            }
            _ => {}
        }
    }
}

/// `2026/11/2 10:00 CET`, the start date plugin 19506 prints. The zone is
/// left out and the time read as UTC: the date is only ever compared with
/// the same text in another export of the same scan.
fn stated_date(text: &str) -> Option<f64> {
    let mut words = text.split_whitespace();
    let mut date = words.next()?.split('/').map(str::parse::<i64>);
    let mut clock = words.next()?.split(':').map(str::parse::<i64>);
    epoch(
        date.next()?.ok()?,
        date.next()?.ok()?,
        date.next()?.ok()?,
        clock.next()?.ok()?,
        clock.next()?.ok()?,
        0,
    )
}

/// Plugin 10287 prints the path as a list of addresses, one per line, with
/// `?` for a hop that did not answer:
///
/// ```text
/// For your information, here is the traceroute from 192.0.2.1 to 192.0.2.9 :
/// 192.0.2.1
/// 192.0.2.254
/// ?
/// 192.0.2.9
///
/// Hop Count: 3
/// ```
///
/// The first line is the scanner itself and the last the target, so the
/// route is everything after the first, counted from 1. Hops that did not
/// answer keep their place in the count and are left out, as in the nmap
/// reader.
fn traced_route(output: &str) -> Vec<Hop> {
    let stops = output
        .lines()
        .map(str::trim)
        .take_while(|line| !line.starts_with("Hop Count"))
        .filter_map(|line| match line {
            "?" | "*" => Some(None),
            _ => parse_ip(line).map(Some),
        });
    stops
        .skip(1)
        .zip(1..=u8::MAX)
        .filter_map(|(address, ttl)| {
            Some(Hop {
                ttl,
                address: Some(address?),
                name: None,
                rtt_ms: None,
            })
        })
        .collect()
}

/// Plugins 11936 and 54615 print one guess and how sure Nessus is of it:
/// `Remote operating system : X` (or `Remote device type : X`), then
/// `Confidence level : N`. When the fingerprint fits several systems the
/// others follow on lines of their own; the first is the best match.
fn rated_guess(device: &mut Device, output: &str, label: &str, what: &'static str, plugin_id: u32) {
    let mut guess = None;
    let mut level = None;
    for (key, value) in pairs(output) {
        if key == label {
            guess = guess.or(Some(value));
        } else if key == "Confidence level" {
            level = level.or(value.parse::<i32>().ok());
        }
    }
    if let Some(guess) = guess.filter(|g| !is_placeholder(g)) {
        claim(
            device,
            what,
            guess,
            guess_confidence(level),
            Some(plugin_id),
        );
    }
}

/// Plugin 10800 prints the MIB-II system group, which is the device
/// describing itself: ` sysDescr     : ...`, one object per line.
fn snmp_system(device: &mut Device, output: &str) {
    const OBJECTS: &[(&str, &str, f64)] = &[
        ("sysDescr", kind::DESCRIPTION, 0.9),
        ("sysName", kind::HOSTNAME, 0.9),
        ("sysLocation", kind::LOCATION, 0.8),
        ("sysContact", kind::CONTACT, 0.8),
        ("sysObjectID", kind::SYS_OBJECT_ID, 0.9),
    ];
    for (label, value) in pairs(output) {
        if let Some((_, what, confidence)) = OBJECTS.iter().find(|(name, _, _)| *name == label) {
            claim(device, what, value, *confidence, Some(plugin::SNMP_SYSTEM));
        }
    }
}

/// Plugin 10150 prints the `NetBIOS` name table as ` NAME = what it is`
/// lines, then the adapter's MAC address on a line of its own.
fn netbios(device: &mut Device, output: &str) {
    for line in output.lines() {
        if let Some((name, meaning)) = line.split_once('=') {
            let (what, confidence) = match meaning.trim() {
                "Computer name" => (kind::HOSTNAME, 0.85),
                "Workgroup / Domain name" => (kind::DOMAIN, 0.7),
                _ => continue,
            };
            claim(device, what, name, confidence, Some(plugin::NETBIOS));
        } else if let Some(mac) = printed_mac(line) {
            device.add_mac(mac);
        }
    }
}

/// Plugin 35716 looks each MAC address up in Nessus's OUI table and prints
/// `00:1B:1B:44:55:66 : Siemens AG`.
fn card_manufacturers(device: &mut Device, output: &str) {
    for line in output.lines() {
        let Some((address, vendor)) = line.split_once(" : ") else {
            continue;
        };
        if let Some(mac) = printed_mac(address) {
            device.add_mac(mac);
            claim(
                device,
                kind::VENDOR,
                vendor,
                0.7,
                Some(plugin::CARD_MANUFACTURER),
            );
        }
    }
}

/// The banner a server announced itself with. Plugin 10267 labels it
/// (`SSH version : SSH-2.0-...`); plugin 10107 prints it on a line of its
/// own under a heading that ends in a colon.
fn banner(plugin_id: u32, output: &str) -> Option<&str> {
    let found = if plugin_id == plugin::SSH_SERVER {
        pairs(output).find_map(|(label, value)| (label == "SSH version").then_some(value))
    } else {
        output
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.ends_with(':'))
    };
    found.filter(|banner| !banner.is_empty())
}

/// Fold the output of one plugin into the device it was run against and
/// the run it belongs to. Shared by the `.nessus` and the CSV reader, which
/// carry the same text; plugins that do not describe the device or the scan
/// (see [`reads_plugin`]) are ignored. `port` and `transport` say where the
/// plugin found what it reports, which matters for the server banners.
pub(super) fn apply_plugin(
    device: &mut Device,
    run: &mut Run,
    plugin_id: u32,
    port: u16,
    transport: Option<Transport>,
    output: &str,
) {
    match plugin_id {
        plugin::SCAN_INFORMATION => scan_information(run, output),
        // The host's traceroute tags, when it has them, replace this.
        plugin::TRACEROUTE if device.route.is_empty() => device.route = traced_route(output),
        plugin::OS_IDENTIFICATION => rated_guess(
            device,
            output,
            "Remote operating system",
            kind::OS,
            plugin_id,
        ),
        plugin::DEVICE_TYPE => rated_guess(
            device,
            output,
            "Remote device type",
            kind::DEVICE_TYPE,
            plugin_id,
        ),
        plugin::SNMP_SYSTEM => snmp_system(device, output),
        plugin::NETBIOS => netbios(device, output),
        plugin::CARD_MANUFACTURER => card_manufacturers(device, output),
        plugin::MAC_ADDRESSES => {
            for mac in output.lines().filter_map(printed_mac) {
                device.add_mac(mac);
            }
        }
        plugin::HTTP_SERVER | plugin::SSH_SERVER => {
            if let (Some(transport), Some(line), true) =
                (transport, banner(plugin_id, output), port != 0)
            {
                let mut service = Service::open(port, transport);
                service.product = Some(line.to_string());
                device.add_service(service);
            }
        }
        _ => {}
    }
}

/// Mark the scanner's own record when the scan covered the scanner: a
/// device at an address plugin 19506 named as the scanner's is where the
/// scan was run from.
pub(super) fn mark_vantage(survey: &mut Survey) {
    let vantage = &survey.run.vantage;
    for device in &mut survey.devices {
        device.is_vantage |= device.addresses.iter().any(|ip| vantage.contains(ip));
    }
}

/// The open port a `<ReportItem>` speaks about. `svc_name` is Nessus's name
/// for the service: found by talking to it, unless it ends in `?`, which
/// marks a guess from the port number. `general` and `unknown` are no name.
fn item_service(port: u16, transport: Transport, svc_name: Option<&str>) -> Service {
    let mut service = Service::open(port, transport);
    let name = svc_name.unwrap_or_default().trim();
    let (name, confidence) = match name.strip_suffix('?') {
        Some(guessed) => (guessed, LOOKUP_CONFIDENCE),
        None => (name, PROBED_CONFIDENCE),
    };
    if !(name.is_empty() || name == "general" || name == "unknown") {
        service.name = Some(name.to_string());
        service.confidence = confidence;
    }
    service
}

/// The children of a `<ReportItem>` that are read, by what they say. All
/// are optional and some repeat; anything else in an item is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Output,
    RiskFactor,
    Synopsis,
    Description,
    Solution,
    SeeAlso,
    Cve,
    Bid,
    Xref,
    Cpe,
    Cvss3Base,
    Cvss3Vector,
    Cvss3Temporal,
    Cvss3TemporalVector,
    Cvss2Base,
    Cvss2Vector,
    Cvss2Temporal,
    Cvss2TemporalVector,
    Vpr,
    ExploitAvailable,
    ExploitEase,
    /// An exploit framework that carries an exploit, by its name.
    Framework(&'static str),
    MetasploitName,
    ExploitedByMalware,
    KnownExploited,
    Unsupported,
    InTheNews,
    HasPatch,
    PluginType,
    PluginVersion,
    PluginPublished,
    PluginModified,
    PatchPublished,
    VulnPublished,
    FirstFound,
    LastFound,
    State,
    CheckName,
    CheckResult,
    CheckActual,
    CheckPolicy,
    CheckInfo,
    CheckSolution,
    CheckSeeAlso,
    CheckReference,
    CheckId,
    CheckAudit,
}

impl Field {
    /// The field an element of this name holds. Compliance checks write
    /// theirs in a namespace of their own (`cm:compliance-result`); the
    /// prefix a file binds it to is its own business, so only the local
    /// name is looked at.
    fn of(name: &str) -> Option<Self> {
        if let Some((_, local)) = name.split_once(':') {
            return Some(match local {
                "compliance-check-name" => Self::CheckName,
                "compliance-result" => Self::CheckResult,
                "compliance-actual-value" => Self::CheckActual,
                "compliance-policy-value" => Self::CheckPolicy,
                "compliance-info" => Self::CheckInfo,
                "compliance-solution" => Self::CheckSolution,
                "compliance-see-also" => Self::CheckSeeAlso,
                "compliance-reference" => Self::CheckReference,
                "compliance-check-id" => Self::CheckId,
                "compliance-audit-file" => Self::CheckAudit,
                _ => return None,
            });
        }
        Some(match name {
            "plugin_output" => Self::Output,
            "risk_factor" => Self::RiskFactor,
            "synopsis" => Self::Synopsis,
            "description" => Self::Description,
            "solution" => Self::Solution,
            "see_also" => Self::SeeAlso,
            "cve" => Self::Cve,
            "bid" => Self::Bid,
            "xref" => Self::Xref,
            "cpe" => Self::Cpe,
            "cvss3_base_score" => Self::Cvss3Base,
            "cvss3_vector" => Self::Cvss3Vector,
            "cvss3_temporal_score" => Self::Cvss3Temporal,
            "cvss3_temporal_vector" => Self::Cvss3TemporalVector,
            "cvss_base_score" => Self::Cvss2Base,
            "cvss_vector" => Self::Cvss2Vector,
            "cvss_temporal_score" => Self::Cvss2Temporal,
            "cvss_temporal_vector" => Self::Cvss2TemporalVector,
            "vpr_score" => Self::Vpr,
            "exploit_available" => Self::ExploitAvailable,
            "exploitability_ease" => Self::ExploitEase,
            "exploit_framework_metasploit" => Self::Framework("Metasploit"),
            "exploit_framework_canvas" => Self::Framework("CANVAS"),
            "exploit_framework_core" => Self::Framework("Core Impact"),
            "exploit_framework_d2_elliot" => Self::Framework("D2 Elliot"),
            "exploit_framework_exploithub" => Self::Framework("ExploitHub"),
            "metasploit_name" => Self::MetasploitName,
            "exploited_by_malware" => Self::ExploitedByMalware,
            "cisa-known-exploited" => Self::KnownExploited,
            "unsupported_by_vendor" => Self::Unsupported,
            "in_the_news" => Self::InTheNews,
            "has_patch" => Self::HasPatch,
            "plugin_type" => Self::PluginType,
            "plugin_version" | "script_version" => Self::PluginVersion,
            "plugin_publication_date" => Self::PluginPublished,
            "plugin_modification_date" => Self::PluginModified,
            "patch_publication_date" => Self::PatchPublished,
            "vuln_publication_date" => Self::VulnPublished,
            "first_found" => Self::FirstFound,
            "last_found" => Self::LastFound,
            "vulnerability_state" => Self::State,
            _ => return None,
        })
    }
}

/// `true`, as Nessus writes its flags.
fn flag(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "yes" | "1"
    )
}

/// Add each line of `value` to a list that holds every entry once.
fn add_lines(list: &mut Vec<String>, value: &str) {
    for line in value.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !list.iter().any(|known| known == line) {
            list.push(line.to_string());
        }
    }
}

/// What a plugin printed, without the empty lines Nessus puts around it,
/// cut at [`OUTPUT_CAP`]: the text, and how long it was in full. `bytes` is
/// that length where `output` is already only the start of it.
pub(super) fn printed(output: &str, bytes: usize) -> (Option<String>, usize) {
    let text = output.trim_start_matches(['\n', '\r']);
    // The end of a text that was cut is not its end.
    let (text, full) = if bytes > output.len() {
        (text, bytes)
    } else {
        let whole = text.trim_end();
        (whole, whole.len())
    };
    if text.trim().is_empty() {
        return (None, 0);
    }
    (Some(clip(text, OUTPUT_CAP).to_string()), full)
}

/// The `<ReportItem>` being read: the plugin as this item describes it,
/// and what it found on this host.
struct ItemDraft {
    plugin: Plugin,
    finding: Finding,
    transport: Option<Transport>,
    /// The `<description>`. A compliance check's is written out per host
    /// (it quotes the value found), so where it goes is decided once the
    /// item is complete.
    description: Option<String>,
    /// The output in full, for the plugins [`apply_plugin`] reads.
    applied: Option<String>,
}

impl ItemDraft {
    /// One child element's text.
    fn apply(&mut self, field: Field, text: &Capped) {
        let value = text.text().trim();
        if value.is_empty() {
            return;
        }
        let some = || Some(value.to_string());
        // Nessus writes `n/a` where a plugin has nothing to suggest.
        let said = || (!value.eq_ignore_ascii_case("n/a")).then(|| value.to_string());
        let plugin = &mut self.plugin;
        let finding = &mut self.finding;
        match field {
            Field::Output => {
                if reads_plugin(plugin.plugin_id) {
                    self.applied = Some(text.text().to_string());
                }
                (finding.output, finding.output_bytes) = printed(text.text(), text.bytes());
            }
            Field::RiskFactor => plugin.risk_factor = some(),
            Field::Synopsis => plugin.synopsis = some(),
            Field::Description => self.description = some(),
            Field::Solution | Field::CheckSolution => plugin.solution = said(),
            Field::SeeAlso | Field::CheckSeeAlso => add_lines(&mut plugin.see_also, value),
            Field::Cve => add_lines(&mut plugin.cves, value),
            Field::Bid => add_lines(&mut plugin.bids, value),
            Field::Xref => add_lines(&mut plugin.xrefs, value),
            Field::Cpe => add_lines(&mut plugin.cpes, value),
            Field::Cvss3Base => plugin.cvss3_base_score = some(),
            Field::Cvss3Vector => plugin.cvss3_vector = some(),
            Field::Cvss3Temporal => plugin.cvss3_temporal_score = some(),
            Field::Cvss3TemporalVector => plugin.cvss3_temporal_vector = some(),
            Field::Cvss2Base => plugin.cvss_base_score = some(),
            Field::Cvss2Vector => plugin.cvss_vector = some(),
            Field::Cvss2Temporal => plugin.cvss_temporal_score = some(),
            Field::Cvss2TemporalVector => plugin.cvss_temporal_vector = some(),
            Field::Vpr => plugin.vpr_score = some(),
            Field::ExploitAvailable => plugin.exploit_available = Some(flag(value)),
            Field::ExploitEase => plugin.exploitability_ease = some(),
            Field::Framework(name) => {
                if flag(value) {
                    add_lines(&mut plugin.exploit_frameworks, name);
                }
            }
            Field::MetasploitName => plugin.metasploit_name = some(),
            Field::ExploitedByMalware => plugin.exploited_by_malware = flag(value),
            Field::KnownExploited => plugin.known_exploited = some(),
            Field::Unsupported => plugin.unsupported_by_vendor = flag(value),
            Field::InTheNews => plugin.in_the_news = flag(value),
            Field::HasPatch => plugin.has_patch = Some(flag(value)),
            Field::PluginType => plugin.plugin_type = some(),
            Field::PluginVersion => plugin.plugin_version = some(),
            Field::PluginPublished => plugin.plugin_publication_date = some(),
            Field::PluginModified => plugin.plugin_modification_date = some(),
            Field::PatchPublished => plugin.patch_publication_date = some(),
            Field::VulnPublished => plugin.vuln_publication_date = some(),
            Field::FirstFound => finding.first_found = some(),
            Field::LastFound => finding.last_found = some(),
            Field::State => finding.state = some(),
            Field::CheckName => {
                plugin.kind = FindingKind::Compliance;
                plugin.name = value.to_string();
            }
            Field::CheckResult => {
                plugin.kind = FindingKind::Compliance;
                finding.result = Some(value.to_ascii_uppercase());
            }
            Field::CheckActual => finding.actual_value = Some(clip(value, OUTPUT_CAP).to_string()),
            Field::CheckPolicy => plugin.policy_value = some(),
            Field::CheckInfo => plugin.description = some(),
            // `800-53|AC-3,CSF|PR.AC-4`: one reference between commas.
            Field::CheckReference => {
                for reference in value.split(',') {
                    add_lines(&mut plugin.xrefs, reference);
                }
            }
            Field::CheckId => plugin.check_id = some(),
            Field::CheckAudit => plugin.audit_file = some(),
        }
    }

    /// Settle what only the whole item can: where the description belongs.
    fn complete(&mut self) {
        let Some(description) = self.description.take() else {
            return;
        };
        if self.plugin.kind == FindingKind::Compliance {
            // Written out for this host, with the value found: it is what
            // the check printed here, not what the check is.
            if self.finding.output.is_none() {
                (self.finding.output, self.finding.output_bytes) =
                    printed(&description, description.len());
            }
        } else {
            self.plugin.description = Some(description);
        }
    }
}

/// The host being read, between `<ReportHost>` and `</ReportHost>`. Tags
/// arrive in no particular order, so what depends on two of them waits here
/// until the host is complete.
struct HostDraft {
    device: Device,
    /// The host's number among the file's host records, which its findings
    /// are handed to the sink under.
    record: usize,
    /// `ReportHost name`: what the scanner was told to scan.
    name: String,
    /// The `host-ip` tag: the address that name resolved to.
    host_ip: Option<IpAddr>,
    /// `operating-system`, a line per system the fingerprint fits, and
    /// `operating-system-conf`.
    os: Vec<String>,
    os_level: Option<i32>,
    started: Option<f64>,
    finished: Option<f64>,
    /// The `traceroute-hop-N` tags that hold an address.
    hops: Vec<Hop>,
    item: Option<ItemDraft>,
}

impl HostDraft {
    fn named(name: String, record: usize) -> Self {
        Self {
            device: Device::default(),
            record,
            name,
            host_ip: None,
            os: Vec::new(),
            os_level: None,
            started: None,
            finished: None,
            hops: Vec::new(),
            item: None,
        }
    }
}

/// The element whose text is being collected.
#[derive(PartialEq, Eq)]
enum Collecting {
    /// A `<tag>` of the host properties, by its name.
    Tag(String),
    /// A child of the `<ReportItem>` being read.
    Field(Field),
}

/// What a host is filed under: its address, or the name it was scanned by
/// (lower-cased) when the report gives it no address.
#[derive(PartialEq, Eq, Hash)]
enum HostKey {
    Address(IpAddr),
    Name(String),
}

struct State<'s> {
    survey: Survey,
    /// Where each host sits in `survey.devices`. Nessus writes a host once,
    /// but a report stitched together from several scans repeats it, and
    /// the records must come out as one device.
    index: HashMap<HostKey, usize>,
    host: Option<HostDraft>,
    hosts_seen: usize,
    /// The text of the element being read, up to its cap.
    text: Option<(Collecting, Capped)>,
    /// The plugins the file has described so far, by number.
    plugins: PluginIndex,
    sink: &'s mut dyn FindingSink,
}

/// Epoch seconds as the `*_TIMESTAMP` tags carry them.
fn timestamp(value: &str) -> Option<f64> {
    value.parse::<f64>().ok().filter(|t| *t > 0.0)
}

/// `traceroute-hop-N` is the hop N + 1 steps from the scanner; `?` stands
/// for one that did not answer, and it is left out of the route.
fn hop_tag(draft: &mut HostDraft, index: &str, value: &str) {
    let ttl = index.parse::<u8>().ok().and_then(|n| n.checked_add(1));
    if let (Some(ttl), Some(address)) = (ttl, parse_ip(value)) {
        draft.hops.push(Hop {
            ttl,
            address: Some(address),
            name: None,
            rtt_ms: None,
        });
    }
}

/// One `<tag>` of the host properties.
fn apply_tag(draft: &mut HostDraft, name: &str, value: &str) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    let device = &mut draft.device;
    match name {
        "host-ip" => draft.host_ip = parse_ip(value),
        // The name the target resolved to, then what its address resolves
        // back to, then the names the machine gave for itself.
        "host-fqdn" => claim(device, kind::HOSTNAME, value, 0.7, None),
        "host-rdns" => claim(device, kind::HOSTNAME, value, 0.6, None),
        "netbios-name" => claim(device, kind::HOSTNAME, value, 0.85, None),
        "hostname" => claim(device, kind::HOSTNAME, value, 0.8, None),
        // One per interface Nessus learned of, a line each.
        "mac-address" => {
            for mac in value.split_whitespace().filter_map(printed_mac) {
                device.add_mac(mac);
            }
        }
        // Every system the fingerprint fits, a line each, best first.
        "operating-system" => {
            draft.os = value.lines().filter_map(non_empty).collect();
        }
        "operating-system-conf" => draft.os_level = value.parse().ok(),
        "system-type" if !is_placeholder(value) => {
            claim(device, kind::DEVICE_TYPE, value, 0.7, None);
        }
        // What the machine and its management tools call it, read with the
        // credentials the scan was given.
        "bios-uuid" => claim(device, kind::BIOS_UUID, value, 0.9, None),
        "host-uuid" => claim(device, kind::HOST_UUID, value, 0.9, None),
        "mcafee-epo-guid" => claim(device, kind::EPO_GUID, value, 0.9, None),
        // The scanner's word on its own scan: whether it logged in to the
        // device, and over what.
        "Credentialed_Scan" => {
            let logged_in = if flag(value) { "true" } else { "false" };
            claim(device, kind::CREDENTIALED_SCAN, logged_in, 1.0, None);
        }
        "local-checks-proto" => claim(device, kind::LOCAL_CHECKS, value, 1.0, None),
        // The epoch tags are exact. The printed dates are the scanner's
        // local time with no zone, and only fill in for a missing one.
        "HOST_START_TIMESTAMP" => draft.started = timestamp(value).or(draft.started),
        "HOST_END_TIMESTAMP" => draft.finished = timestamp(value).or(draft.finished),
        "HOST_START" if draft.started.is_none() => draft.started = parse_asctime(value),
        "HOST_END" if draft.finished.is_none() => draft.finished = parse_asctime(value),
        _ => {
            if let Some(index) = name.strip_prefix("traceroute-hop-") {
                hop_tag(draft, index, value);
            } else if name == "cpe" || name.starts_with("cpe-") {
                // Hardware and operating system only: an application's CPE
                // describes a finding, not the device.
                let cpe = value.split_whitespace().next().unwrap_or_default();
                if cpe.starts_with("cpe:/h") || cpe.starts_with("cpe:/o") {
                    claim(device, kind::CPE, cpe, 0.6, None);
                }
            }
        }
    }
}

/// A `<ReportItem>` start tag. A plugin that reports on a port found it
/// open, whatever it went on to say about it and however severe.
fn on_item(draft: &mut HostDraft, start: &BytesStart<'_>) {
    let port = attr_number::<u16>(start, "port").unwrap_or(0);
    let protocol = attr(start, "protocol").and_then(|p| non_empty(&p.to_ascii_lowercase()));
    let transport = protocol.as_deref().and_then(Transport::parse);
    let svc_name = attr(start, "svc_name").and_then(|name| non_empty(&name));
    if let (Some(transport), true) = (transport, port != 0) {
        draft
            .device
            .add_service(item_service(port, transport, svc_name.as_deref()));
    }
    let plugin_id = attr_number(start, "pluginID").unwrap_or(0);
    draft.item = Some(ItemDraft {
        plugin: Plugin {
            plugin_id,
            name: attr(start, "pluginName")
                .and_then(|name| non_empty(&name))
                .unwrap_or_else(|| format!("Plugin {plugin_id}")),
            family: attr(start, "pluginFamily").and_then(|family| non_empty(&family)),
            ..Plugin::default()
        },
        finding: Finding {
            port,
            protocol,
            service: svc_name,
            severity: attr_number::<u8>(start, "severity")
                .unwrap_or(severity::INFO)
                .min(severity::CRITICAL),
            ..Finding::default()
        },
        transport,
        description: None,
        applied: None,
    });
}

fn on_start(state: &mut State<'_>, start: &BytesStart<'_>) {
    // Neither a tag nor a child of an item holds elements. A start tag
    // while one is being collected means its end was lost: drop the text
    // rather than let it swallow the rest of the report.
    state.text = None;
    let name = start.name();
    let name = name.as_ref();
    match name {
        "Report" if state.survey.run.name.is_none() => {
            state.survey.run.name = attr(start, "name").and_then(|name| non_empty(&name));
        }
        "ReportHost" => {
            finish_host(state);
            let record = state.survey.records.len();
            state.survey.records.push(None);
            let name = attr(start, "name").unwrap_or_default();
            state.host = Some(HostDraft::named(name, record));
        }
        "ReportItem" => {
            if let Some(draft) = state.host.as_mut() {
                on_item(draft, start);
            }
        }
        "tag" if state.host.as_ref().is_some_and(|h| h.item.is_none()) => {
            if let Some(name) = attr(start, "name") {
                state.text = Some((Collecting::Tag(name), Capped::new(TEXT_CAP)));
            }
        }
        _ => {
            let item = state.host.as_ref().and_then(|h| h.item.as_ref());
            if let (Some(item), Some(field)) = (item, Field::of(name)) {
                // An output is kept short. The few plugins that describe
                // the device are read whole, short of an element that
                // never ends.
                let text = if field != Field::Output {
                    Capped::new(TEXT_CAP)
                } else if reads_plugin(item.plugin.plugin_id) {
                    Capped::printed(TEXT_CAP)
                } else {
                    Capped::printed(OUTPUT_CAP)
                };
                state.text = Some((Collecting::Field(field), text));
            }
        }
    }
}

/// The end of an element whose text was collected: use it.
fn on_text_end(state: &mut State<'_>, name: &str) {
    let Some((collecting, text)) = state.text.take() else {
        return;
    };
    let Some(draft) = state.host.as_mut() else {
        return;
    };
    match collecting {
        Collecting::Tag(tag) if name == "tag" => apply_tag(draft, &tag, text.text()),
        Collecting::Field(field) if Field::of(name) == Some(field) => {
            if let Some(item) = draft.item.as_mut() {
                item.apply(field, &text);
            }
        }
        // The end of some other element: the one being collected lost its
        // own, and half a value is no fact.
        _ => {}
    }
}

/// The end of a `<ReportItem>`: the item is complete, so what it says of
/// the device is read and the finding is handed on.
fn finish_item(state: &mut State<'_>) -> Result<(), CoreError> {
    let Some(draft) = state.host.as_mut() else {
        return Ok(());
    };
    let Some(mut item) = draft.item.take() else {
        return Ok(());
    };
    if let Some(output) = item.applied.take() {
        apply_plugin(
            &mut draft.device,
            &mut state.survey.run,
            item.plugin.plugin_id,
            item.finding.port,
            item.transport,
            &output,
        );
    }
    item.complete();
    item.finding.plugin = state.plugins.number(&item.plugin, state.sink)?;
    state.sink.finding(draft.record, &item.finding)
}

/// Returns whether the element that ended is the document's root.
fn on_end(state: &mut State<'_>, name: &str) -> Result<bool, CoreError> {
    on_text_end(state, name);
    match name {
        "ReportItem" => finish_item(state)?,
        "ReportHost" => finish_host(state),
        ROOT => return Ok(true),
        _ => {}
    }
    Ok(false)
}

fn finish_host(state: &mut State<'_>) {
    let Some(draft) = state.host.take() else {
        return;
    };
    state.hosts_seen += 1;
    let mut device = draft.device;
    // `name` is what the scanner was pointed at, an address or a name;
    // `host-ip` is the address it reached.
    let scanned = target(&draft.name);
    let address = match (draft.host_ip, &scanned) {
        (Some(ip), _) if is_device_address(ip) => Some(ip),
        (None, Target::Address(ip)) => Some(*ip),
        // A scan of the scanner's own loopback describes nothing on the
        // network.
        (Some(_), _) | (None, Target::Local) => {
            state.survey.skipped.empty += 1;
            return;
        }
        (None, _) => None,
    };
    device.addresses.extend(address);
    let mut key = address.map(HostKey::Address);
    if let Target::Name(name) = scanned {
        key = key.or_else(|| Some(HostKey::Name(name.to_lowercase())));
        device.claim(Claim::new(kind::HOSTNAME, name, TARGET_NAME_CONFIDENCE));
    }
    if !device.is_identifiable() {
        state.survey.skipped.empty += 1;
        return;
    }
    let candidates: Vec<&String> = draft.os.iter().filter(|os| !is_placeholder(os)).collect();
    if let Some(os) = candidates.first() {
        let confidence = guess_confidence(draft.os_level);
        device.claim(Claim::new(kind::OS, os.as_str(), confidence));
    }
    // Each system the fingerprint fits is a guess, rated as Nessus rated
    // the identification; unrated, there is nothing to say of them beyond
    // the one taken above.
    if let Some(level) = draft.os_level {
        for os in candidates {
            let rated = (f64::from(level) / 100.0).clamp(0.0, 1.0);
            device.claim(Claim::new(kind::OS_GUESS, os.as_str(), rated));
        }
    }
    device.seen = match (draft.started, draft.finished) {
        (Some(from), Some(to)) => Some((from.min(to), from.max(to))),
        (Some(at), None) | (None, Some(at)) => Some((at, at)),
        (None, None) => None,
    };
    // The tags are the route as Nessus settled on it; the traceroute
    // plugin's text only stands in when there are none.
    let mut hops = draft.hops;
    if !hops.is_empty() {
        hops.sort_by_key(|hop| hop.ttl);
        hops.dedup_by_key(|hop| hop.ttl);
        device.route = hops;
    }
    // A host known only by a MAC address or by names it gave for itself has
    // no key, and is never taken for another.
    let known = key.as_ref().and_then(|key| state.index.get(key).copied());
    let at = if let Some(index) = known {
        state.survey.devices[index].absorb(device);
        index
    } else {
        if let Some(key) = key {
            state.index.insert(key, state.survey.devices.len());
        }
        state.survey.devices.push(device);
        state.survey.devices.len() - 1
    };
    state.survey.records[draft.record] = Some(at);
}

/// The key a report and its CSV export share: the scan's name, the
/// earliest start date the scan printed for itself (plugin 19506, which
/// both carry word for word) and for how many hosts it printed one. An
/// export of some of the hosts, or one without that plugin, has no such key
/// or another one, and is then a file of its own.
pub(super) fn alias(run: &Run) -> Option<String> {
    let name = run.name.as_deref()?;
    let start = run.stated_start?;
    Some(format!("nessus-scan|{name}|{start}|{}", run.stated_hosts))
}

fn finish(state: State<'_>, complete: bool) -> Survey {
    let mut state = state;
    // A file that was cut short has no closing tags; keep what it held. The
    // item it was cut in is half an item, and is not a finding.
    finish_host(&mut state);
    let mut survey = state.survey;
    if !complete {
        survey.notes.push(
            "The file ends before the report does (it was cut short); the hosts read so far \
             are kept."
                .to_string(),
        );
    }
    // The report does not time the scan as a whole: it ran from the first
    // host's start to the last host's end.
    let span = survey
        .devices
        .iter()
        .filter_map(|device| device.seen)
        .reduce(|(from, to), (start, end)| (from.min(start), to.max(end)));
    if let Some((started, finished)) = span {
        survey.run.started = Some(started);
        survey.run.finished = Some(finished);
        // A scan's own time bounds every device it does not time itself.
        for device in &mut survey.devices {
            device.seen = device.seen.or(span);
        }
        if let Some(name) = survey.run.name.as_deref() {
            let tool = survey.format.tool();
            survey.run.key = Some(format!("{tool}|{name}|{started}"));
        }
    }
    survey.run.alias = alias(&survey.run);
    mark_vantage(&mut survey);
    survey
}

/// Read a `.nessus` report. The devices come back as the survey; the
/// findings go to `sink` one at a time as they are read.
pub fn read<R: Read>(
    source: R,
    progress: &AtomicU64,
    sink: &mut dyn FindingSink,
) -> Result<Survey, CoreError> {
    let mut reader = xml::reader(source);
    let mut buf = Vec::new();
    let mut state = State {
        survey: Survey::new(Format::Nessus),
        index: HashMap::new(),
        host: None,
        hosts_seen: 0,
        text: None,
        plugins: PluginIndex::default(),
        sink,
    };
    let mut saw_root = false;
    let mut complete = false;
    loop {
        buf.clear();
        let event = match reader.read_event_into(&mut buf) {
            Ok(event) => event,
            // Cut off in the middle of a tag: a report that was not copied
            // whole. Anything else that is malformed before a single host
            // was read is not a Nessus report.
            Err(error) if saw_root && state.hosts_seen + usize::from(state.host.is_some()) > 0 => {
                state.survey.notes.push(format!(
                    "Reading stopped at byte {}: {error}",
                    reader.error_position()
                ));
                break;
            }
            Err(error) => {
                return Err(xml::parse_error(
                    "not readable as a Nessus report",
                    &error,
                    reader.error_position(),
                ))
            }
        };
        progress.store(reader.buffer_position(), Ordering::Relaxed);
        match event {
            Event::Start(start) => {
                saw_root |= start.name().as_ref() == ROOT;
                on_start(&mut state, &start);
            }
            Event::End(end) => complete |= on_end(&mut state, end.name().as_ref())?,
            Event::Eof => break,
            // Text, CDATA and entity references, kept only while an element
            // that is wanted is open, and only up to its cap.
            other => {
                if let Some((_, text)) = state.text.as_mut() {
                    xml::with_text(&other, |piece| text.push(piece));
                }
            }
        }
    }
    if !saw_root {
        return Err(CoreError::Parse(format!(
            "not readable as a Nessus report: no <{ROOT}> element"
        )));
    }
    Ok(finish(state, complete))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::findings::NoFindings;

    /// Read for the devices alone.
    fn read_plain<R: Read>(source: R, progress: &AtomicU64) -> Result<Survey, CoreError> {
        read(source, progress, &mut NoFindings)
    }

    fn parse(xml: &str) -> Survey {
        read_plain(xml.as_bytes(), &AtomicU64::new(0)).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The values claimed for one kind, in the order they were read.
    fn claimed<'a>(device: &'a Device, what: &str) -> Vec<&'a str> {
        device
            .claims
            .iter()
            .filter(|c| c.kind == what)
            .map(|c| c.value.as_str())
            .collect()
    }

    /// The confidence of one claim, which must have been made exactly once.
    fn confidence(device: &Device, what: &str, value: &str, via: Option<&str>) -> f64 {
        let found: Vec<f64> = device
            .claims
            .iter()
            .filter(|c| c.kind == what && c.value == value && c.via.as_deref() == via)
            .map(|c| c.confidence)
            .collect();
        assert_eq!(found.len(), 1, "{what} {value} via {via:?}: {found:?}");
        found[0]
    }

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    /// A controller scanned by address, with every host tag and most of the
    /// plugins that describe a device.
    const PLC: &str = r#"<ReportHost name="192.168.10.1"><HostProperties>
<tag name="HOST_END_TIMESTAMP">1793613900</tag>
<tag name="HOST_END">Mon Nov  2 10:05:00 2026</tag>
<tag name="operating-system">Siemens SIMATIC S7-300</tag>
<tag name="operating-system-conf">70</tag>
<tag name="system-type">embedded</tag>
<tag name="mac-address">00:1B:1B:44:55:66</tag>
<tag name="host-ip">192.168.10.1</tag>
<tag name="host-fqdn">plc-line1.plant.example</tag>
<tag name="host-rdns">plc-line1.plant.example</tag>
<tag name="traceroute-hop-0">192.168.10.1</tag>
<tag name="cpe-0">cpe:/h:siemens:simatic_s7-300</tag>
<tag name="cpe-1">cpe:/a:example:httpd:1.2</tag>
<tag name="HOST_START_TIMESTAMP">1793613600</tag>
<tag name="HOST_START">Mon Nov  2 10:00:00 2026</tag>
</HostProperties>
<ReportItem port="102" svc_name="iso-tsap" protocol="tcp" severity="0" pluginID="11219" pluginName="Nessus SYN scanner" pluginFamily="Port scanners">
<description>This plugin is a SYN port scanner.</description><plugin_output>Port 102/tcp was found to be open</plugin_output></ReportItem>
<ReportItem port="502" svc_name="mbap?" protocol="tcp" severity="0" pluginID="11219" pluginName="Nessus SYN scanner" pluginFamily="Port scanners">
<plugin_output>Port 502/tcp was found to be open</plugin_output></ReportItem>
<ReportItem port="80" svc_name="www" protocol="tcp" severity="3" pluginID="99001" pluginName="Example httpd Default Credentials" pluginFamily="Web Servers">
<cve>CVE-0000-0001</cve><risk_factor>High</risk_factor>
<description>The web server accepts a default password.</description>
<solution>Change it.</solution>
<plugin_output>
sysName : not-this-device
Remote operating system : Not This System
00:AA:BB:CC:DD:EE : Not A Vendor
</plugin_output></ReportItem>
<ReportItem port="80" svc_name="www" protocol="tcp" severity="0" pluginID="10107" pluginName="HTTP Server Type and Version" pluginFamily="Web Servers">
<plugin_output>The remote web server type is :

ExampleHTTPd/1.2</plugin_output></ReportItem>
<ReportItem port="161" svc_name="snmp" protocol="udp" severity="0" pluginID="10800" pluginName="SNMP Query System Information Disclosure" pluginFamily="SNMP">
<plugin_output>System information :
 sysDescr     : Example Controls &amp; Co, PLC-300: FW &#86;3.2
 sysObjectID  : 1.3.6.1.4.1.99999.1.2
 sysUptime    : 0d 1h 2m 3s
 sysContact   : ops@plant.example
 sysName      : plc-line1
 sysLocation  : <![CDATA[Hall 3 <north> & annex]]>
 sysServices  : 72
</plugin_output></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information" pluginFamily="Settings">
<plugin_output>Information about this scan :

Nessus version : 10.6.1
Scan name : Plant floor
Scanner IP : 192.168.10.200
Port scanner(s) : nessus_syn_scanner
Scan Start Date : 2026/11/2 10:00 CET
Scan duration : 300 sec
</plugin_output></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="35716" pluginName="Ethernet Card Manufacturer Detection" pluginFamily="Misc.">
<plugin_output>
The following card manufacturers were identified :

00:1B:1B:44:55:66 : Siemens AG
</plugin_output></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="86420" pluginName="Ethernet MAC Addresses" pluginFamily="General">
<plugin_output>The following is a consolidated list of detected MAC addresses:
  - 00:1B:1B:44:55:66
  - 00:1B:1B:44:55:67
</plugin_output></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="54615" pluginName="Device Type" pluginFamily="General">
<plugin_output>Remote device type : embedded
Confidence level : 70
</plugin_output></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="11936" pluginName="OS Identification" pluginFamily="General">
<plugin_output>
Remote operating system : Siemens SIMATIC S7-300
Confidence level : 95
Method : SNMP

The remote host is running Siemens SIMATIC S7-300</plugin_output></ReportItem>
</ReportHost>
"#;

    /// A workstation scanned by name, timed only by the printed dates, with
    /// two interfaces and no traceroute tags.
    const WORKSTATION: &str = r#"<ReportHost name="eng-ws01.plant.example"><HostProperties>
<tag name="HOST_END">Mon Nov  2 10:04:00 2026</tag>
<tag name="operating-system">Microsoft Windows 10 Enterprise
Microsoft Windows Server 2019</tag>
<tag name="system-type">general-purpose</tag>
<tag name="mac-address">00:0C:29:AA:BB:CC
00:0C:29:AA:BB:CD</tag>
<tag name="host-ip">192.168.10.20</tag>
<tag name="host-rdns">192.168.10.20</tag>
<tag name="netbios-name">ENG-WS01</tag>
<tag name="hostname">eng-ws01</tag>
<tag name="cpe-0">cpe:/o:microsoft:windows_10</tag>
<tag name="HOST_START">Mon Nov  2 10:01:00 2026</tag>
</HostProperties>
<ReportItem port="137" svc_name="netbios-ns" protocol="udp" severity="0" pluginID="10150" pluginName="Windows NetBIOS / SMB Remote Host Information Disclosure" pluginFamily="Windows">
<plugin_output>The following 3 NetBIOS names have been gathered :

 ENG-WS01         = Computer name
 PLANT            = Workgroup / Domain name
 ENG-WS01         = File Server Service

The remote host has the following MAC address on its adapter :

   00:0c:29:aa:bb:ce
</plugin_output></ReportItem>
<ReportItem port="22" svc_name="ssh" protocol="tcp" severity="0" pluginID="10267" pluginName="SSH Server Type and Version Information" pluginFamily="Service detection">
<plugin_output>
SSH version : SSH-2.0-ExampleSSH_1.0
SSH supported authentication : publickey,password
</plugin_output></ReportItem>
<ReportItem port="0" svc_name="general" protocol="udp" severity="0" pluginID="10287" pluginName="Traceroute Information" pluginFamily="General">
<plugin_output>For your information, here is the traceroute from 192.168.10.200 to 192.168.10.20 :
192.168.10.200
192.168.10.254
?
192.168.10.20

Hop Count: 3
</plugin_output></ReportItem>
</ReportHost>
"#;

    /// A server known by name only, behind a hop that did not answer.
    const HISTORIAN: &str = r#"<ReportHost name="hist01.plant.example"><HostProperties>
<tag name="traceroute-hop-2">10.20.0.5</tag>
<tag name="traceroute-hop-1">?</tag>
<tag name="traceroute-hop-0">192.168.10.254</tag>
<tag name="HOST_START_TIMESTAMP">1793613700</tag>
<tag name="HOST_END_TIMESTAMP">1793613800</tag>
</HostProperties>
<ReportItem port="1433" svc_name="mssql" protocol="tcp" severity="2" pluginID="99002" pluginName="Example Database Unsupported Version" pluginFamily="Databases">
<description>The database is no longer supported.</description></ReportItem>
<ReportItem port="0" svc_name="general" protocol="icmp" severity="0" pluginID="10114" pluginName="ICMP Timestamp Request Remote Date Disclosure" pluginFamily="General">
<plugin_output>The difference between the local and remote clocks is 1 second.</plugin_output></ReportItem>
<ReportItem port="0" svc_name="general" protocol="udp" severity="0" pluginID="10287" pluginName="Traceroute Information" pluginFamily="General">
<plugin_output>For your information, here is the traceroute from 192.168.10.200 to 10.20.0.5 :
192.168.10.200
192.168.10.253
10.20.0.5

Hop Count: 2
</plugin_output></ReportItem>
</ReportHost>
"#;

    fn report(hosts: &[&str]) -> String {
        format!(
            r#"<?xml version="1.0" ?>
<NessusClientData_v2>
<Policy><policyName>Basic Network Scan</policyName>
<Preferences><ServerPreferences><preference><name>TARGET</name><value>192.168.10.0/24</value></preference></ServerPreferences></Preferences>
</Policy>
<Report name="Plant floor" xmlns:cm="http://www.nessus.org/cm">
{}</Report>
</NessusClientData_v2>
"#,
            hosts.concat()
        )
    }

    fn full_report() -> String {
        report(&[PLC, WORKSTATION, HISTORIAN])
    }

    #[test]
    fn reads_the_tags_of_a_host() {
        let survey = parse(&full_report());
        assert_eq!(survey.format, Format::Nessus);
        assert_eq!(survey.devices.len(), 3);
        assert_eq!(survey.skipped.total(), 0);
        assert!(survey.notes.is_empty(), "{:?}", survey.notes);

        let plc = &survey.devices[0];
        assert_eq!(plc.addresses, vec![ip("192.168.10.1")]);
        assert_eq!(plc.seen, Some((1_793_613_600.0, 1_793_613_900.0)));
        assert_eq!(plc.macs[0], [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]);
        // The address the host was scanned by is not also a name for it.
        assert_eq!(
            claimed(plc, kind::HOSTNAME),
            vec!["plc-line1.plant.example", "plc-line1"]
        );
        // Said by two tags: the more trusted one counts.
        let name = confidence(plc, kind::HOSTNAME, "plc-line1.plant.example", None);
        assert!(close(name, 0.7), "{name}");
        let os = confidence(plc, kind::OS, "Siemens SIMATIC S7-300", None);
        assert!(close(os, 0.56), "{os}");
        let device_type = confidence(plc, kind::DEVICE_TYPE, "embedded", None);
        assert!(close(device_type, 0.7), "{device_type}");
        // The application CPE describes a finding, not the device.
        assert_eq!(
            claimed(plc, kind::CPE),
            vec!["cpe:/h:siemens:simatic_s7-300"]
        );
        assert_eq!(plc.route.len(), 1);
        assert_eq!(plc.route[0].ttl, 1);
        assert_eq!(plc.route[0].address, Some(ip("192.168.10.1")));
    }

    #[test]
    fn reads_the_plugins_that_describe_a_device() {
        let survey = parse(&full_report());
        let plc = &survey.devices[0];
        // The tag, then the list of plugin 86420; 35716 repeats the first.
        assert_eq!(
            plc.macs,
            vec![
                [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66],
                [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x67],
            ]
        );
        let vendor = confidence(plc, kind::VENDOR, "Siemens AG", Some("35716"));
        assert!(close(vendor, 0.7), "{vendor}");
        let os = confidence(plc, kind::OS, "Siemens SIMATIC S7-300", Some("11936"));
        assert!(close(os, 0.76), "{os}");
        let device_type = confidence(plc, kind::DEVICE_TYPE, "embedded", Some("54615"));
        assert!(close(device_type, 0.56), "{device_type}");
        let name = confidence(plc, kind::HOSTNAME, "plc-line1", Some("10800"));
        assert!(close(name, 0.9), "{name}");
        assert_eq!(
            claimed(plc, kind::SYS_OBJECT_ID),
            vec!["1.3.6.1.4.1.99999.1.2"]
        );
        assert_eq!(claimed(plc, kind::CONTACT), vec!["ops@plant.example"]);
        let contact = confidence(plc, kind::CONTACT, "ops@plant.example", Some("10800"));
        assert!(close(contact, 0.8), "{contact}");
    }

    #[test]
    fn entity_references_and_cdata_in_plugin_output_are_resolved() {
        let survey = parse(&full_report());
        let plc = &survey.devices[0];
        assert_eq!(
            claimed(plc, kind::DESCRIPTION),
            vec!["Example Controls & Co, PLC-300: FW V3.2"]
        );
        assert_eq!(claimed(plc, kind::LOCATION), vec!["Hall 3 <north> & annex"]);
    }

    #[test]
    fn every_item_on_a_port_is_an_open_port() {
        let survey = parse(&full_report());
        let ports: Vec<(u16, &str, Option<&str>, f64)> = survey.devices[0]
            .services
            .iter()
            .map(|s| (s.port, s.transport.name(), s.name.as_deref(), s.confidence))
            .collect();
        assert_eq!(
            ports,
            vec![
                (102, "tcp", Some("iso-tsap"), PROBED_CONFIDENCE),
                // A trailing `?` marks a name guessed from the port number.
                (502, "tcp", Some("mbap"), LOOKUP_CONFIDENCE),
                (80, "tcp", Some("www"), PROBED_CONFIDENCE),
                (161, "udp", Some("snmp"), PROBED_CONFIDENCE),
            ]
        );
        let web = &survey.devices[0].services[2];
        assert_eq!(web.product.as_deref(), Some("ExampleHTTPd/1.2"));
        let ssh = &survey.devices[1].services[1];
        assert_eq!((ssh.port, ssh.name.as_deref()), (22, Some("ssh")));
        assert_eq!(ssh.product.as_deref(), Some("SSH-2.0-ExampleSSH_1.0"));
    }

    #[test]
    fn a_finding_contributes_only_its_port() {
        let survey = parse(&full_report());
        // The high-severity item on 80/tcp carries text that would be read
        // as device facts if it came from a plugin that describes devices.
        let plc = &survey.devices[0];
        assert!(plc.services.iter().any(|s| s.port == 80));
        assert!(!claimed(plc, kind::HOSTNAME).contains(&"not-this-device"));
        assert!(!claimed(plc, kind::OS).contains(&"Not This System"));
        assert_eq!(claimed(plc, kind::VENDOR), vec!["Siemens AG"]);
        assert!(!plc.macs.contains(&[0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]));
        // The medium-severity item is all the historian has on a port.
        let historian = &survey.devices[2];
        let ports: Vec<(u16, Option<&str>)> = historian
            .services
            .iter()
            .map(|s| (s.port, s.name.as_deref()))
            .collect();
        assert_eq!(ports, vec![(1433, Some("mssql"))]);
        assert_eq!(historian.claims.len(), 1, "{:?}", historian.claims);
    }

    #[test]
    fn a_host_scanned_by_name_takes_its_address_from_host_ip() {
        let survey = parse(&full_report());
        let workstation = &survey.devices[1];
        assert_eq!(workstation.addresses, vec![ip("192.168.10.20")]);
        // `host-rdns` holds the address itself: no PTR record, no name.
        // The NetBIOS name is said twice, by a tag and by plugin 10150.
        assert_eq!(
            claimed(workstation, kind::HOSTNAME),
            vec!["ENG-WS01", "eng-ws01", "ENG-WS01", "eng-ws01.plant.example"]
        );
        let scanned = confidence(workstation, kind::HOSTNAME, "eng-ws01.plant.example", None);
        assert!(close(scanned, TARGET_NAME_CONFIDENCE), "{scanned}");
        let tag = confidence(workstation, kind::HOSTNAME, "ENG-WS01", None);
        assert!(close(tag, 0.85), "{tag}");
        let plugin = confidence(workstation, kind::HOSTNAME, "ENG-WS01", Some("10150"));
        assert!(close(plugin, 0.85), "{plugin}");
        assert_eq!(claimed(workstation, kind::DOMAIN), vec!["PLANT"]);
        // Both interfaces of the tag, then the adapter plugin 10150 names.
        assert_eq!(
            workstation.macs,
            vec![
                [0x00, 0x0c, 0x29, 0xaa, 0xbb, 0xcc],
                [0x00, 0x0c, 0x29, 0xaa, 0xbb, 0xcd],
                [0x00, 0x0c, 0x29, 0xaa, 0xbb, 0xce],
            ]
        );
        // The first candidate, unrated.
        assert_eq!(
            claimed(workstation, kind::OS),
            vec!["Microsoft Windows 10 Enterprise"]
        );
        let os = confidence(
            workstation,
            kind::OS,
            "Microsoft Windows 10 Enterprise",
            None,
        );
        assert!(close(os, 0.6), "{os}");
        assert_eq!(
            claimed(workstation, kind::CPE),
            vec!["cpe:/o:microsoft:windows_10"]
        );
        // Timed by the printed dates, for want of the epoch tags.
        assert_eq!(workstation.seen, Some((1_793_613_660.0, 1_793_613_840.0)));
    }

    #[test]
    fn routes_leave_unanswered_hops_out() {
        let survey = parse(&full_report());
        let hops = |device: &Device| -> Vec<(u8, String)> {
            device
                .route
                .iter()
                .map(|h| (h.ttl, h.address.unwrap().to_string()))
                .collect()
        };
        // From plugin 10287, the host having no traceroute tags: the first
        // line is the scanner, the second hop did not answer.
        assert_eq!(
            hops(&survey.devices[1]),
            vec![
                (1, "192.168.10.254".to_string()),
                (3, "192.168.10.20".to_string()),
            ]
        );
        // From the tags, written out of order, which win over the plugin.
        assert_eq!(
            hops(&survey.devices[2]),
            vec![
                (1, "192.168.10.254".to_string()),
                (3, "10.20.0.5".to_string()),
            ]
        );
    }

    #[test]
    fn a_host_with_a_name_and_no_address_is_still_a_device() {
        let survey = parse(&full_report());
        let historian = &survey.devices[2];
        assert_eq!(historian.addresses, Vec::<IpAddr>::new());
        assert_eq!(
            claimed(historian, kind::HOSTNAME),
            vec!["hist01.plant.example"]
        );
        assert_eq!(historian.seen, Some((1_793_613_700.0, 1_793_613_800.0)));
    }

    #[test]
    fn the_run_is_named_timed_and_placed() {
        let survey = parse(&full_report());
        let run = &survey.run;
        assert_eq!(run.name.as_deref(), Some("Plant floor"));
        assert_eq!(run.tool_version.as_deref(), Some("10.6.1"));
        assert_eq!(run.started, Some(1_793_613_600.0));
        assert_eq!(run.finished, Some(1_793_613_900.0));
        assert_eq!(run.key.as_deref(), Some("nessus|Plant floor|1793613600"));
        assert_eq!(run.vantage, vec![ip("192.168.10.200")]);
        assert!(survey.devices.iter().all(|d| !d.is_vantage));
    }

    #[test]
    fn the_scanner_scanning_itself_is_the_vantage() {
        let scanner = r#"<ReportHost name="192.168.10.200"><HostProperties>
<tag name="host-ip">192.168.10.200</tag>
</HostProperties>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information" pluginFamily="Settings">
<plugin_output>Scanner IP : 192.168.10.200</plugin_output></ReportItem>
</ReportHost>
<ReportHost name="localhost"><HostProperties>
<tag name="host-ip">127.0.0.1</tag>
<tag name="hostname">scanner</tag>
</HostProperties>
<ReportItem port="8834" svc_name="www" protocol="tcp" severity="0" pluginID="11219" pluginName="Nessus SYN scanner" pluginFamily="Port scanners"/>
</ReportHost>
<ReportHost name=""><HostProperties></HostProperties></ReportHost>
"#;
        let survey = parse(&report(&[scanner]));
        assert_eq!(survey.devices.len(), 1);
        assert!(survey.devices[0].is_vantage);
        // Not timed by the report: no run times, so no key either.
        assert_eq!(survey.devices[0].seen, None);
        assert_eq!(survey.run.key, None);
        // The loopback scan and the host with nothing to know it by.
        assert_eq!(survey.skipped.empty, 2);
    }

    #[test]
    fn a_host_written_twice_is_one_device() {
        let again = r#"<ReportHost name="192.168.10.1"><HostProperties>
<tag name="host-ip">192.168.10.1</tag>
<tag name="hostname">plc-line1</tag>
<tag name="HOST_START_TIMESTAMP">1793620000</tag>
<tag name="HOST_END_TIMESTAMP">1793620100</tag>
</HostProperties>
<ReportItem port="44818" svc_name="EtherNet-IP-2?" protocol="tcp" severity="0" pluginID="11219" pluginName="Nessus SYN scanner" pluginFamily="Port scanners"/>
<ReportItem port="102" svc_name="iso-tsap" protocol="tcp" severity="0" pluginID="11219" pluginName="Nessus SYN scanner" pluginFamily="Port scanners"/>
</ReportHost>
<ReportHost name="HIST01.plant.example"><HostProperties>
<tag name="netbios-name">HIST01</tag>
</HostProperties></ReportHost>
"#;
        let survey = parse(&report(&[PLC, HISTORIAN, again]));
        assert_eq!(survey.devices.len(), 2);
        let plc = &survey.devices[0];
        let ports: Vec<u16> = plc.services.iter().map(|s| s.port).collect();
        assert_eq!(ports, vec![102, 502, 80, 161, 44818]);
        assert!(claimed(plc, kind::HOSTNAME).contains(&"plc-line1"));
        assert_eq!(plc.seen, Some((1_793_613_600.0, 1_793_620_100.0)));
        assert_eq!(survey.run.finished, Some(1_793_620_100.0));
        // Hosts with no address are matched by name, whatever its case.
        assert_eq!(
            claimed(&survey.devices[1], kind::HOSTNAME),
            vec!["hist01.plant.example", "HIST01", "HIST01.plant.example"]
        );
    }

    #[test]
    fn a_truncated_file_keeps_the_hosts_read_so_far() {
        let whole = full_report();
        // Cut between two hosts.
        let cut = &whole[..whole.find("<ReportHost name=\"eng-ws01").unwrap()];
        let survey = parse(cut);
        assert_eq!(survey.devices.len(), 1);
        assert!(survey.notes.iter().any(|n| n.contains("cut short")));
        assert_eq!(
            survey.run.key.as_deref(),
            Some("nessus|Plant floor|1793613600")
        );
        // Cut in the middle of a tag: the host being read is kept.
        let ragged = &whole[..whole.find("svc_name=\"ssh\"").unwrap()];
        let survey = parse(ragged);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.devices[1].addresses, vec![ip("192.168.10.20")]);
        assert!(survey.notes.iter().any(|n| n.contains("Reading stopped")));
        // Cut in the middle of a plugin's output: half a value is no fact.
        let partial = &whole[..whole.find("Controls &amp;").unwrap()];
        let survey = parse(partial);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(
            claimed(&survey.devices[0], kind::DESCRIPTION),
            Vec::<&str>::new()
        );
        // Cut before any host: nothing to keep, and it says so.
        let policy_only = &whole[..whole.find("<Report ").unwrap()];
        let survey = parse(policy_only);
        assert_eq!(survey.devices, Vec::<Device>::new());
        assert!(survey.notes.iter().any(|n| n.contains("cut short")));
    }

    #[test]
    fn other_xml_is_refused() {
        let error = read_plain("<html><body/></html>".as_bytes(), &AtomicU64::new(0)).unwrap_err();
        assert!(
            error.to_string().contains("no <NessusClientData_v2>"),
            "{error}"
        );
        let error = read_plain(
            "<NessusClientData_v2><Report".as_bytes(),
            &AtomicU64::new(0),
        );
        assert!(matches!(error, Err(CoreError::Parse(_))), "{error:?}");
    }

    #[test]
    fn progress_follows_the_bytes_read() {
        let whole = full_report();
        let progress = AtomicU64::new(0);
        read_plain(whole.as_bytes(), &progress).unwrap();
        assert_eq!(progress.load(Ordering::Relaxed), whole.len() as u64);
    }

    #[test]
    fn scan_targets_are_told_apart() {
        assert_eq!(
            target(" 192.168.10.1 "),
            Target::Address(ip("192.168.10.1"))
        );
        assert_eq!(target("fe80::1%eth0"), Target::Address(ip("fe80::1")));
        assert_eq!(
            target("plc-line1.plant.example"),
            Target::Name("plc-line1.plant.example".to_string())
        );
        assert_eq!(target("ENG_WS01"), Target::Name("ENG_WS01".to_string()));
        assert_eq!(target("127.0.0.1"), Target::Local);
        assert_eq!(target("Localhost.localdomain"), Target::Local);
        assert_eq!(target("192.168.10"), Target::Unreadable);
        assert_eq!(target("not a host"), Target::Unreadable);
        assert_eq!(target(""), Target::Unreadable);
    }

    #[test]
    fn plugin_output_is_applied_without_a_report_around_it() {
        let mut device = Device::default();
        let mut run = Run::default();
        let mut apply = |id: u32, port: u16, output: &str| {
            apply_plugin(
                &mut device,
                &mut run,
                id,
                port,
                Some(Transport::Tcp),
                output,
            );
        };
        apply(19506, 0, "Nessus version : 10.6.1\nScanner IP : fe80::200");
        apply(19506, 0, "Nessus version : 10.6.1\nScanner IP : fe80::200");
        apply(19506, 0, "Scanner IP : 127.0.0.1");
        apply(11936, 0, "Remote operating system : unknown");
        apply(54615, 0, "Remote device type : router\n");
        apply(10800, 161, "sysName : localhost\nsysDescr : \n");
        apply(10107, 0, "The remote web server type is :\n\nExampleHTTPd");
        apply(10107, 8080, "The remote web server type is :\n\n");
        apply(10287, 0, "192.0.2.1\n?\n?\n\nHop Count: 2");
        apply(99_999, 443, "sysName : nobody");
        assert_eq!(run.tool_version.as_deref(), Some("10.6.1"));
        assert_eq!(run.vantage, vec![ip("fe80::200")]);
        // An unrated guess; no name, no system, no banner, no hop answered.
        assert_eq!(device.claims.len(), 1, "{:?}", device.claims);
        let device_type = confidence(&device, kind::DEVICE_TYPE, "router", Some("54615"));
        assert!(close(device_type, 0.6), "{device_type}");
        assert!(device.services.is_empty(), "{:?}", device.services);
        assert!(device.route.is_empty(), "{:?}", device.route);
        assert!(reads_plugin(10150) && !reads_plugin(99_999));
    }
}

/// What a report says its scan found: every `<ReportItem>` as a finding.
#[cfg(test)]
mod finding_tests {
    use super::*;
    use crate::formats::findings::Collected;

    fn parse(xml: &str) -> (Survey, Collected) {
        let mut found = Collected::default();
        let survey = read(xml.as_bytes(), &AtomicU64::new(0), &mut found).unwrap();
        (survey, found)
    }

    fn report(hosts: &str) -> String {
        format!(
            "<?xml version=\"1.0\" ?>\n<NessusClientData_v2>\n\
             <Policy><policyName>Advanced Scan</policyName></Policy>\n\
             <Report name=\"Plant floor\" xmlns:cm=\"http://www.nessus.org/cm\">\n{hosts}</Report>\n\
             </NessusClientData_v2>\n"
        )
    }

    fn host(address: &str, items: &str) -> String {
        format!(
            "<ReportHost name=\"{address}\"><HostProperties>\
             <tag name=\"host-ip\">{address}</tag></HostProperties>\n{items}</ReportHost>\n"
        )
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    /// A text the reader kept: it keeps none that is empty.
    fn some(text: &str) -> Option<String> {
        (!text.is_empty()).then(|| text.to_string())
    }

    /// An item with every child the reader knows, some of them repeated.
    const EVERYTHING: &str = r#"<ReportItem port="102" svc_name="iso-tsap" protocol="TCP" severity="4" pluginID="990001" pluginName="Example Controller Firmware RCE" pluginFamily="SCADA">
<agent>all</agent>
<cpe>cpe:/o:example:controller_firmware</cpe>
<cve>CVE-2000-10001</cve>
<cve>CVE-2000-10002</cve>
<cve>CVE-2000-10001</cve>
<bid>100001</bid>
<cvss3_base_score>9.8</cvss3_base_score>
<cvss3_temporal_score>9.1</cvss3_temporal_score>
<cvss3_temporal_vector>CVSS:3.0/E:F/RL:O/RC:C</cvss3_temporal_vector>
<cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector>
<cvss_base_score>10.0</cvss_base_score>
<cvss_temporal_score>8.3</cvss_temporal_score>
<cvss_temporal_vector>CVSS2#E:F/RL:OF/RC:C</cvss_temporal_vector>
<cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C</cvss_vector>
<description>The firmware is earlier than 4.5.
It mishandles requests &amp; sessions, &lt;as the advisory says&gt;.</description>
<exploit_available>true</exploit_available>
<exploit_framework_canvas>true</exploit_framework_canvas>
<exploit_framework_core>false</exploit_framework_core>
<exploit_framework_metasploit>true</exploit_framework_metasploit>
<exploitability_ease>Exploits are available</exploitability_ease>
<exploited_by_malware>true</exploited_by_malware>
<cisa-known-exploited>2026/03/01</cisa-known-exploited>
<fname>example_rce.nasl</fname>
<has_patch>true</has_patch>
<in_the_news>true</in_the_news>
<metasploit_name>Example Controller Stop</metasploit_name>
<patch_publication_date>2025/02/11</patch_publication_date>
<plugin_modification_date>2026/09/30</plugin_modification_date>
<plugin_name>Example Controller Firmware RCE</plugin_name>
<plugin_publication_date>2025/02/14</plugin_publication_date>
<plugin_type>remote</plugin_type>
<plugin_version>1.9</plugin_version>
<risk_factor>Critical</risk_factor>
<see_also>https://advisories.example/EX-2025-0042
https://vendor.example/security/ssa-000001</see_also>
<solution>Update the firmware to 4.5 or later.</solution>
<synopsis>The controller is affected by a remote code execution vulnerability.</synopsis>
<unsupported_by_vendor>false</unsupported_by_vendor>
<vpr_score>9.2</vpr_score>
<vuln_publication_date>2025/02/11</vuln_publication_date>
<first_found>2026/10/01</first_found>
<last_found>2026/11/02</last_found>
<vulnerability_state>Resurfaced</vulnerability_state>
<xref>ICSA:25-042-01</xref>
<xref>CWE:787</xref>
<plugin_output>
  Installed version : 4.2.3
  Fixed version     : <![CDATA[4.5 <or later>]]>
</plugin_output>
</ReportItem>
"#;

    #[test]
    fn every_child_of_an_item_is_read() {
        let (survey, found) = parse(&report(&host("192.168.10.1", EVERYTHING)));
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(survey.records, [Some(0)]);
        assert_eq!(
            found.plugins,
            [Plugin {
                plugin_id: 990_001,
                kind: FindingKind::Vulnerability,
                name: "Example Controller Firmware RCE".into(),
                family: some("SCADA"),
                risk_factor: some("Critical"),
                synopsis: some(
                    "The controller is affected by a remote code execution vulnerability."
                ),
                // Entity references are resolved; the line break is kept.
                description: some(
                    "The firmware is earlier than 4.5.\nIt mishandles requests & sessions, \
                     <as the advisory says>."
                ),
                solution: some("Update the firmware to 4.5 or later."),
                see_also: strings(&[
                    "https://advisories.example/EX-2025-0042",
                    "https://vendor.example/security/ssa-000001",
                ]),
                // Said twice, kept once.
                cves: strings(&["CVE-2000-10001", "CVE-2000-10002"]),
                bids: strings(&["100001"]),
                xrefs: strings(&["ICSA:25-042-01", "CWE:787"]),
                cpes: strings(&["cpe:/o:example:controller_firmware"]),
                cvss3_base_score: some("9.8"),
                cvss3_vector: some("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                cvss3_temporal_score: some("9.1"),
                cvss3_temporal_vector: some("CVSS:3.0/E:F/RL:O/RC:C"),
                cvss_base_score: some("10.0"),
                cvss_vector: some("CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C"),
                cvss_temporal_score: some("8.3"),
                cvss_temporal_vector: some("CVSS2#E:F/RL:OF/RC:C"),
                vpr_score: some("9.2"),
                exploit_available: Some(true),
                exploitability_ease: some("Exploits are available"),
                // The framework that says `false` has none.
                exploit_frameworks: strings(&["CANVAS", "Metasploit"]),
                metasploit_name: some("Example Controller Stop"),
                exploited_by_malware: true,
                known_exploited: some("2026/03/01"),
                unsupported_by_vendor: false,
                in_the_news: true,
                has_patch: Some(true),
                plugin_type: some("remote"),
                plugin_version: some("1.9"),
                plugin_publication_date: some("2025/02/14"),
                plugin_modification_date: some("2026/09/30"),
                patch_publication_date: some("2025/02/11"),
                vuln_publication_date: some("2025/02/11"),
                check_id: None,
                audit_file: None,
                policy_value: None,
            }]
        );
        // Version 3 of the score is the one a list shows.
        assert_eq!(found.plugins[0].cvss(), Some(9.8));
        assert!(found.plugins[0].exploitable());
        let output = "  Installed version : 4.2.3\n  Fixed version     : 4.5 <or later>";
        assert_eq!(
            found.findings,
            [(
                0,
                Finding {
                    plugin: 0,
                    port: 102,
                    protocol: some("tcp"),
                    service: some("iso-tsap"),
                    severity: 4,
                    output: some(output),
                    output_bytes: output.len(),
                    result: None,
                    actual_value: None,
                    first_found: some("2026/10/01"),
                    last_found: some("2026/11/02"),
                    state: some("Resurfaced"),
                }
            )]
        );
        // The finding gives the device its open port, and nothing else.
        let device = &survey.devices[0];
        assert_eq!(device.services.len(), 1);
        assert_eq!(device.services[0].port, 102);
        assert!(device.claims.is_empty(), "{:?}", device.claims);
    }

    #[test]
    fn an_item_with_no_children_is_still_a_finding() {
        let items = r#"<ReportItem port="0" svc_name="general" protocol="icmp" severity="9" pluginID="10114" pluginName="ICMP Timestamp Request" pluginFamily="General"/>
<ReportItem port="23" protocol="tcp" pluginID="42263"><solution>n/a</solution><plugin_output>

</plugin_output><risk_factor></risk_factor></ReportItem>
"#;
        let (survey, found) = parse(&report(&host("192.168.10.1", items)));
        assert_eq!(
            found.plugins,
            [
                Plugin {
                    plugin_id: 10_114,
                    name: "ICMP Timestamp Request".into(),
                    family: some("General"),
                    ..Plugin::default()
                },
                // No name: it goes by its number. `n/a` is no solution.
                Plugin {
                    plugin_id: 42_263,
                    name: "Plugin 42263".into(),
                    ..Plugin::default()
                },
            ]
        );
        assert_eq!(
            found.findings,
            [
                (
                    0,
                    Finding {
                        plugin: 0,
                        protocol: some("icmp"),
                        service: some("general"),
                        // No severity is above critical.
                        severity: 4,
                        ..Finding::default()
                    }
                ),
                (
                    0,
                    Finding {
                        plugin: 1,
                        port: 23,
                        protocol: some("tcp"),
                        ..Finding::default()
                    }
                ),
            ]
        );
        // ICMP is no transport a port is open on.
        let ports: Vec<u16> = survey.devices[0].services.iter().map(|s| s.port).collect();
        assert_eq!(ports, [23]);
    }

    const CHECKS: &str = r#"<ReportItem port="0" svc_name="general" protocol="tcp" severity="3" pluginID="21156" pluginName="Windows Compliance Checks" pluginFamily="Policy Compliance">
<compliance>true</compliance>
<description>&quot;1.1.4 Minimum password length&quot; : [FAILED]

Remote value: 0
Policy value: [14..4294967295]</description>
<risk_factor>None</risk_factor>
<cm:compliance-check-name>1.1.4 Minimum password length</cm:compliance-check-name>
<cm:compliance-check-id>0f5a6b3c</cm:compliance-check-id>
<cm:compliance-audit-file>CIS_Example_L1.audit</cm:compliance-audit-file>
<cm:compliance-info>The least number of characters a password may have.</cm:compliance-info>
<cm:compliance-result>failed</cm:compliance-result>
<cm:compliance-actual-value>0</cm:compliance-actual-value>
<cm:compliance-policy-value>[14..4294967295]</cm:compliance-policy-value>
<cm:compliance-reference>800-53|IA-5(1),CSF|PR.AC-1</cm:compliance-reference>
<cm:compliance-see-also>https://benchmarks.example/windows</cm:compliance-see-also>
<cm:compliance-solution>Set it to 14 or more.</cm:compliance-solution>
</ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="21156" pluginName="Windows Compliance Checks" pluginFamily="Policy Compliance">
<description>&quot;2.3.1.1 Guest account status&quot; : [PASSED]</description>
<audit:compliance-check-name xmlns:audit="http://www.nessus.org/cm">2.3.1.1 Guest account status</audit:compliance-check-name>
<audit:compliance-result xmlns:audit="http://www.nessus.org/cm">PASSED</audit:compliance-result>
</ReportItem>
"#;

    #[test]
    fn compliance_checks_are_a_kind_of_their_own() {
        let two_hosts = format!(
            "{}{}",
            host("192.168.10.50", CHECKS),
            host(
                "192.168.10.51",
                &CHECKS.replace("Remote value: 0", "Remote value: 8")
            )
        );
        let (_, found) = parse(&report(&two_hosts));
        // A check is told by its own name, whatever prefix the file binds
        // the namespace to, and is described once for both hosts although
        // its `<description>` quotes each host's value.
        assert_eq!(
            found.plugins,
            [
                Plugin {
                    plugin_id: 21_156,
                    kind: FindingKind::Compliance,
                    name: "1.1.4 Minimum password length".into(),
                    family: some("Policy Compliance"),
                    risk_factor: some("None"),
                    description: some("The least number of characters a password may have."),
                    solution: some("Set it to 14 or more."),
                    see_also: strings(&["https://benchmarks.example/windows"]),
                    xrefs: strings(&["800-53|IA-5(1)", "CSF|PR.AC-1"]),
                    check_id: some("0f5a6b3c"),
                    audit_file: some("CIS_Example_L1.audit"),
                    policy_value: some("[14..4294967295]"),
                    ..Plugin::default()
                },
                Plugin {
                    plugin_id: 21_156,
                    kind: FindingKind::Compliance,
                    name: "2.3.1.1 Guest account status".into(),
                    family: some("Policy Compliance"),
                    ..Plugin::default()
                },
            ]
        );
        let results: Vec<(usize, usize, Option<&str>, Option<&str>)> = found
            .findings
            .iter()
            .map(|(record, finding)| {
                (
                    *record,
                    finding.plugin,
                    finding.result.as_deref(),
                    finding.actual_value.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            results,
            [
                (0, 0, Some("FAILED"), Some("0")),
                (0, 1, Some("PASSED"), None),
                (1, 0, Some("FAILED"), Some("0")),
                (1, 1, Some("PASSED"), None),
            ]
        );
        // What the check printed for a host is that host's.
        let printed = |index: usize| found.findings[index].1.output.clone().unwrap();
        assert!(printed(0).ends_with("Remote value: 0\nPolicy value: [14..4294967295]"));
        assert!(printed(2).contains("Remote value: 8"));
    }

    #[test]
    fn a_plugin_is_described_once_however_many_hosts_repeat_it() {
        let item = |output: &str| {
            format!(
                "<ReportItem port=\"80\" svc_name=\"www\" protocol=\"tcp\" severity=\"2\" \
                 pluginID=\"990040\" pluginName=\"Example Self-Signed Certificate\" \
                 pluginFamily=\"General\"><description>No authority signed it.</description>\
                 <plugin_output>{output}</plugin_output></ReportItem>\n"
            )
        };
        let later = item("CN=c").replace("No authority signed it.", "As described a year on.");
        let hosts = format!(
            "{}{}{}",
            host("192.168.10.1", &item("CN=a")),
            host("192.168.10.2", &item("CN=b")),
            host("192.168.10.3", &later),
        );
        let (survey, found) = parse(&report(&hosts));
        assert_eq!(survey.devices.len(), 3);
        // Two hosts say the same of the plugin; the third says something
        // else under the same number, and that is kept as it is.
        let described: Vec<Option<&str>> = found
            .plugins
            .iter()
            .map(|plugin| plugin.description.as_deref())
            .collect();
        assert_eq!(
            described,
            [
                Some("No authority signed it."),
                Some("As described a year on.")
            ]
        );
        let fired: Vec<(usize, usize, Option<&str>)> = found
            .findings
            .iter()
            .map(|(record, finding)| (*record, finding.plugin, finding.output.as_deref()))
            .collect();
        assert_eq!(
            fired,
            [
                (0, 0, Some("CN=a")),
                (1, 0, Some("CN=b")),
                (2, 1, Some("CN=c"))
            ]
        );
    }

    #[test]
    fn findings_follow_their_host_into_the_survey() {
        let item = "<ReportItem port=\"22\" svc_name=\"ssh\" protocol=\"tcp\" severity=\"1\" \
                    pluginID=\"990014\" pluginName=\"Example Weak Algorithm\" \
                    pluginFamily=\"Misc.\"/>\n";
        let hosts = format!(
            "{}{}{}{}",
            host("192.168.10.1", item),
            // The scanner's own loopback describes nothing on the network.
            host("127.0.0.1", item),
            host("192.168.10.2", item),
            // The first host again, from a second scan stitched in.
            host("192.168.10.1", item),
        );
        let (survey, found) = parse(&report(&hosts));
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.skipped.empty, 1);
        // One record per `<ReportHost>`: the device it became, or none.
        assert_eq!(survey.records, [Some(0), None, Some(1), Some(0)]);
        let records: Vec<usize> = found.findings.iter().map(|(record, _)| *record).collect();
        assert_eq!(records, [0, 1, 2, 3]);
        assert_eq!(found.plugins.len(), 1);
    }

    #[test]
    fn a_long_output_is_cut_but_read_whole_where_it_describes_the_device() {
        use std::fmt::Write as _;

        let mut listing = String::new();
        for n in 0..2000 {
            let _ = writeln!(listing, "Example Package {n}  [version 1.{n}]");
        }
        // Enough addresses to run well past the cap.
        let mut macs = String::new();
        for n in 0..800 {
            let _ = writeln!(macs, "  - 02:00:00:00:{:02x}:{:02x}", n / 256, n % 256);
        }
        let items = format!(
            "<ReportItem port=\"0\" svc_name=\"general\" protocol=\"tcp\" severity=\"0\" \
             pluginID=\"990015\" pluginName=\"Example Software Enumeration\" \
             pluginFamily=\"Windows\"><plugin_output>\n{listing}</plugin_output></ReportItem>\n\
             <ReportItem port=\"0\" svc_name=\"general\" protocol=\"tcp\" severity=\"0\" \
             pluginID=\"86420\" pluginName=\"Ethernet MAC Addresses\" pluginFamily=\"General\">\
             <plugin_output>The following is a consolidated list of detected MAC addresses:\n\
             {macs}</plugin_output></ReportItem>\n"
        );
        let (survey, found) = parse(&report(&host("192.168.10.50", &items)));
        let listed = &found.findings[0].1;
        let kept = listed.output.as_deref().unwrap();
        assert_eq!(kept.len(), OUTPUT_CAP);
        // The line break Nessus opens an output with is no part of it.
        assert!(kept.starts_with("Example Package 0  [version 1.0]\n"));
        // What was left out is said: the full length is kept beside it.
        assert_eq!(listed.output_bytes, listing.len());
        assert!(listed.output_bytes > 8 * OUTPUT_CAP);
        // The plugin that lists the device's interfaces is read to its end,
        // though what is kept of its text is cut like any other.
        assert!(macs.len() > 2 * OUTPUT_CAP);
        assert_eq!(survey.devices[0].macs.len(), 800);
        assert_eq!(
            found.findings[1].1.output.as_deref().unwrap().len(),
            OUTPUT_CAP
        );
    }

    #[test]
    fn a_file_cut_short_keeps_the_findings_it_had_whole() {
        let whole = report(&format!(
            "{}{}",
            host("192.168.10.1", EVERYTHING),
            host("192.168.10.2", EVERYTHING)
        ));
        // Cut in the middle of the second host's item, inside its
        // description: half an item is not a finding, but the port it named
        // is still an open port, as it was before findings were read.
        let cut = &whole[..whole.rfind("It mishandles").unwrap()];
        let (survey, found) = parse(cut);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.records, [Some(0), Some(1)]);
        assert_eq!(found.findings.len(), 1);
        assert_eq!(found.findings[0].0, 0);
        assert_eq!(survey.devices[1].services.len(), 1);
        assert!(survey.notes.iter().any(|n| n.contains("cut short")));
        // Cut in the middle of a tag of that item.
        let ragged = &whole[..whole.rfind("<cvss3_vec").unwrap() + 6];
        let (survey, found) = parse(ragged);
        assert_eq!((survey.devices.len(), found.findings.len()), (2, 1));
        assert!(survey.notes.iter().any(|n| n.contains("Reading stopped")));
    }

    #[test]
    fn a_report_with_a_policy_and_no_scan_has_nothing_in_it() {
        let policy_only = "<?xml version=\"1.0\" ?>\n<NessusClientData_v2>\n\
            <Policy><policyName>Advanced Scan</policyName><Preferences><ServerPreferences>\
            <preference><name>TARGET</name><value>192.168.10.0/24</value></preference>\
            </ServerPreferences><PluginsPreferences><item><pluginName>Example</pluginName>\
            <pluginId>990001</pluginId><description>Not a finding.</description></item>\
            </PluginsPreferences></Preferences></Policy>\n</NessusClientData_v2>\n";
        let (survey, found) = parse(policy_only);
        assert_eq!(survey.devices, Vec::<Device>::new());
        assert_eq!(survey.records, Vec::<Option<usize>>::new());
        assert!(found.plugins.is_empty() && found.findings.is_empty());
        // The file is whole: there is nothing to warn about.
        assert!(survey.notes.is_empty(), "{:?}", survey.notes);
        assert_eq!((survey.run.key, survey.run.alias), (None, None));
    }

    #[test]
    fn the_host_tags_that_say_how_it_was_scanned_are_kept() {
        let tagged = r#"<ReportHost name="192.168.10.50"><HostProperties>
<tag name="host-ip">192.168.10.50</tag>
<tag name="Credentialed_Scan">true</tag>
<tag name="local-checks-proto">smb</tag>
<tag name="smb-login-used">scan-service</tag>
<tag name="bios-uuid">4C4C4544-0043-3610-8052-B4C04F4D5932</tag>
<tag name="host-uuid">7f1c2a9e-5b3d-4e6f-8a01-2c3d4e5f6a7b</tag>
<tag name="mcafee-epo-guid">{A1B2C3D4-0000-4E5F-8A9B-000000000020}</tag>
<tag name="operating-system">Microsoft Windows 10 Enterprise
Microsoft Windows Server 2019</tag>
<tag name="operating-system-conf">70</tag>
<tag name="patch-summary-total-cves">41</tag>
</HostProperties></ReportHost>
<ReportHost name="192.168.10.51"><HostProperties>
<tag name="Credentialed_Scan">false</tag>
<tag name="operating-system">Linux Kernel 5.15</tag>
</HostProperties></ReportHost>
"#;
        let (survey, _) = parse(&report(tagged));
        let said = |device: &Device, what: &str| -> Vec<(String, f64)> {
            device
                .claims
                .iter()
                .filter(|claim| claim.kind == what)
                .map(|claim| (claim.value.clone(), claim.confidence))
                .collect()
        };
        let windows = &survey.devices[0];
        assert_eq!(
            said(windows, kind::CREDENTIALED_SCAN),
            [("true".to_string(), 1.0)]
        );
        assert_eq!(
            said(windows, kind::LOCAL_CHECKS),
            [("smb".to_string(), 1.0)]
        );
        assert_eq!(
            said(windows, kind::BIOS_UUID),
            [("4C4C4544-0043-3610-8052-B4C04F4D5932".to_string(), 0.9)]
        );
        assert_eq!(said(windows, kind::HOST_UUID).len(), 1);
        assert_eq!(said(windows, kind::EPO_GUID).len(), 1);
        // Each system the fingerprint fits, rated as Nessus rated it; the
        // first is the one the device is taken to run.
        assert_eq!(
            said(windows, kind::OS_GUESS),
            [
                ("Microsoft Windows 10 Enterprise".to_string(), 0.7),
                ("Microsoft Windows Server 2019".to_string(), 0.7),
            ]
        );
        assert_eq!(said(windows, kind::OS).len(), 1);
        // The account the scan logged in with is nobody's business here.
        assert!(windows
            .claims
            .iter()
            .all(|claim| !claim.value.contains("scan-service")));
        let linux = &survey.devices[1];
        assert_eq!(
            said(linux, kind::CREDENTIALED_SCAN),
            [("false".to_string(), 1.0)]
        );
        // Unrated, there is one system and no list of guesses.
        assert_eq!(said(linux, kind::OS).len(), 1);
        assert_eq!(said(linux, kind::OS_GUESS), Vec::new());
    }

    #[test]
    fn a_report_and_its_csv_can_be_matched_by_what_the_scan_printed_of_itself() {
        let info = |start: &str| {
            format!(
                "<ReportItem port=\"0\" svc_name=\"general\" protocol=\"tcp\" severity=\"0\" \
                 pluginID=\"19506\" pluginName=\"Nessus Scan Information\" \
                 pluginFamily=\"Settings\"><plugin_output>Information about this scan :\n\n\
                 Scanner IP : 192.168.10.200\nScan Start Date : {start}\n</plugin_output>\
                 </ReportItem>\n"
            )
        };
        let hosts = format!(
            "{}{}",
            host("192.168.10.1", &info("2026/11/2 10:05 CET")),
            host("192.168.10.2", &info("2026/11/2 10:00 CET")),
        );
        let (survey, _) = parse(&report(&hosts));
        // The scan's name, the earliest date it printed (read as written,
        // whatever the zone) and how many hosts printed one.
        assert_eq!(survey.run.stated_start, Some(1_793_613_600.0));
        assert_eq!(
            survey.run.alias.as_deref(),
            Some("nessus-scan|Plant floor|1793613600|2")
        );
        // No host times in this report: it has no key of its own.
        assert_eq!(survey.run.key, None);
    }
}
