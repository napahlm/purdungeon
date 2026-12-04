//! What nmap's NSE scripts say about a device. The XML and the normal
//! output both print a script as lines of `Key: value`, so one mapping
//! serves both readers.
//!
//! Only scripts that describe the device are read: the industrial `*-info`
//! family, and the handful that name a Windows or SNMP host. A web page
//! title or a certificate subject is not an identity.

use super::model::{Claim, Device};
use super::text::parse_mac;
use crate::ingest::evidence::kind;

/// Scripts whose `Key: value` lines are read through [`KEYS`].
const KEYED_SCRIPTS: &[&str] = &[
    "s7-info",
    "enip-info",
    "bacnet-info",
    "omron-info",
    "pcworx-info",
    "fox-info",
    "iec-identify",
    "modbus-discover",
    "dnp3-info",
    "smb-os-discovery",
    "rdp-ntlm-info",
    "nbstat",
    "snmp-info",
];

/// Lower-cased script keys and the evidence they become.
const KEYS: &[(&str, &str, f64)] = &[
    ("vendor", kind::VENDOR, 0.85),
    ("vendor name", kind::VENDOR, 0.85),
    ("product name", kind::MODEL, 0.85),
    ("model name", kind::MODEL, 0.85),
    ("model", kind::MODEL, 0.85),
    ("module type", kind::MODEL, 0.85),
    ("controller model", kind::MODEL, 0.85),
    ("plc type", kind::MODEL, 0.85),
    ("module", kind::MODEL, 0.8),
    ("basic hardware", kind::MODEL, 0.8),
    ("device identification", kind::DESCRIPTION, 0.85),
    ("description", kind::DESCRIPTION, 0.8),
    ("serial number", kind::SERIAL, 0.9),
    ("version", kind::FIRMWARE, 0.8),
    ("firmware", kind::FIRMWARE, 0.85),
    ("firmware version", kind::FIRMWARE, 0.85),
    ("revision", kind::FIRMWARE, 0.8),
    ("application software", kind::FIRMWARE, 0.8),
    ("product_version", kind::FIRMWARE, 0.7),
    ("system name", kind::HOSTNAME, 0.85),
    ("object name", kind::HOSTNAME, 0.85),
    ("station name", kind::HOSTNAME, 0.85),
    ("netbios name", kind::HOSTNAME, 0.85),
    ("computer name", kind::HOSTNAME, 0.85),
    ("netbios computer name", kind::HOSTNAME, 0.85),
    ("netbios_computer_name", kind::HOSTNAME, 0.85),
    ("dns_computer_name", kind::HOSTNAME, 0.8),
    ("fqdn", kind::HOSTNAME, 0.8),
    ("device type", kind::DEVICE_TYPE, 0.85),
    ("os", kind::OS, 0.85),
    ("domain name", kind::DOMAIN, 0.7),
    ("workgroup", kind::DOMAIN, 0.7),
    ("netbios_domain_name", kind::DOMAIN, 0.7),
    ("location", kind::LOCATION, 0.8),
    ("plant identification", kind::LOCATION, 0.8),
];

/// An operating system nmap offers as a guess, with the accuracy it gives
/// it as a percentage. Both outputs list several; they are kept as nmap
/// rated them, beside the one the device is taken to run.
pub fn os_guess(name: &str, accuracy: f64) -> Claim {
    Claim::new(
        kind::OS_GUESS,
        name.trim(),
        (accuracy / 100.0).clamp(0.0, 1.0),
    )
}

/// How long the device has been up, in nmap's own words: `42.000 days
/// (since Mon Sep 21 09:21:29 2026)`. nmap works it out from TCP
/// timestamps and calls it a guess.
pub fn uptime(value: &str) -> Claim {
    Claim::new(kind::UPTIME, value.trim(), 0.5)
}

/// How far the device is from the scanner, as nmap says it: `1 hop`.
pub fn distance(hops: u32) -> Claim {
    let unit = if hops == 1 { "hop" } else { "hops" };
    Claim::new(kind::DISTANCE, format!("{hops} {unit}"), 0.9)
}

/// Values a script prints when it has nothing to say.
fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.is_empty() || lower == "<unknown>" || lower == "unknown" || lower == "n/a"
}

/// `0x1234 (text)` and `text (12)` both mean `text`: scripts append the raw
/// code to the name they looked up.
fn strip_code(value: &str) -> &str {
    let value = value.trim();
    match value.rfind(" (") {
        Some(open) if value.ends_with(')') => {
            let inner = &value[open + 2..value.len() - 1];
            if inner.bytes().all(|b| b.is_ascii_digit()) || inner.starts_with("0x") {
                value[..open].trim()
            } else {
                value
            }
        }
        _ => value,
    }
}

fn claim_pair(device: &mut Device, script: &str, key: &str, value: &str) {
    let key = key
        .trim()
        .trim_start_matches(['|', '_', ' '])
        .to_lowercase();
    // SMB scripts print the string terminator they read off the wire.
    let value = strip_code(value.trim().trim_end_matches("\\x00"));
    if is_placeholder(value) {
        return;
    }
    if key == "netbios mac" {
        // `00:0c:29:aa:bb:cc (VMware)`
        if let Some(mac) = value.split_whitespace().next().and_then(parse_mac) {
            device.add_mac(mac);
        }
        return;
    }
    if let Some((_, kind, confidence)) = KEYS.iter().find(|(k, _, _)| *k == key) {
        device.claim(Claim::new(kind, value, *confidence).via(script));
    }
}

/// Fold one script's output into the device. `output` is the text nmap
/// prints for the script: the XML `output` attribute, or the indented lines
/// of the normal output with their `|` gutter already removed.
pub fn apply(device: &mut Device, script: &str, output: &str) {
    if script == "snmp-sysdescr" {
        // The description, then `System uptime: ...` on a line of its own.
        if let Some(first) = output.lines().map(str::trim).find(|l| !l.is_empty()) {
            device.claim(Claim::new(kind::DESCRIPTION, first, 0.9).via(script));
        }
        return;
    }
    if !KEYED_SCRIPTS.contains(&script) {
        return;
    }
    for line in output.lines() {
        // nbstat packs several pairs into its first line, comma-separated.
        let pieces: Vec<&str> = if script == "nbstat" {
            line.split(", ").collect()
        } else {
            vec![line]
        };
        for piece in pieces {
            if let Some((key, value)) = piece.split_once(':') {
                claim_pair(device, script, key, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(device: &Device) -> Vec<(&str, &str)> {
        device
            .claims
            .iter()
            .map(|c| (c.kind, c.value.as_str()))
            .collect()
    }

    #[test]
    fn s7_info_names_the_controller() {
        let mut device = Device::default();
        apply(
            &mut device,
            "s7-info",
            "\n  Module: 6ES7 315-2EH14-0AB0\n  Basic Hardware: 6ES7 315-2EH14-0AB0\n  \
             Version: 3.2.6\n  System Name: SIMATIC 300(1)\n  Module Type: CPU 315-2 PN/DP\n  \
             Serial Number: S C-C2UR28922012\n  Copyright: Original Siemens Equipment",
        );
        assert_eq!(
            claims(&device),
            vec![
                ("model", "6ES7 315-2EH14-0AB0"),
                ("firmware", "3.2.6"),
                ("hostname", "SIMATIC 300(1)"),
                ("model", "CPU 315-2 PN/DP"),
                ("serial", "S C-C2UR28922012"),
            ]
        );
        assert!(device
            .claims
            .iter()
            .all(|c| c.via.as_deref() == Some("s7-info")));
    }

    #[test]
    fn enip_info_drops_the_numeric_codes() {
        let mut device = Device::default();
        apply(
            &mut device,
            "enip-info",
            "\n  Vendor: Rockwell Automation/Allen-Bradley (1)\n  Product Name: 1769-L32E Ethernet Port\n  \
             Serial Number: 0x40605446\n  Device Type: Programmable Logic Controller (14)\n  \
             Product Code: 158\n  Revision: 20.11\n  Device IP: 192.168.10.3",
        );
        assert_eq!(
            claims(&device),
            vec![
                ("vendor", "Rockwell Automation/Allen-Bradley"),
                ("model", "1769-L32E Ethernet Port"),
                ("serial", "0x40605446"),
                ("device-type", "Programmable Logic Controller"),
                ("firmware", "20.11"),
            ]
        );
    }

    #[test]
    fn nbstat_gives_a_name_and_a_mac() {
        let mut device = Device::default();
        apply(
            &mut device,
            "nbstat",
            "NetBIOS name: ENG-WS01, NetBIOS user: <unknown>, NetBIOS MAC: 00:0c:29:aa:bb:cc (VMware)\n\
             Names:\n  ENG-WS01<00>  Flags: <unique><active>",
        );
        assert_eq!(claims(&device), vec![("hostname", "ENG-WS01")]);
        assert_eq!(device.macs, vec![[0x00, 0x0c, 0x29, 0xaa, 0xbb, 0xcc]]);
    }

    #[test]
    fn unrelated_scripts_are_ignored() {
        let mut device = Device::default();
        apply(&mut device, "http-title", "Title: Welcome\nVersion: 9");
        apply(
            &mut device,
            "snmp-sysdescr",
            "Siemens, SIMATIC S7, CPU-1200\n  System uptime: 1d",
        );
        assert_eq!(
            claims(&device),
            vec![("description", "Siemens, SIMATIC S7, CPU-1200")]
        );
    }
}
