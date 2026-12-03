//! ARP and neighbour tables copied off a device: `arp -a` on Windows, macOS,
//! BSD and Linux, `arp -n`, `ip neigh`, a router's `show ip arp`, and what
//! other vendors print for the same question.
//!
//! Every dialect lays its columns out differently, but each line says the
//! same thing: this address resolved to this MAC. So the reader does not
//! know the dialects by name. A line is an entry when its words hold exactly
//! one IP address and exactly one MAC address, wherever they stand, which
//! reads Juniper, HP, Huawei, Fortinet and `MikroTik` tables as well as the
//! ones above. Three things are read on top of that rule: the name BSD and
//! Linux print before an address, an interface called `VlanN`, and which
//! address is the observer's own, the device the table was copied from.
//!
//! A table carries no times; `seen` is left for the caller to fill in.

use std::collections::HashMap;
use std::net::IpAddr;

use super::model::{Claim, Device, Survey};
use super::text::{is_device_address, is_shared_mac, parse_ip, parse_mac};
use super::Format;
use crate::ingest::evidence::kind;

/// A name the observer's resolver gave an address: what someone else calls
/// it, and reverse DNS goes stale.
const NAME_CONFIDENCE: f64 = 0.6;
/// The observer's own statement of the VLAN it reaches the device on.
const VLAN_CONFIDENCE: f64 = 0.8;

/// Words that head a column in one dialect or another. A line with two of
/// them and no address in it is a header row.
const COLUMN_WORDS: &[&str] = &[
    "address",
    "addr",
    "internet",
    "physical",
    "hardware",
    "hwaddress",
    "hwtype",
    "hw",
    "mac",
    "mac-address",
    "ip",
    "type",
    "flags",
    "mask",
    "iface",
    "interface",
    "protocol",
    "age",
    "aging",
    "name",
    "port",
    "vlan",
    "neighbor",
    "linklayer",
    "netif",
    "expire",
    "device",
    "state",
    "status",
    "ttl",
];

/// One resolved line of a table.
#[derive(Debug, PartialEq)]
struct Entry<'a> {
    ip: IpAddr,
    mac: [u8; 6],
    /// The name printed before the address, when the observer knew one.
    name: Option<&'a str>,
    vlan: Option<u16>,
    /// The address is the observer's own.
    own: bool,
}

/// What one line of the text is.
#[derive(Debug, PartialEq)]
enum Line<'a> {
    /// Blank, a ruler, or a row of column titles.
    Header,
    /// Windows' `Interface: 192.168.10.5 --- 0xb`: the observer's own
    /// address on the interface the rows below were learned on.
    Observer(IpAddr),
    Entry(Entry<'a>),
    /// An address with no MAC: the observer asked and got no answer.
    /// `stated` when the line says so itself (`incomplete`, `FAILED`); some
    /// dialects just leave the MAC out.
    Unresolved {
        stated: bool,
    },
    /// A MAC address without exactly one address to go with it.
    Unreadable,
    /// Anything else: a prompt, a title, a count.
    Other,
}

/// A word without the brackets and commas dialects wrap around values:
/// `(192.168.10.1)`, `[ether]`, `<incomplete>`.
fn bare(token: &str) -> &str {
    token.trim_matches(['(', ')', '[', ']', '<', '>', ','])
}

/// A MAC address as a host or a network device prints it. `parse_mac` knows
/// the spellings hosts and Cisco use; other switches add `001b-1b44-5566`
/// (Comware, Huawei) and `001b1b-445566` (`ProCurve`).
///
/// A bare number is never a MAC: it is an age, an index or a VLAN far more
/// often than twelve digits written without separators.
fn mac_of(token: &str) -> Option<[u8; 6]> {
    if token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let groups: Vec<&str> = token.split('-').collect();
    let lengths: Vec<usize> = groups.iter().map(|group| group.len()).collect();
    if lengths == [4, 4, 4] || lengths == [6, 6] {
        return parse_mac(&groups.concat());
    }
    parse_mac(token)
}

/// Whether an address is a netmask: ones, then zeroes (`255.255.255.0`).
fn is_netmask(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            bits.leading_ones() >= 8 && bits.count_ones() == bits.leading_ones()
        }
        IpAddr::V6(_) => false,
    }
}

/// `Vlan10` is VLAN 10: Cisco names a routed VLAN interface after it.
fn vlan_of(token: &str) -> Option<u16> {
    let token = bare(token);
    let digits = token
        .get(..4)
        .filter(|prefix| prefix.eq_ignore_ascii_case("vlan"))
        .and_then(|_| token.get(4..))?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|id| (1..=4094).contains(id))
}

/// A blank line, or the line of dashes under the column titles.
fn is_ruler(tokens: &[&str]) -> bool {
    tokens
        .iter()
        .all(|token| token.chars().all(|c| matches!(c, '-' | '=' | '+')))
}

fn is_title_row(tokens: &[&str]) -> bool {
    let titles = tokens
        .iter()
        .filter(|token| {
            let word = token.trim_matches(|c: char| !c.is_alphanumeric());
            COLUMN_WORDS.iter().any(|w| word.eq_ignore_ascii_case(w))
        })
        .count();
    titles >= 2
}

/// A line with an address and no MAC.
fn address_only(tokens: &[&str], at: usize, ip: IpAddr) -> Line<'static> {
    // Windows heads each interface's table with that interface's own
    // address. The label is translated with the system's language; the
    // dashes and the interface index after the address are not.
    if tokens.get(at + 1) == Some(&"---") {
        return Line::Observer(ip);
    }
    let stated = tokens.iter().any(|token| {
        let word = bare(token);
        word.eq_ignore_ascii_case("incomplete") || word.eq_ignore_ascii_case("failed")
    });
    Line::Unresolved { stated }
}

fn entry<'a>(
    tokens: &[&'a str],
    (ip_at, ip): (usize, IpAddr),
    (mac_at, mac): (usize, [u8; 6]),
) -> Entry<'a> {
    // BSD and Linux `arp -a` write `name (address) at mac`, with `?` where
    // the address has no name.
    let named = ip_at == 1
        && tokens[1].starts_with('(')
        && tokens[0] != "?"
        && parse_ip(tokens[0]).is_none();
    // Cisco prints `-` for the age of an entry that never expires. With an
    // interface after it, that is the router's own address on that
    // interface; without one it is a static entry someone configured for
    // another device.
    let is_interface = |token: &&str| {
        token.starts_with(|c: char| c.is_ascii_alphabetic())
            && token.contains(|c: char| c.is_ascii_digit())
    };
    let own = mac_at == ip_at + 2
        && tokens[ip_at + 1] == "-"
        && tokens[mac_at + 1..].iter().any(is_interface);
    // The interface stands after the address (`ip neigh`) or after the MAC
    // (Cisco); what stands before both is a name, whatever it looks like.
    let interfaces = &tokens[ip_at.min(mac_at) + 1..];
    Entry {
        ip,
        mac,
        name: named.then(|| tokens[0]),
        vlan: interfaces.iter().find_map(|token| vlan_of(token)),
        own,
    }
}

fn classify(line: &str) -> Line<'_> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if is_ruler(&tokens) {
        return Line::Header;
    }
    let mut ips: Vec<(usize, IpAddr)> = Vec::new();
    let mut macs: Vec<(usize, [u8; 6])> = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        let token = bare(token);
        // An address is tried first, so that nothing that reads as one is
        // taken for a MAC. The two never overlap anyway: an IPv6 address
        // has eight groups or an empty one, a MAC has six and none empty.
        if let Some(ip) = parse_ip(token) {
            // A netmask after an address is the Mask column of `arp -n`,
            // and Juniper repeats the address where it has no name for it.
            let mask = !ips.is_empty() && is_netmask(ip);
            if !mask && ips.iter().all(|(_, known)| *known != ip) {
                ips.push((at, ip));
            }
        } else if let Some(mac) = mac_of(token) {
            if macs.iter().all(|(_, known)| *known != mac) {
                macs.push((at, mac));
            }
        }
    }
    match (ips.as_slice(), macs.as_slice()) {
        ([], []) if is_title_row(&tokens) => Line::Header,
        ([(at, ip)], []) => address_only(&tokens, *at, *ip),
        ([ip], [mac]) => Line::Entry(entry(&tokens, *ip, *mac)),
        (_, []) => Line::Other,
        _ => Line::Unreadable,
    }
}

/// The survey being built.
struct Table {
    survey: Survey,
    /// Address to index in `survey.devices`: Windows prints one table per
    /// interface, and an address listed under two of them is one device.
    index: HashMap<IpAddr, usize>,
}

impl Table {
    fn device_at(&mut self, ip: IpAddr) -> &mut Device {
        let devices = &mut self.survey.devices;
        let index = *self.index.entry(ip).or_insert_with(|| {
            devices.push(Device::at(ip));
            devices.len() - 1
        });
        &mut self.survey.devices[index]
    }

    fn observer(&mut self, ip: IpAddr) {
        if !is_device_address(ip) {
            return;
        }
        self.device_at(ip).is_vantage = true;
        if !self.survey.run.vantage.contains(&ip) {
            self.survey.run.vantage.push(ip);
        }
    }

    fn entry(&mut self, entry: &Entry<'_>) {
        // Multicast and broadcast rows, and the virtual MAC routers share,
        // name no single device.
        if !is_device_address(entry.ip) || is_shared_mac(entry.mac) {
            self.survey.skipped.empty += 1;
            return;
        }
        let device = self.device_at(entry.ip);
        device.add_mac(entry.mac);
        if let Some(name) = entry.name {
            device.claim(Claim::new(kind::HOSTNAME, name, NAME_CONFIDENCE));
        }
        if let Some(vlan) = entry.vlan {
            device.claim(Claim::new(kind::VLAN, vlan.to_string(), VLAN_CONFIDENCE));
        }
        if entry.own {
            self.observer(entry.ip);
        }
    }
}

/// Whether `text`, the start of a file, is a neighbour table: it has
/// entries, and they are most of what it says.
///
/// Rows of a delimited file are left for the inventory reader even when
/// each holds an address and a MAC: an inventory says more about a device
/// than the two, and this reader would drop the rest.
pub fn looks_like(text: &str) -> bool {
    let (mut lines, mut entries, mut unresolved, mut other) = (0usize, 0usize, 0usize, 0usize);
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        lines += 1;
        if line.contains(['\t', ',', ';', '|']) {
            other += 1;
            continue;
        }
        match classify(line) {
            Line::Header | Line::Observer(_) => {}
            Line::Entry(_) => entries += 1,
            // An address on its own is part of a table only when the line
            // says it is an entry; a sentence can mention an address too.
            Line::Unresolved { stated: true } => unresolved += 1,
            Line::Unresolved { stated: false } | Line::Unreadable | Line::Other => other += 1,
        }
    }
    // One entry is a table only when there is next to nothing else.
    let enough = entries >= 2 || (entries == 1 && lines <= 3);
    enough && entries + unresolved >= other
}

/// Read a neighbour table in any dialect. Entries that name no device (no
/// MAC, a multicast or broadcast address, a MAC routers share) are counted
/// in `skipped.empty`; lines with a MAC that cannot be tied to one address
/// in `skipped.unreadable`.
pub fn read(text: &str) -> Survey {
    let mut table = Table {
        survey: Survey::new(Format::NeighborTable),
        index: HashMap::new(),
    };
    for line in text.lines() {
        match classify(line) {
            Line::Observer(ip) => table.observer(ip),
            Line::Entry(entry) => table.entry(&entry),
            Line::Unresolved { .. } => table.survey.skipped.empty += 1,
            Line::Unreadable => table.survey.skipped.unreadable += 1,
            Line::Header | Line::Other => {}
        }
    }
    table.survey
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOWS: &str = "\
Interface: 192.168.10.5 --- 0xb
  Internet Address      Physical Address      Type
  192.168.10.1          00-1b-1b-44-55-66     dynamic
  192.168.10.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
";

    const BSD: &str = "\
? (192.168.10.1) at 0:1b:1b:44:55:66 on en0 ifscope [ethernet]
plc-line1.plant.example (192.168.10.2) at 0:80:63:1:2:3 on en0 ifscope [ethernet]
? (192.168.10.9) at (incomplete) on en0 ifscope [ethernet]
";

    const LINUX_ARP_A: &str = "\
gateway (192.168.10.254) at 00:1e:14:00:00:01 [ether] on eth0
? (192.168.10.9) at <incomplete> on eth0
";

    const LINUX_ARP_N: &str = "\
Address                  HWtype  HWaddress           Flags Mask            Iface
192.168.10.1             ether   00:1b:1b:44:55:66   C                     eth0
192.168.10.9                     (incomplete)                              eth0
";

    const IP_NEIGH: &str = "\
192.168.10.1 dev eth0 lladdr 00:1b:1b:44:55:66 REACHABLE
fe80::21b:1bff:fe44:5566 dev eth0 lladdr 00:1b:1b:44:55:66 router STALE
192.168.10.9 dev eth0  FAILED
";

    const CISCO: &str = "\
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  10.0.10.1               -   0011.2233.4455  ARPA   Vlan10
Internet  10.0.10.20             12   001b.1b44.5566  ARPA   Vlan10
Internet  10.0.10.99              0   Incomplete      ARPA
";

    const JUNIPER: &str = "\
MAC Address       Address         Name                      Interface           Flags
00:1b:1b:44:55:66 10.0.10.20      10.0.10.20                ge-0/0/1.0          none
00:80:63:01:02:03 10.0.10.21      sw-cab1.plant.example     ge-0/0/1.0          none
Total entries: 2
";

    const PROCURVE: &str = "
 IP ARP table

  IP Address       MAC Address       Type    Port
  ---------------  ----------------- ------- ----
  10.0.10.22       001b1b-445567     dynamic 4
  10.0.10.26       008063-010204     dynamic 7
";

    const COMWARE: &str = "\
IP address      MAC address    VLAN/VSI name Interface                Aging Type
10.0.10.23      001b-1b44-5568 10            GE1/0/1                  1187  D
10.0.10.27      0080-6301-0205 10            GE1/0/2                  641   D
";

    const FORTINET: &str = "\
Address           Age(min)   Hardware Addr      Interface
10.0.10.24        3          00:1b:1b:44:55:69  port1
10.0.10.28        0          00:80:63:01:02:06  port1
";

    const MIKROTIK: &str = "\
Flags: X - disabled, I - invalid, H - DHCP, D - dynamic, P - published, C - complete
 #    ADDRESS         MAC-ADDRESS       INTERFACE
 0 DC 10.0.10.25      00:1B:1B:44:55:6A bridge
 1 DC 10.0.10.29      00:80:63:01:02:07 bridge
";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Address and MACs of every device, in file order.
    fn pairs(survey: &Survey) -> Vec<(String, Vec<[u8; 6]>)> {
        survey
            .devices
            .iter()
            .map(|d| (d.addresses[0].to_string(), d.macs.clone()))
            .collect()
    }

    fn claims(device: &Device) -> Vec<(&str, &str, f64)> {
        device
            .claims
            .iter()
            .map(|c| (c.kind, c.value.as_str(), c.confidence))
            .collect()
    }

    #[test]
    fn windows_names_the_observer_and_drops_broadcast_rows() {
        let survey = read(WINDOWS);
        assert_eq!(survey.format, Format::NeighborTable);
        assert_eq!(
            pairs(&survey),
            vec![
                ("192.168.10.5".to_string(), vec![]),
                (
                    "192.168.10.1".to_string(),
                    vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]
                ),
            ]
        );
        assert!(survey.devices[0].is_vantage);
        assert!(!survey.devices[1].is_vantage);
        assert_eq!(survey.run.vantage, vec![ip("192.168.10.5")]);
        // The directed broadcast falls out through its MAC, the multicast
        // row through both.
        assert_eq!(survey.skipped.empty, 2);
        assert_eq!(survey.skipped.unreadable, 0);
        // Nothing in the format says when or with what it was taken.
        assert!(survey.devices.iter().all(|d| d.seen.is_none()));
        assert_eq!(survey.run.key, None);
        assert_eq!(survey.run.tool_version, None);
        // As Windows itself writes it.
        let crlf = WINDOWS.replace('\n', "\r\n");
        assert!(looks_like(&crlf));
        assert_eq!(read(&crlf), survey);
    }

    #[test]
    fn windows_in_another_language_still_names_the_observer() {
        let survey = read(
            "\
Schnittstelle: 192.168.10.5 --- 0xb
  Internetadresse       Physische Adresse     Typ
  192.168.10.1          00-1b-1b-44-55-66     dynamisch
",
        );
        assert_eq!(survey.run.vantage, vec![ip("192.168.10.5")]);
        assert_eq!(survey.devices.len(), 2);
    }

    #[test]
    fn an_address_under_two_interfaces_is_one_device() {
        let survey = read(
            "\
Interface: 192.168.10.5 --- 0xb
  192.168.10.1   00-1b-1b-44-55-66   dynamic

Interface: 10.20.0.5 --- 0xc
  192.168.10.1   00-1b-1b-44-55-66   dynamic
  192.168.10.1   00-1b-1b-44-55-67   dynamic
",
        );
        assert_eq!(
            survey.run.vantage,
            vec![ip("192.168.10.5"), ip("10.20.0.5")]
        );
        assert_eq!(survey.devices.len(), 3);
        let shared = &survey.devices[1];
        assert_eq!(shared.addresses, vec![ip("192.168.10.1")]);
        assert_eq!(
            shared.macs,
            vec![
                [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66],
                [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x67]
            ]
        );
    }

    #[test]
    fn bsd_unpadded_macs_and_names() {
        let survey = read(BSD);
        assert_eq!(
            pairs(&survey),
            vec![
                (
                    "192.168.10.1".to_string(),
                    vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]
                ),
                (
                    "192.168.10.2".to_string(),
                    vec![[0x00, 0x80, 0x63, 0x01, 0x02, 0x03]]
                ),
            ]
        );
        // `?` is no name.
        assert_eq!(claims(&survey.devices[0]), vec![]);
        assert_eq!(
            claims(&survey.devices[1]),
            vec![("hostname", "plc-line1.plant.example", 0.6)]
        );
        assert_eq!(survey.skipped.empty, 1);
        assert_eq!(survey.run.vantage, Vec::<IpAddr>::new());
    }

    #[test]
    fn linux_arp_a() {
        let survey = read(LINUX_ARP_A);
        assert_eq!(
            pairs(&survey),
            vec![(
                "192.168.10.254".to_string(),
                vec![[0x00, 0x1e, 0x14, 0x00, 0x00, 0x01]]
            )]
        );
        assert_eq!(
            claims(&survey.devices[0]),
            vec![("hostname", "gateway", 0.6)]
        );
        assert_eq!(survey.skipped.empty, 1);
    }

    #[test]
    fn linux_arp_n() {
        let survey = read(LINUX_ARP_N);
        assert_eq!(
            pairs(&survey),
            vec![(
                "192.168.10.1".to_string(),
                vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]
            )]
        );
        assert_eq!(claims(&survey.devices[0]), vec![]);
        assert_eq!(survey.skipped.empty, 1);
        assert_eq!(survey.skipped.unreadable, 0);
    }

    #[test]
    fn linux_arp_n_mask_column_is_not_a_second_address() {
        let survey =
            read("192.168.10.7   ether   00:1b:1b:44:55:70   CMP   255.255.255.255   eth0\n");
        assert_eq!(
            pairs(&survey),
            vec![(
                "192.168.10.7".to_string(),
                vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x70]]
            )]
        );
    }

    #[test]
    fn ip_neigh_with_ipv6() {
        let survey = read(IP_NEIGH);
        let mac = [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66];
        // One device per address: whether the two are one machine is for
        // whoever folds the survey into a session to decide.
        assert_eq!(
            pairs(&survey),
            vec![
                ("192.168.10.1".to_string(), vec![mac]),
                ("fe80::21b:1bff:fe44:5566".to_string(), vec![mac]),
            ]
        );
        assert_eq!(survey.skipped.empty, 1);
    }

    #[test]
    fn cisco_own_address_and_vlans() {
        let survey = read(CISCO);
        assert_eq!(
            pairs(&survey),
            vec![
                (
                    "10.0.10.1".to_string(),
                    vec![[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]]
                ),
                (
                    "10.0.10.20".to_string(),
                    vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]
                ),
            ]
        );
        assert!(survey.devices[0].is_vantage);
        assert!(!survey.devices[1].is_vantage);
        assert_eq!(survey.run.vantage, vec![ip("10.0.10.1")]);
        for device in &survey.devices {
            assert_eq!(claims(device), vec![("vlan", "10", 0.8)]);
        }
        assert_eq!(survey.skipped.empty, 1);

        // A Linux VLAN interface says the same; a host that happens to be
        // called after one does not.
        let survey = read(
            "\
192.168.20.1 dev vlan20 lladdr 00:1b:1b:44:55:66 REACHABLE
vlan30 (192.168.20.2) at 00:80:63:01:02:03 [ether] on eth0
",
        );
        assert_eq!(claims(&survey.devices[0]), vec![("vlan", "20", 0.8)]);
        assert_eq!(
            claims(&survey.devices[1]),
            vec![("hostname", "vlan30", 0.6)]
        );
    }

    #[test]
    fn cisco_static_entry_is_not_the_router() {
        // No interface after the type: an entry configured by hand.
        let survey = read("Internet  10.0.10.30   -   0080.6301.0203  ARPA\n");
        assert_eq!(survey.devices.len(), 1);
        assert!(!survey.devices[0].is_vantage);
        assert_eq!(survey.run.vantage, Vec::<IpAddr>::new());
    }

    #[test]
    fn shared_router_macs_are_not_devices() {
        // The HSRP address two routers answer for.
        let survey = read("Internet  10.0.10.254   -   0000.0c07.ac0a  ARPA   Vlan10\n");
        assert_eq!(pairs(&survey), vec![]);
        assert_eq!(survey.run.vantage, Vec::<IpAddr>::new());
        assert_eq!(survey.skipped.empty, 1);
    }

    #[test]
    fn other_vendors_by_the_general_rule() {
        let cases: [(&str, &str, [u8; 6]); 5] = [
            (JUNIPER, "10.0.10.20", [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]),
            (PROCURVE, "10.0.10.22", [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x67]),
            (COMWARE, "10.0.10.23", [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x68]),
            (FORTINET, "10.0.10.24", [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x69]),
            (MIKROTIK, "10.0.10.25", [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x6a]),
        ];
        for (text, address, mac) in cases {
            let survey = read(text);
            assert_eq!(survey.devices.len(), 2, "{text}");
            assert_eq!(survey.devices[0].addresses, vec![ip(address)], "{text}");
            assert_eq!(survey.devices[0].macs, vec![mac], "{text}");
            assert_eq!(survey.skipped.total(), 0, "{text}");
            assert!(survey.devices.iter().all(|d| !d.is_vantage), "{text}");
        }
        // An entry nobody answered for has no MAC, with or without a word
        // saying so.
        let survey = read(" 2 D  10.0.10.99                      bridge\n");
        assert_eq!(pairs(&survey), vec![]);
        assert_eq!(survey.skipped.empty, 1);
    }

    #[test]
    fn numbers_are_not_macs_and_addresses_are_not_confused() {
        // An interface index, twelve digits and an age beside an address.
        assert_eq!(
            classify("192.168.10.1 0x1 123456789012 12"),
            Line::Unresolved { stated: false }
        );
        assert_eq!(mac_of("0x1"), None);
        assert_eq!(mac_of("123456789012"), None);
        assert_eq!(mac_of("12"), None);
        assert_eq!(mac_of("-"), None);
        assert_eq!(mac_of("00:12:05"), None);
        assert_eq!(
            mac_of("001B1B445566"),
            Some([0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66])
        );
        // An IPv6 address is not a MAC, and a short MAC is not an address.
        assert_eq!(mac_of("fe80::1:2:3:4"), None);
        assert_eq!(mac_of("1::2:3:4:5"), None);
        assert_eq!(parse_ip("0:1:2:3:4:5"), None);
        let Line::Entry(entry) = classify("fe80::1:2:3:4 dev eth0 lladdr 0:1:2:3:4:5 STALE") else {
            panic!("an entry");
        };
        assert_eq!(entry.ip, ip("fe80::1:2:3:4"));
        assert_eq!(entry.mac, [0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn lines_with_a_mac_and_no_single_address_are_counted() {
        // `arp` without -n prints a name in place of the address.
        let survey = read(
            "\
C:\\>arp -a
Address   HWtype  HWaddress           Flags Mask   Iface
gateway   ether   00:1e:14:00:00:01   C            eth0
192.168.10.1 192.168.10.2 00:1b:1b:44:55:66
",
        );
        assert_eq!(pairs(&survey), vec![]);
        assert_eq!(survey.skipped.unreadable, 2);
        assert_eq!(survey.skipped.empty, 0);
    }

    #[test]
    fn every_dialect_is_recognised() {
        for text in [
            WINDOWS,
            BSD,
            LINUX_ARP_A,
            LINUX_ARP_N,
            IP_NEIGH,
            CISCO,
            JUNIPER,
            PROCURVE,
            COMWARE,
            FORTINET,
            MIKROTIK,
        ] {
            // As the detector hands it over: leading whitespace trimmed.
            assert!(looks_like(text.trim_start()), "{text}");
            assert_eq!(
                super::super::sniff(text.as_bytes(), Some("txt")),
                Ok(Format::NeighborTable),
                "{text}"
            );
        }
        // Cut off in the middle of a line.
        let cut = &WINDOWS[..WINDOWS.len() - 30];
        assert!(looks_like(cut), "{cut}");
    }

    #[test]
    fn delimited_inventories_are_left_to_the_inventory_reader() {
        let rows = [
            ["IP", "MAC", "Name"],
            ["192.168.10.1", "00:1b:1b:44:55:66", "plc-line1"],
            ["192.168.10.2", "00:80:63:01:02:03", "sw-cab1"],
        ];
        for delimiter in [",", ";", "\t", "|", ", ", " ; "] {
            let text: String = rows.iter().map(|row| row.join(delimiter) + "\n").collect();
            assert!(!looks_like(&text), "{text}");
            assert_eq!(
                super::super::sniff(text.as_bytes(), Some("csv")),
                Ok(Format::Inventory),
                "{text}"
            );
        }
    }

    #[test]
    fn scan_output_and_prose_are_not_tables() {
        let nmap = "\
Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-02 10:00 CET
Nmap scan report for plc-line1.plant.example (192.168.10.1)
Host is up (0.00040s latency).
MAC Address: 00:1B:1B:44:55:66 (Example Controls)
Nmap scan report for 192.168.10.2
Host is up (0.00051s latency).
MAC Address: 00:80:63:01:02:03 (Example Networks)
Nmap done: 256 IP addresses (2 hosts up) scanned in 2.31 seconds
";
        assert!(!looks_like(nmap));
        let grepable = "\
# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -oG - 192.168.10.0/24
Host: 192.168.10.1 (plc-line1.plant.example)\tStatus: Up
Host: 192.168.10.2 ()\tStatus: Up
";
        assert!(!looks_like(grepable));
        let prose = "\
Meeting notes
The gateway is 192.168.10.254 and the engineering laptop sits at 192.168.10.50.
Bring the spare switch.
";
        assert!(!looks_like(prose));
        // One address with its MAC in a page of other things is a mention,
        // not a table.
        let mention = "\
Site visit
We replaced the controller in cabinet 4.
The new one is 192.168.10.1 with MAC 00:1b:1b:44:55:66 on the label.
It was commissioned the same day.
";
        assert!(!looks_like(mention));
        assert!(!looks_like(""));
    }

    #[test]
    fn a_single_entry_is_a_table_when_little_else_is_there() {
        assert!(looks_like(
            "? (192.168.10.1) at 0:1b:1b:44:55:66 on en0 ifscope [ethernet]"
        ));
        assert!(looks_like(
            "\
Interface: 192.168.10.5 --- 0xb
  Internet Address      Physical Address      Type
  192.168.10.1          00-1b-1b-44-55-66     dynamic
"
        ));
    }
}
