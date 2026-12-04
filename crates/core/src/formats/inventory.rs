//! CSV asset inventories: the list of devices a site keeps for itself,
//! exported from a spreadsheet or an asset database.
//!
//! No two are laid out alike, so nothing about the layout is assumed. The
//! delimiter is worked out from the text (comma, semicolon, tab or `|`);
//! the header row is matched against the names people give such columns;
//! and where the header does not say which column holds addresses, columns
//! are recognised by what is in them. Every row is one device: its
//! addresses and MACs identify it, and the other columns that were
//! understood become claims. It is the owner's own statement, so the claims
//! are trusted more than a scanner's guess.
//!
//! Rows are not merged, even when two share an address: identical machine
//! lines reuse the same addresses, and telling such devices apart is for
//! whoever folds the survey into a session.
//!
//! A misread column is invisible in the result, so the survey carries a
//! note saying which columns were read as what and which were ignored.
//!
//! An inventory carries no times; `seen` is left for the caller to fill in.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::model::{Claim, Device, Survey};
use super::text::{is_device_address, is_shared_mac, parse_ip, parse_mac, squeeze};
use super::Format;
use crate::ingest::evidence::kind;
use crate::CoreError;

/// The delimiters tried, in the order that settles a tie.
const DELIMITERS: [u8; 4] = *b",;\t|";

/// How many lines the delimiter is worked out from.
const SNIFF_LINES: usize = 20;

/// How many column names a sentence for the user lists before it sums up
/// the rest.
const LISTED: usize = 12;

/// How far the owner's own statement about a device is trusted: more than
/// a scanner's guess, less than the device speaking for itself, because a
/// list kept by hand goes out of date.
const STATED: f64 = 0.8;
/// A serial number is copied off the device's label and never changes.
const COPIED: f64 = 0.9;
/// An operating system or firmware version is the first thing in a list
/// to go stale.
const DATED: f64 = 0.7;

/// What a column holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Address,
    Mac,
    Hostname,
    Vendor,
    Model,
    Os,
    Firmware,
    Serial,
    /// The owner's own label for the box.
    AssetTag,
    /// What the device is for, in the owner's words.
    Function,
    DeviceType,
    /// Its Purdue level.
    Level,
    Location,
    Description,
    Vlan,
    Subnet,
    Contact,
}

/// The names people give each kind of column, lower-cased and with
/// everything but letters and digits removed (`IP Address`, `ip_address`
/// and `IP-address` are all `ipaddress`).
///
/// `gateway`, `dns` and `broadcast` are deliberately absent: they hold
/// addresses, but not the device's own.
const SYNONYMS: &[(Role, &[&str])] = &[
    (
        Role::Address,
        &[
            "ip",
            "ipaddress",
            "ipv4",
            "ipv4address",
            "ipaddr",
            "ipv6",
            "ipv6address",
            "address",
            "hostip",
            "managementip",
            "mgmtip",
            "primaryip",
        ],
    ),
    (
        Role::Mac,
        &[
            "mac",
            "macaddress",
            "macaddr",
            "physicaladdress",
            "hwaddress",
            "hwaddr",
            "ethernetaddress",
        ],
    ),
    (
        Role::Hostname,
        &[
            "hostname",
            "host",
            "name",
            "devicename",
            "assetname",
            "dnsname",
            "fqdn",
            "computername",
            "device",
        ],
    ),
    // An asset tag is the owner's label for the box, not what the device is
    // called on the network: kept as a fact, never taken for a name.
    (
        Role::AssetTag,
        &[
            "assettag",
            "tag",
            "asset",
            "assetid",
            "assetnumber",
            "inventorynumber",
        ],
    ),
    (Role::Vendor, &["vendor", "manufacturer", "make", "brand"]),
    (
        Role::Model,
        &[
            "model",
            "product",
            "devicemodel",
            "partnumber",
            "ordernumber",
        ],
    ),
    (Role::Os, &["os", "operatingsystem"]),
    (
        Role::Firmware,
        &[
            "firmware",
            "firmwareversion",
            "version",
            "softwareversion",
            "swversion",
        ],
    ),
    (Role::Serial, &["serial", "serialnumber", "sn"]),
    (Role::Function, &["role", "function", "purpose"]),
    (
        Role::DeviceType,
        &["type", "devicetype", "category", "class", "assettype"],
    ),
    (Role::Level, &["purduelevel", "purdue", "level"]),
    (
        Role::Location,
        &[
            "location", "site", "area", "building", "room", "cabinet", "rack", "zone", "line",
            "cell", "plant",
        ],
    ),
    (
        Role::Description,
        &["description", "comment", "comments", "notes", "remarks"],
    ),
    (Role::Vlan, &["vlan", "vlanid"]),
    (
        Role::Subnet,
        &["subnet", "network", "netmask", "mask", "cidr"],
    ),
    (Role::Contact, &["owner", "contact", "responsible"]),
];

/// A column title as it is compared: lower case, letters and digits only.
fn normalise(title: &str) -> String {
    title
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Whether a cell reads as a column title: a few words, free of the
/// characters that turn up in code and markup but not in a column's name
/// (`Serial #`, `S/N` and `IP (mgmt)` are titles). This detector is shown
/// every text file nothing else claimed, and a stray `ip}` in a script is
/// not a column of addresses.
fn is_title(cell: &str) -> bool {
    const FOREIGN: &str = "{}\\=<>;|$@!^~`\"";
    !cell.is_empty()
        && cell.chars().count() <= 64
        && !cell.contains("::")
        && !cell.chars().any(|c| c.is_control() || FOREIGN.contains(c))
}

impl Role {
    /// The role a column title names, if it is one of the known names.
    fn named(title: &str) -> Option<Self> {
        if !is_title(title) {
            return None;
        }
        let key = normalise(title);
        SYNONYMS
            .iter()
            .find(|(_, names)| names.contains(&key.as_str()))
            .map(|(role, _)| *role)
    }

    /// What to call the role when telling the user how a column was read.
    fn label(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::Mac => "MAC",
            Self::Hostname => "hostname",
            Self::Vendor => "vendor",
            Self::Model => "model",
            Self::Os => "operating system",
            Self::Firmware => "firmware",
            Self::Serial => "serial number",
            Self::AssetTag => "asset tag",
            Self::Function => "role",
            Self::DeviceType => "device type",
            Self::Level => "Purdue level",
            Self::Location => "location",
            Self::Description => "description",
            Self::Vlan => "VLAN",
            Self::Subnet => "subnet",
            Self::Contact => "contact",
        }
    }

    /// The evidence a cell of this column becomes and how far to trust it.
    /// `None` for the two that identify the device instead of describing
    /// it.
    fn evidence(self) -> Option<(&'static str, f64)> {
        Some(match self {
            Self::Address | Self::Mac => return None,
            Self::Hostname => (kind::HOSTNAME, STATED),
            Self::Vendor => (kind::VENDOR, STATED),
            Self::Model => (kind::MODEL, STATED),
            Self::Os => (kind::OS, DATED),
            Self::Firmware => (kind::FIRMWARE, DATED),
            Self::Serial => (kind::SERIAL, COPIED),
            Self::AssetTag => (kind::ASSET_TAG, COPIED),
            Self::Function => (kind::ROLE, STATED),
            Self::DeviceType => (kind::DEVICE_TYPE, STATED),
            Self::Level => (kind::LEVEL, STATED),
            Self::Location => (kind::LOCATION, STATED),
            Self::Description => (kind::DESCRIPTION, STATED),
            Self::Vlan => (kind::VLAN, STATED),
            Self::Subnet => (kind::SUBNET, STATED),
            Self::Contact => (kind::CONTACT, STATED),
        })
    }
}

/// Whether a title says the column holds addresses that are not the
/// device's own: its gateway, its DNS or time server, the ends of a
/// connection. Such a column is never taken for the device's address,
/// however many addresses are in it.
fn is_other_address(title: &str) -> bool {
    const WORDS: &[&str] = &[
        "gateway",
        "dns",
        "broadcast",
        "ntp",
        "nexthop",
        "source",
        "src",
        "dest",
        "dst",
    ];
    let key = normalise(title);
    key.ends_with("gw") || WORDS.iter().any(|word| key.contains(word))
}

/// Cells that say nothing: empty, or one of the fillers people type.
fn is_blank(cell: &str) -> bool {
    const FILLERS: &[&str] = &[
        "n/a", "na", "n.a.", "#n/a", "unknown", "tbd", "tba", "none", "null", "nil", "?",
    ];
    cell.chars().all(|c| c == '-') || FILLERS.iter().any(|f| cell.eq_ignore_ascii_case(f))
}

/// An address cell that says the device has no fixed address.
fn is_unassigned(cell: &str) -> bool {
    const WORDS: &[&str] = &["dhcp", "dynamic", "auto", "automatic"];
    is_blank(cell) || WORDS.iter().any(|word| cell.eq_ignore_ascii_case(word))
}

/// The length of the prefix a netmask stands for: `255.255.255.0` is 24.
fn netmask_length(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    (ones >= 8 && bits.count_ones() == ones).then_some(ones as u8)
}

/// The prefix length `text` gives for `ip`: a number of bits or, for IPv4,
/// a netmask.
fn prefix_length(text: &str, ip: IpAddr) -> Option<u8> {
    let longest = if ip.is_ipv4() { 32 } else { 128 };
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse().ok().filter(|length| *length <= longest);
    }
    match (ip, text.parse::<Ipv4Addr>()) {
        (IpAddr::V4(_), Ok(mask)) => netmask_length(mask),
        _ => None,
    }
}

/// The network `ip` sits in when its prefix is `length` bits long. `None`
/// for a prefix that names no subnet: no bits, or all of them.
fn network(ip: IpAddr, length: u8) -> Option<IpAddr> {
    let length = u32::from(length);
    match ip {
        IpAddr::V4(v4) if (1..32).contains(&length) => {
            let mask = u32::MAX << (32 - length);
            Some(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)))
        }
        IpAddr::V6(v6) if (1..128).contains(&length) => {
            let mask = u128::MAX << (128 - length);
            Some(IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)))
        }
        _ => None,
    }
}

/// `network/length`, the way a subnet claim is written.
fn subnet_of(ip: IpAddr, length: u8) -> Option<String> {
    network(ip, length).map(|network| format!("{network}/{length}"))
}

/// An address in a cell, with the prefix length written after it.
struct Addressed {
    ip: IpAddr,
    prefix: Option<u8>,
}

/// The addresses a cell holds, and whether it holds nothing else.
///
/// A cell may list several, separated by commas, semicolons or spaces, and
/// what follows a slash is the prefix length (`192.168.10.5/24`), a netmask
/// (`192.168.10.5/255.255.255.0`) or one more address.
fn addresses_in(cell: &str) -> (Vec<Addressed>, bool) {
    let mut found: Vec<Addressed> = Vec::new();
    let mut pure = true;
    let words = cell
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .filter(|word| !word.is_empty());
    for word in words {
        // The address a prefix length would belong to: the one just before
        // the slash.
        let mut owner: Option<usize> = None;
        for part in word.split('/') {
            let length = owner.and_then(|at| prefix_length(part, found[at].ip));
            if let (Some(at), Some(length)) = (owner, length) {
                found[at].prefix = Some(length);
                owner = None;
            } else if let Some(ip) = parse_ip(part) {
                owner = Some(found.len());
                found.push(Addressed { ip, prefix: None });
            } else {
                pure = false;
                owner = None;
            }
        }
    }
    let pure = pure && !found.is_empty();
    (found, pure)
}

/// Whether a cell holds addresses and nothing else. Stricter than reading
/// a column the header calls `IP`: this is what tells an unnamed address
/// column from a sentence that mentions an address.
fn is_address_cell(cell: &str) -> bool {
    addresses_in(cell).1
}

fn mac_words(cell: &str) -> impl Iterator<Item = &str> {
    cell.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '/'))
        .filter(|word| !word.is_empty())
}

/// The MAC addresses a cell holds, and whether it holds nothing else.
fn macs_in(cell: &str) -> (Vec<[u8; 6]>, bool) {
    let mut found = Vec::new();
    let mut pure = true;
    for word in mac_words(cell) {
        match parse_mac(word) {
            Some(mac) => found.push(mac),
            None => pure = false,
        }
    }
    let pure = pure && !found.is_empty();
    (found, pure)
}

/// Whether a cell holds MAC addresses and nothing else. Twelve digits with
/// no separator do not count here: in a column nobody called `MAC` they
/// are serial or telephone numbers.
fn is_mac_cell(cell: &str) -> bool {
    macs_in(cell).1 && mac_words(cell).all(|word| !word.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether a cell could be a host name: one word of letters, digits, dots,
/// hyphens and underscores, with a letter in it.
fn is_name(cell: &str) -> bool {
    cell.len() <= 253
        && cell.starts_with(|c: char| c.is_ascii_alphanumeric())
        && cell
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && cell.chars().any(|c| c.is_ascii_alphabetic())
        && parse_mac(cell).is_none()
}

/// A Purdue level as one digit, `0` to `5`, from `2`, `L2`, `Level 2` or
/// `Purdue level 2`. A half level (`3.5`, the DMZ between 3 and 4) is filed
/// under the level below it. Anything else is not a level: `12`, `2nd
/// floor`, `DMZ`.
fn level_of(cell: &str) -> Option<String> {
    let lower = cell.to_lowercase();
    let mut rest = lower.trim();
    for word in ["purdue", "level", "lvl", "l"] {
        if let Some(after) = rest.strip_prefix(word) {
            rest = after.trim_start_matches([' ', ':', '-', '_', '.', '#']);
        }
    }
    let mut chars = rest.chars();
    let digit = chars.next().filter(|c| ('0'..='5').contains(c))?;
    let tail = chars.as_str();
    let tail = tail.strip_prefix(['.', ',']).map_or(tail, |fraction| {
        fraction.trim_start_matches(|c: char| c.is_ascii_digit())
    });
    // `2 - Supervisory` is level 2; `25` and `3/4` are something else.
    let is_level = !tail.starts_with(char::is_alphanumeric) && !tail.contains(char::is_numeric);
    is_level.then(|| digit.to_string())
}

/// The VLANs a cell names. `10`, `VLAN 10`, `Vlan10` and `10, 20` become
/// bare numbers, the same way a neighbour table's are written; anything
/// else is the owner's own name for the VLAN and is kept as written.
fn vlans_in(cell: &str) -> Vec<String> {
    let ids: Option<Vec<String>> = cell
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '/'))
        .filter(|word| !word.is_empty() && !word.eq_ignore_ascii_case("vlan"))
        .map(|word| {
            let digits = match word.get(..4) {
                Some(prefix) if prefix.eq_ignore_ascii_case("vlan") => &word[4..],
                _ => word,
            };
            let id: u16 = digits
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| digits.parse().ok())??;
            (1..=4094).contains(&id).then(|| id.to_string())
        })
        .collect();
    match ids {
        Some(ids) if !ids.is_empty() => ids,
        _ => vec![cell.to_string()],
    }
}

/// The subnets a cell names, as `network/length`.
///
/// `192.168.10.0/24` says it all. A netmask or a bare length (`/24`, `24`,
/// `255.255.255.0`) is the size of the subnet the device's own address sits
/// in, so it is applied to that address. Anything else (a network's name,
/// an address without a length) cannot be written as a subnet and is left
/// out.
fn subnets_in(cell: &str, addresses: &[IpAddr]) -> Vec<String> {
    let own = |length: &str, slashed: bool| {
        // A small bare number in a `Network` column is more likely the
        // network's number than a prefix a few bits long.
        if !slashed && length.parse::<u8>().is_ok_and(|bits| bits < 8) {
            return None;
        }
        addresses
            .iter()
            .find_map(|ip| Some((*ip, prefix_length(length, *ip)?)))
    };
    let mut subnets = Vec::new();
    let words = cell
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .filter(|word| !word.is_empty());
    for word in words {
        let subnet = match word.split_once('/') {
            Some(("", length)) => own(length, true),
            Some((address, length)) => {
                parse_ip(address).and_then(|ip| Some((ip, prefix_length(length, ip)?)))
            }
            None => own(word, false),
        };
        if let Some(subnet) = subnet.and_then(|(ip, length)| subnet_of(ip, length)) {
            if !subnets.contains(&subnet) {
                subnets.push(subnet);
            }
        }
    }
    subnets
}

/// Add the addresses in a cell to a device, with the subnet a prefix
/// length says each sits in. Returns how many addresses in the cell belong
/// to no device: loopback, multicast, broadcast, or a network's own.
fn add_addresses(device: &mut Device, cell: &str) -> usize {
    let mut rejected = 0;
    for Addressed { ip, prefix } in addresses_in(cell).0 {
        let network = prefix.and_then(|length| network(ip, length));
        // `192.168.10.0/24` in an address column is a network, not a device
        // in it. The two addresses of a point-to-point /31 are both hosts.
        let width: u32 = if ip.is_ipv4() { 32 } else { 128 };
        let host_bits = width.saturating_sub(u32::from(prefix.unwrap_or(0)));
        let is_network = host_bits >= 2 && network == Some(ip);
        if is_network || !is_device_address(ip) {
            rejected += 1;
            continue;
        }
        if !device.addresses.contains(&ip) {
            device.addresses.push(ip);
        }
        if let Some(subnet) = prefix.and_then(|length| subnet_of(ip, length)) {
            device.claim(Claim::new(kind::SUBNET, subnet, STATED));
        }
    }
    rejected
}

/// A test of what a cell holds.
type CellTest = fn(&str) -> bool;

/// The table turned on its side: for each column, the cells that say
/// something, top to bottom. Columns are judged from this, so that the
/// work stays in step with the number of cells however ragged the rows.
fn by_column(rows: &[Vec<String>], width: usize) -> Vec<Vec<&str>> {
    let mut columns = vec![Vec::new(); width];
    for row in rows {
        for (cell, column) in row.iter().zip(&mut columns) {
            if !is_blank(cell) {
                column.push(cell.as_str());
            }
        }
    }
    columns
}

/// Whether at least half of what a column says passes `test`.
fn mostly(cells: &[&str], test: CellTest) -> bool {
    let (mut all, mut passing) = (0usize, 0usize);
    for cell in cells.iter().filter(|cell| !is_unassigned(cell)) {
        all += 1;
        passing += usize::from(test(cell));
    }
    passing > 0 && passing * 2 >= all
}

/// Whether a column reads as host names: every cell a name, and no name
/// twice. A column of device types is made of names too, but they repeat.
fn holds_names(cells: &[&str]) -> bool {
    let mut seen: HashSet<String> = HashSet::new();
    let distinct = cells
        .iter()
        .all(|cell| is_name(cell) && seen.insert(cell.to_lowercase()));
    distinct && !seen.is_empty()
}

/// Whether a column holds what its title promises. `Address` over street
/// addresses and `Level` over storeys are not what they are called: a
/// column whose title names something that must parse, and none of whose
/// cells does, is dropped again.
fn confirmed(role: Role, cells: &[&str]) -> bool {
    let usable: CellTest = match role {
        Role::Address => |cell| !addresses_in(cell).0.is_empty(),
        Role::Mac => |cell| !macs_in(cell).0.is_empty(),
        Role::Level => |cell| level_of(cell).is_some(),
        _ => return true,
    };
    let mut said = cells.iter().filter(|cell| !is_unassigned(cell)).peekable();
    said.peek().is_none() || said.any(|cell| usable(cell))
}

/// How a column came to be read the way it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Basis {
    /// The header names it.
    Title,
    /// Its cells are what the role holds.
    Content,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reading {
    role: Role,
    basis: Basis,
}

/// Work out what each column holds: by its title first, and for the two
/// that identify a device, by content where no title names one. `cells`
/// is the table by column.
fn read_columns(titles: Option<&[String]>, cells: &[Vec<&str>]) -> Vec<Option<Reading>> {
    let title = |at: usize| titles.and_then(|t| t.get(at)).map_or("", String::as_str);
    let mut columns: Vec<Option<Reading>> = cells
        .iter()
        .enumerate()
        .map(|(at, cells)| {
            let role = Role::named(title(at))?;
            let basis = Basis::Title;
            confirmed(role, cells).then_some(Reading { role, basis })
        })
        .collect();
    let by_content: [(Role, CellTest); 2] =
        [(Role::Address, is_address_cell), (Role::Mac, is_mac_cell)];
    for (role, test) in by_content {
        if columns.iter().flatten().any(|known| known.role == role) {
            continue;
        }
        let basis = Basis::Content;
        for (at, column) in columns.iter_mut().enumerate() {
            // A column called `Host` or `Name` holds addresses often enough
            // to be looked at too.
            let named_host =
                role == Role::Address && column.is_some_and(|known| known.role == Role::Hostname);
            let open = column.is_none() || named_host;
            if open && !is_other_address(title(at)) && mostly(&cells[at], test) {
                *column = Some(Reading { role, basis });
            }
        }
    }
    // Without a header nothing says which column names the device. A
    // single column of names is taken for it; with two there is no telling
    // which.
    if titles.is_none() {
        let names: Vec<usize> = (0..cells.len())
            .filter(|&at| columns[at].is_none() && holds_names(&cells[at]))
            .collect();
        if let [at] = names[..] {
            let (role, basis) = (Role::Hostname, Basis::Content);
            columns[at] = Some(Reading { role, basis });
        }
    }
    columns
}

/// A delimiter and how well it splits the text into a table.
struct Sniffed {
    delimiter: u8,
    /// The column count most lines agree on.
    columns: usize,
    /// How many of the sampled lines have that many columns.
    agreeing: usize,
    /// How many lines were looked at, from the first of those on.
    sampled: usize,
}

/// The number of cells `delimiter` splits a line into, not counting the
/// ones inside a quoted cell.
fn columns_in(line: &str, delimiter: u8) -> usize {
    let mut quoted = false;
    let mut columns = 1;
    for byte in line.bytes() {
        if byte == b'"' {
            quoted = !quoted;
        } else if byte == delimiter && !quoted {
            columns += 1;
        }
    }
    columns
}

fn tally(sample: &[&str], delimiter: u8) -> Option<Sniffed> {
    let counts: Vec<usize> = sample
        .iter()
        .map(|line| columns_in(line, delimiter))
        .collect();
    let agreeing_on = |count: usize| counts.iter().filter(|&&other| other == count).count();
    let (agreeing, columns) = counts
        .iter()
        .filter(|&&count| count >= 2)
        .map(|&count| (agreeing_on(count), count))
        .max()?;
    // A title or a date above the table is not held against it.
    let above = counts.iter().position(|&count| count == columns)?;
    Some(Sniffed {
        delimiter,
        columns,
        agreeing,
        sampled: counts.len() - above,
    })
}

/// The delimiter a first line of `sep=;` declares, and the text after that
/// line. Excel writes and honours it.
fn declared_delimiter(text: &str) -> Option<(u8, &str)> {
    let (first, rest) = text.split_once('\n')?;
    let first = first.trim();
    let delimiter = *first.as_bytes().get(4)?;
    let declares = first.len() == 5
        && first.get(..4)?.eq_ignore_ascii_case("sep=")
        && delimiter.is_ascii()
        && delimiter != b'"';
    declares.then_some((delimiter, rest))
}

/// Work out the delimiter: the one that splits the most of the first lines
/// into the same number of columns, two or more. A semicolon file with
/// decimal commas has a comma on most lines too, but not on its header;
/// where two delimiters tie, the one that makes more columns wins.
fn sniff(text: &str) -> Option<(&str, Sniffed)> {
    let declared = declared_delimiter(text);
    let (candidates, body) = match declared {
        Some((delimiter, rest)) => (vec![delimiter], rest),
        None => (DELIMITERS.to_vec(), text),
    };
    let sample: Vec<&str> = body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .take(SNIFF_LINES)
        .collect();
    let mut best: Option<Sniffed> = None;
    for delimiter in candidates {
        let Some(found) = tally(&sample, delimiter) else {
            continue;
        };
        let better = best
            .as_ref()
            .is_none_or(|best| (found.agreeing, found.columns) > (best.agreeing, best.columns));
        if better {
            best = Some(found);
        }
    }
    Some((body, best?))
}

/// Split the text into records of cells, each trimmed and with the line
/// breaks of a quoted cell collapsed. Blank records are dropped, and with
/// them the ruler under the header of a Markdown table.
fn records(text: &str, delimiter: u8) -> (Vec<Vec<String>>, usize) {
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .has_headers(false)
        .trim(csv::Trim::All)
        .from_reader(text.as_bytes());
    let mut rows = Vec::new();
    let mut unreadable = 0;
    for record in reader.records() {
        let Ok(record) = record else {
            unreadable += 1;
            continue;
        };
        let cells: Vec<String> = record.iter().map(squeeze).collect();
        let is_rule = |cell: &String| cell.chars().all(|c| matches!(c, '-' | ':' | '='));
        if !cells.iter().all(is_rule) {
            rows.push(cells);
        }
    }
    (rows, unreadable)
}

/// Names for a sentence: the first few, and how many more there are.
fn listed(names: &[String]) -> String {
    let shown = names[..names.len().min(LISTED)].join(", ");
    match names.len().saturating_sub(LISTED) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// A delimited file taken apart.
struct Table {
    /// The column titles as written. `None` when the first row is already
    /// a device.
    titles: Option<Vec<String>>,
    /// What each column was understood to hold; `None` for the ignored.
    columns: Vec<Option<Reading>>,
    /// The rows under the header.
    rows: Vec<Vec<String>>,
    /// How many cells of each column say something.
    filled: Vec<usize>,
    /// Records the CSV parser gave up on.
    unreadable: usize,
    /// How well the delimiter splits the first lines.
    sniffed: Sniffed,
    several_locations: bool,
}

impl Table {
    /// Take `text` apart. `None` when no delimiter splits it into columns.
    fn parse(text: &str) -> Option<Self> {
        // The caller decodes, but a byte-order mark it left in would end
        // up in the first title.
        let (body, sniffed) = sniff(text.trim_start_matches('\u{feff}'))?;
        let (mut records, unreadable) = records(body, sniffed.delimiter);
        // An export may put a title or a date above the table. The table
        // starts at the first row that fills at least half its columns.
        let filled = |row: &Vec<String>| row.iter().filter(|cell| !cell.is_empty()).count();
        let start = records
            .iter()
            .position(|row| filled(row) >= 2 && filled(row) * 2 >= sniffed.columns)?;
        let mut rows = records.split_off(start);
        // A first row that holds an address is a device, not a header.
        let headless = rows[0]
            .iter()
            .any(|cell| is_address_cell(cell) || is_mac_cell(cell));
        let titles = (!headless).then(|| rows.remove(0));
        let width = rows.iter().chain(&titles).map(Vec::len).max().unwrap_or(0);
        let cells = by_column(&rows, width);
        let columns = read_columns(titles.as_deref(), &cells);
        let filled = cells.iter().map(Vec::len).collect();
        let locations = columns
            .iter()
            .flatten()
            .filter(|reading| reading.role == Role::Location)
            .count();
        Some(Self {
            titles,
            columns,
            rows,
            filled,
            unreadable,
            sniffed,
            several_locations: locations > 1,
        })
    }

    /// Whether the text is a table at all: the delimiter splits at least
    /// half of its lines the same way. Prose with a comma here and there
    /// does not get that far, whatever one of its lines happens to hold.
    fn is_tabular(&self) -> bool {
        self.sniffed.agreeing * 2 >= self.sniffed.sampled
    }

    /// Whether the text is a table beyond doubt, whatever is in it: the
    /// delimiter splits nearly every line the same way, and at least two
    /// of the columns are filled in. Source code fails the second test: a
    /// semicolon or a comma ends most of its lines, and the "column" after
    /// it is empty.
    fn is_regular(&self) -> bool {
        let populated = self
            .filled
            .iter()
            .filter(|&&filled| filled > 0 && filled * 2 >= self.rows.len())
            .count();
        let (agreeing, sampled) = (self.sniffed.agreeing, self.sniffed.sampled);
        agreeing >= 3 && agreeing * 5 >= sampled * 4 && populated >= 2
    }

    /// The titles, when every one of them reads as a title. A first row of
    /// numbers is data that happens to hold no address.
    fn plausible_titles(&self) -> Option<Vec<String>> {
        let titles = self.titles.as_ref()?.iter();
        let named: Vec<String> = titles.filter(|title| !title.is_empty()).cloned().collect();
        let worded = |title: &String| title == "#" || title.contains(char::is_alphabetic);
        named
            .iter()
            .all(|title| is_title(title) && worded(title))
            .then_some(named)
    }

    /// Whether a row gives an address or a MAC to know its device by.
    fn locates(&self, row: &[String]) -> bool {
        self.device_of(row)
            .is_some_and(|device| !device.addresses.is_empty() || !device.macs.is_empty())
    }

    /// What to call a column: its title, or its position when it has none.
    fn title(&self, at: usize) -> String {
        self.titles
            .as_ref()
            .and_then(|titles| titles.get(at))
            .filter(|title| !title.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("column {}", at + 1))
    }

    fn has(&self, wanted: &[Role]) -> bool {
        self.columns
            .iter()
            .flatten()
            .any(|reading| wanted.contains(&reading.role))
    }

    /// What a cell says, as the value of a claim. Most cells are kept as
    /// written; the ones other code compares are normalised.
    fn values_of(&self, at: usize, role: Role, cell: &str, addresses: &[IpAddr]) -> Vec<String> {
        match role {
            Role::Level => level_of(cell).into_iter().collect(),
            Role::Vlan => vlans_in(cell),
            Role::Subnet => subnets_in(cell, addresses),
            // `B2` alone says little once `Site` and `Room` sit beside it.
            Role::Location if self.several_locations => {
                vec![format!("{}: {cell}", self.title(at))]
            }
            _ => vec![cell.to_string()],
        }
    }

    /// The device a row describes. `None` when the row has no address, MAC
    /// or name to know it by, or when the only address it gives belongs to
    /// no device.
    fn device_of(&self, row: &[String]) -> Option<Device> {
        let mut device = Device::default();
        let said = || {
            row.iter()
                .zip(&self.columns)
                .enumerate()
                .filter_map(|(at, (cell, reading))| Some((at, cell.as_str(), (*reading)?.role)))
                .filter(|(_, cell, _)| !is_blank(cell))
                // Where a device has no name, lists put its address in the
                // name column. An address is an address wherever it stands.
                .map(|(at, cell, role)| match role {
                    Role::Hostname if is_address_cell(cell) => (at, cell, Role::Address),
                    _ => (at, cell, role),
                })
        };
        // Addresses first: a netmask in another column needs the address
        // it applies to.
        let mut rejected = 0;
        for (_, cell, role) in said() {
            match role {
                Role::Address => rejected += add_addresses(&mut device, cell),
                Role::Mac => {
                    for mac in macs_in(cell).0 {
                        if !is_shared_mac(mac) {
                            device.add_mac(mac);
                        }
                    }
                }
                _ => {}
            }
        }
        // A row for `localhost` or for a subnet has an address, and the
        // address says it is no device. Its name does not make it one.
        if rejected > 0 && device.addresses.is_empty() && device.macs.is_empty() {
            return None;
        }
        for (at, cell, role) in said() {
            let Some((kind, confidence)) = role.evidence() else {
                continue;
            };
            for value in self.values_of(at, role, cell, &device.addresses) {
                device.claim(Claim::new(kind, value, confidence));
            }
        }
        device.is_identifiable().then_some(device)
    }

    /// One sentence on which columns were read, as what, and which were
    /// not.
    fn describe(&self) -> String {
        let (mut read, mut ignored) = (Vec::new(), Vec::new());
        for (at, reading) in self.columns.iter().enumerate() {
            let title = self.title(at);
            let Some(Reading { role, basis }) = reading else {
                // A column with no title and nothing in it (the edges of a
                // Markdown table) is not worth a mention.
                let titled = self.titles.as_ref().and_then(|titles| titles.get(at));
                if titled.is_some_and(|title| !title.is_empty()) || self.filled[at] > 0 {
                    ignored.push(title);
                }
                continue;
            };
            let label = role.label();
            read.push(match basis {
                Basis::Title if normalise(&title) == normalise(label) => title,
                Basis::Content if self.titles.is_some() => {
                    format!("{title} ({label}, going by what it holds)")
                }
                _ => format!("{title} ({label})"),
            });
        }
        let lead = if self.titles.is_some() {
            ""
        } else {
            "The file has no header row, so its columns were recognised by what they hold. "
        };
        let tail = if ignored.is_empty() {
            String::new()
        } else {
            format!(" Ignored: {}.", listed(&ignored))
        };
        format!("{lead}Read columns: {}.{tail}", read.join(", "))
    }
}

/// `Ok` when `text` is a device table. `Err(Some(reason))` when it is a
/// table but not one that can be read as devices, with a sentence for the
/// user; `Err(None)` when it is not a table at all.
///
/// This is the last detector tried, so it sees every text file nothing
/// else claimed, and it asks for proof. An inventory is a table (its
/// delimiter splits at least half the lines the same way) with a column
/// for addresses or MACs and at least one row that has one. Without
/// addresses, the text is only called a table when it is one beyond doubt,
/// which prose, logs and source code are not.
pub fn looks_like(text: &str) -> Result<(), Option<String>> {
    let Some(table) = Table::parse(text) else {
        return Err(None);
    };
    let keyed = table.has(&[Role::Address, Role::Mac]);
    if keyed && table.is_tabular() && table.rows.iter().any(|row| table.locates(row)) {
        return Ok(());
    }
    let titles = table.plausible_titles();
    if keyed && table.rows.is_empty() {
        // A header that names an address column, and nothing under it.
        return Err(titles.map(|titles| {
            format!(
                "This is a device table with only a header row ({}), so it lists no devices.",
                listed(&titles)
            )
        }));
    }
    if !table.is_regular() {
        return Err(None);
    }
    let what = match titles {
        Some(titles) => format!("a table (columns: {})", listed(&titles)),
        None => format!("a table of {} columns", table.columns.len()),
    };
    Err(Some(format!(
        "This is {what}, but none of its columns holds IP or MAC addresses, so its rows cannot \
         be matched to devices."
    )))
}

/// Read an inventory. A row with nothing to know a device by (no address,
/// no MAC, no name), and a row for an address that is no device's (a
/// subnet, the loopback address), is counted in `skipped.empty`. A row with
/// a name alone is still a device.
///
/// The only error is text that is no such table: nothing splits it into
/// columns, or none of its columns holds addresses, MACs or names.
pub fn read(text: &str) -> Result<Survey, CoreError> {
    let table = Table::parse(text).ok_or_else(|| {
        CoreError::Parse(
            "not readable as an asset inventory: no comma, semicolon, tab or | splits it into \
             columns"
                .into(),
        )
    })?;
    if !table.has(&[Role::Address, Role::Mac, Role::Hostname]) {
        return Err(CoreError::Parse(
            "not readable as an asset inventory: no column holds addresses, MAC addresses or \
             device names"
                .into(),
        ));
    }
    let mut survey = Survey::new(Format::Inventory);
    survey.skipped.unreadable = table.unreadable;
    for row in &table.rows {
        match table.device_of(row) {
            Some(device) => survey.devices.push(device),
            None => survey.skipped.empty += 1,
        }
    }
    survey.notes.push(table.describe());
    Ok(survey)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No claims of a kind.
    const NONE: [&str; 0] = [];

    const NO_ADDRESSES: &str = "This is a table (columns: Name, Cost, Owner), but none of its \
        columns holds IP or MAC addresses, so its rows cannot be matched to devices.";

    fn parse(text: &str) -> Survey {
        read(text).unwrap()
    }

    fn ips(addresses: &[&str]) -> Vec<IpAddr> {
        addresses.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn claims(device: &Device) -> Vec<(&str, &str, f64)> {
        device
            .claims
            .iter()
            .map(|c| (c.kind, c.value.as_str(), c.confidence))
            .collect()
    }

    fn values<'a>(device: &'a Device, kind: &str) -> Vec<&'a str> {
        device
            .claims
            .iter()
            .filter(|c| c.kind == kind)
            .map(|c| c.value.as_str())
            .collect()
    }

    #[test]
    fn reads_a_comma_inventory_and_says_what_it_understood() {
        let text = "\
IP,MAC,Name,Type,Purchase date,Cost
192.168.10.1,00:1b:1b:44:55:66,plc-line1,PLC,2021-03-01,4200
192.168.10.2,00-80-63-01-02-03,sw-cab1,Switch,2019-06-12,900
";
        assert_eq!(looks_like(text), Ok(()));
        let survey = parse(text);
        assert_eq!(survey.format, Format::Inventory);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.skipped.total(), 0);
        assert_eq!(
            survey.notes,
            vec![
                "Read columns: IP (address), MAC, Name (hostname), Type (device type). \
                 Ignored: Purchase date, Cost."
            ]
        );
        let plc = &survey.devices[0];
        assert_eq!(plc.addresses, ips(&["192.168.10.1"]));
        assert_eq!(plc.macs, vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]);
        assert_eq!(
            claims(plc),
            vec![("hostname", "plc-line1", 0.8), ("device-type", "PLC", 0.8)]
        );
        assert_eq!(
            survey.devices[1].macs,
            vec![[0x00, 0x80, 0x63, 0x01, 0x02, 0x03]]
        );
        // Nothing in the format says when or with what it was written.
        assert!(survey.devices.iter().all(|d| d.seen.is_none()));
        assert!(survey.devices.iter().all(|d| !d.is_vantage));
        assert_eq!(survey.run, super::super::Run::default());
        // Saved on Windows.
        let crlf = text.replace('\n', "\r\n");
        assert_eq!(looks_like(&crlf), Ok(()));
        assert_eq!(parse(&crlf), survey);
    }

    #[test]
    fn semicolons_with_decimal_commas() {
        let text = "\
Hostname;IP Address;MAC Address;Vendor;Cost
hmi-1;192.168.10.20;00:1b:1b:aa:bb:01;Example Controls;1250,50
hmi-2;192.168.10.21;00:1b:1b:aa:bb:02;Example Controls;980,00
";
        assert_eq!(looks_like(text), Ok(()));
        let survey = parse(text);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.devices[1].addresses, ips(&["192.168.10.21"]));
        assert_eq!(
            claims(&survey.devices[1]),
            vec![
                ("hostname", "hmi-2", 0.8),
                ("vendor", "Example Controls", 0.8)
            ]
        );
        assert_eq!(
            survey.notes,
            vec![
                "Read columns: Hostname, IP Address (address), MAC Address (MAC), Vendor. \
                 Ignored: Cost."
            ]
        );
        // Every line has a comma and no header to break the tie: the
        // delimiter that makes more columns is the real one.
        let headless = "192.168.10.20;hmi-1;1250,50\n192.168.10.21;hmi-2;980,00\n";
        let survey = parse(headless);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.devices[0].addresses, ips(&["192.168.10.20"]));
    }

    #[test]
    fn quoted_cells_keep_their_delimiters_and_line_breaks() {
        let text = "\
Name,IP,Vendor,Description
plc-1,192.168.10.1,\"Example Controls, Inc.\",\"Main PLC, \"\"line 1\"\"\"
hmi-1,192.168.10.2,Example Controls,\"Panel
by the door\"
";
        assert_eq!(looks_like(text), Ok(()));
        let survey = parse(text);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(
            claims(&survey.devices[0]),
            vec![
                ("hostname", "plc-1", 0.8),
                ("vendor", "Example Controls, Inc.", 0.8),
                ("description", "Main PLC, \"line 1\"", 0.8),
            ]
        );
        assert_eq!(
            values(&survey.devices[1], "description"),
            vec!["Panel by the door"]
        );
    }

    #[test]
    fn tabs_pipes_and_a_declared_delimiter() {
        let mac = vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]];
        let tabbed = "Name\tIP\tMAC\nplc-1\t192.168.10.1\t00:1b:1b:44:55:66\n";
        let survey = parse(tabbed);
        assert_eq!(survey.devices[0].addresses, ips(&["192.168.10.1"]));
        assert_eq!(survey.devices[0].macs, mac);

        // A Markdown table: empty cells at both edges and a ruler.
        let piped = "\
| Name | IP | MAC |
|------|----|-----|
| plc-1 | 192.168.10.1 | 00:1b:1b:44:55:66 |
";
        assert_eq!(looks_like(piped), Ok(()));
        let survey = parse(piped);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(survey.skipped.total(), 0);
        assert_eq!(survey.devices[0].macs, mac);
        assert_eq!(values(&survey.devices[0], "hostname"), vec!["plc-1"]);
        assert_eq!(
            survey.notes,
            vec!["Read columns: Name (hostname), IP (address), MAC."]
        );

        // Excel's `sep=` line, and a title above the header.
        let declared = "\
sep=;
Asset register;;;
;;;
Name;IP;MAC;Type
plc-1;192.168.10.1;00:1b:1b:44:55:66;PLC
";
        assert_eq!(looks_like(declared), Ok(()));
        let survey = parse(declared);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(survey.skipped.total(), 0);
        assert_eq!(
            claims(&survey.devices[0]),
            vec![("hostname", "plc-1", 0.8), ("device-type", "PLC", 0.8)]
        );

        // Several lines above a table of one row.
        let titled = "\
Asset register
Exported 2026-12-03
Plant North

Name,IP
plc-1,192.168.10.1
";
        assert_eq!(looks_like(titled), Ok(()));
        let survey = parse(titled);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(values(&survey.devices[0], "hostname"), vec!["plc-1"]);
    }

    #[test]
    fn a_file_without_a_header_is_read_by_content() {
        let text = "\
192.168.10.1,00:1b:1b:44:55:66,plc-line1,PLC
192.168.10.2,00:80:63:01:02:03,sw-cab1,Switch
192.168.10.3,00:1b:1b:44:55:67,plc-line2,PLC
";
        assert_eq!(looks_like(text), Ok(()));
        let survey = parse(text);
        assert_eq!(survey.devices.len(), 3, "the first row is a device");
        assert_eq!(survey.devices[0].addresses, ips(&["192.168.10.1"]));
        assert_eq!(
            survey.devices[0].macs,
            vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]
        );
        // The types repeat, so the names are the one column of names.
        assert_eq!(
            claims(&survey.devices[2]),
            vec![("hostname", "plc-line2", 0.8)]
        );
        assert_eq!(
            survey.notes,
            vec![
                "The file has no header row, so its columns were recognised by what they \
                 hold. Read columns: column 1 (address), column 2 (MAC), column 3 (hostname). \
                 Ignored: column 4."
            ]
        );

        // Two columns that could both be names: neither is taken.
        let ambiguous = "192.168.10.1,plc-line1,PLC\n192.168.10.2,sw-cab1,Switch\n";
        let survey = parse(ambiguous);
        assert_eq!(survey.devices.len(), 2);
        assert!(survey.devices.iter().all(|d| d.claims.is_empty()));
    }

    #[test]
    fn unknown_titles_fall_back_to_content_for_addresses_and_macs() {
        let text = "\
Gerät;IP-Adresse;MAC-Adresse;Vendor;Gateway
Steuerung 1;192.168.10.1;00:1b:1b:44:55:66;Example Controls;192.168.10.254
Schaltschrank 2;192.168.10.2;00:80:63:01:02:03;Example Networks;192.168.10.254
";
        assert_eq!(looks_like(text), Ok(()));
        let survey = parse(text);
        assert_eq!(survey.devices.len(), 2);
        let first = &survey.devices[0];
        // The gateway is full of addresses, but none is the device's.
        assert_eq!(first.addresses, ips(&["192.168.10.1"]));
        assert_eq!(first.macs, vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]);
        // A column the header does name keeps its meaning.
        assert_eq!(claims(first), vec![("vendor", "Example Controls", 0.8)]);
        assert_eq!(
            survey.notes,
            vec![
                "Read columns: IP-Adresse (address, going by what it holds), MAC-Adresse (MAC, \
                 going by what it holds), Vendor. Ignored: Gerät, Gateway."
            ]
        );

        // One of the two named, the other found.
        let mixed = "Name;IP-Adresse;MAC\nplc-1;192.168.10.1;00:1b:1b:44:55:66\n";
        let survey = parse(mixed);
        assert_eq!(survey.devices[0].addresses, ips(&["192.168.10.1"]));
        assert_eq!(survey.devices[0].macs.len(), 1);
    }

    #[test]
    fn gateway_and_dns_columns_are_not_the_device() {
        let text = "\
Name,IP,Default Gateway,DNS
plc-1,192.168.10.1,192.168.10.254,192.168.10.53
";
        let survey = parse(text);
        assert_eq!(survey.devices[0].addresses, ips(&["192.168.10.1"]));
        assert_eq!(
            survey.notes,
            vec!["Read columns: Name (hostname), IP (address). Ignored: Default Gateway, DNS."]
        );
        // Nor when they are the only addresses in the file.
        let text =
            "Name,Default GW\nplc-1,192.168.10.254\nplc-2,192.168.10.254\nplc-3,192.168.10.254\n";
        assert!(matches!(looks_like(text), Err(Some(_))));
    }

    #[test]
    fn a_name_column_that_holds_addresses_is_read_as_addresses() {
        let text = "Host,Type\n192.168.10.1,PLC\n192.168.10.2,Switch\n";
        assert_eq!(looks_like(text), Ok(()));
        let survey = parse(text);
        assert_eq!(survey.devices[1].addresses, ips(&["192.168.10.2"]));
        assert_eq!(
            claims(&survey.devices[1]),
            vec![("device-type", "Switch", 0.8)]
        );
        assert_eq!(
            survey.notes,
            vec!["Read columns: Host (address, going by what it holds), Type (device type)."]
        );

        // An address standing in for a missing name, beside real names.
        let mixed = "\
Name,IP
plc-1,192.168.10.1
192.168.10.2,192.168.10.2
192.168.10.3,
";
        let survey = parse(mixed);
        assert_eq!(claims(&survey.devices[0]), vec![("hostname", "plc-1", 0.8)]);
        assert_eq!(survey.devices[1].addresses, ips(&["192.168.10.2"]));
        assert_eq!(claims(&survey.devices[1]), vec![]);
        assert_eq!(survey.devices[2].addresses, ips(&["192.168.10.3"]));
        assert_eq!(claims(&survey.devices[2]), vec![]);
    }

    #[test]
    fn address_cells_with_several_addresses_prefixes_and_fillers() {
        let text = "\
Name,IP,Mgmt IP,MAC
plc-1,\"192.168.10.5/24, 192.168.11.5\",10.0.0.5,00:1b:1b:44:55:66
plc-2,192.168.10.6/192.168.10.7,,00:1b:1b:44:55:67 00:1b:1b:44:55:68
plc-3,192.168.10.8/255.255.255.0,n/a,-
laptop-7,DHCP,,
,n/a,-,unknown
spare,tbd,unknown,
,127.0.0.1,,ff:ff:ff:ff:ff:ff
";
        let survey = parse(text);
        assert_eq!(survey.devices.len(), 5);
        // A row of fillers, and one whose address and MAC name no device.
        assert_eq!(survey.skipped.empty, 2);

        let first = &survey.devices[0];
        assert_eq!(
            first.addresses,
            ips(&["192.168.10.5", "192.168.11.5", "10.0.0.5"]),
            "every address column, in column order"
        );
        assert_eq!(values(first, "subnet"), vec!["192.168.10.0/24"]);
        assert_eq!(values(first, "hostname"), vec!["plc-1"]);

        let second = &survey.devices[1];
        assert_eq!(second.addresses, ips(&["192.168.10.6", "192.168.10.7"]));
        assert_eq!(
            second.macs,
            vec![
                [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x67],
                [0x00, 0x1b, 0x1b, 0x44, 0x55, 0x68]
            ]
        );
        assert_eq!(values(second, "subnet"), NONE);

        let third = &survey.devices[2];
        assert_eq!(third.addresses, ips(&["192.168.10.8"]));
        assert_eq!(values(third, "subnet"), vec!["192.168.10.0/24"]);
        assert_eq!(third.macs, Vec::<[u8; 6]>::new());

        // Known by name alone.
        for (index, name) in [(3, "laptop-7"), (4, "spare")] {
            let device = &survey.devices[index];
            assert_eq!(device.addresses, ips(&[]));
            assert_eq!(device.macs, Vec::<[u8; 6]>::new());
            assert_eq!(claims(device), vec![("hostname", name, 0.8)]);
        }
    }

    #[test]
    fn a_network_in_an_address_column_is_not_a_device() {
        let text = "\
Name,IP
control-net,192.168.10.0/24
uplink,192.168.20.0/31
plc-1,192.168.10.1/24
host-route,192.168.10.9/32
";
        let survey = parse(text);
        // The row for the subnet is no device, name or not.
        assert_eq!(survey.skipped.empty, 1);
        assert_eq!(survey.devices.len(), 3);
        // Both ends of a /31 are hosts.
        assert_eq!(survey.devices[0].addresses, ips(&["192.168.20.0"]));
        assert_eq!(survey.devices[1].addresses, ips(&["192.168.10.1"]));
        assert_eq!(values(&survey.devices[1], "subnet"), ["192.168.10.0/24"]);
        // A /32 is an address, and says nothing about its subnet.
        assert_eq!(survey.devices[2].addresses, ips(&["192.168.10.9"]));
        assert_eq!(values(&survey.devices[2], "subnet"), NONE);

        // Likewise a row for the loopback address.
        let survey = parse("Name,IP\nlocalhost,127.0.0.1\nplc-1,192.168.10.1\n");
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(survey.skipped.empty, 1);
    }

    #[test]
    fn every_kind_of_column_becomes_its_claim() {
        // Title and cell, column by column.
        let columns = [
            ("Hostname", "plc-1"),
            ("IP", "192.168.10.1"),
            ("Vendor", "Example Controls"),
            ("Model", "EC-500"),
            ("OS", "ExampleOS 2"),
            ("Firmware", "4.1.2"),
            ("Serial", "SN-0001"),
            ("Role", "Line 1 controller"),
            ("Type", "PLC"),
            ("Purdue Level", "Level 1"),
            ("Site", "Plant North"),
            ("Building", "B2"),
            ("Notes", "Replaced in 2024"),
            ("VLAN", "VLAN 10"),
            ("Subnet", "255.255.255.0"),
            ("Owner", "Controls team"),
        ];
        let titles: Vec<&str> = columns.iter().map(|(title, _)| *title).collect();
        let cells: Vec<&str> = columns.iter().map(|(_, cell)| *cell).collect();
        let survey = parse(&format!("{}\n{}\n", titles.join(","), cells.join(",")));
        assert_eq!(
            claims(&survey.devices[0]),
            vec![
                ("hostname", "plc-1", 0.8),
                ("vendor", "Example Controls", 0.8),
                ("model", "EC-500", 0.8),
                ("os", "ExampleOS 2", 0.7),
                ("firmware", "4.1.2", 0.7),
                ("serial", "SN-0001", 0.9),
                ("role", "Line 1 controller", 0.8),
                ("device-type", "PLC", 0.8),
                ("purdue-level", "1", 0.8),
                // Two location columns: each value says which it is.
                ("location", "Site: Plant North", 0.8),
                ("location", "Building: B2", 0.8),
                ("description", "Replaced in 2024", 0.8),
                ("vlan", "10", 0.8),
                ("subnet", "192.168.10.0/24", 0.8),
                ("contact", "Controls team", 0.8),
            ]
        );
        assert_eq!(
            survey.notes,
            vec![
                "Read columns: Hostname, IP (address), Vendor, Model, OS (operating system), \
                 Firmware, Serial (serial number), Role, Type (device type), Purdue Level, Site \
                 (location), Building (location), Notes (description), VLAN, Subnet, Owner \
                 (contact)."
            ]
        );

        // A single location column is kept as written.
        let survey = parse("Name,IP,Location\nplc-1,192.168.10.1,Cabinet 4\n");
        assert_eq!(values(&survey.devices[0], "location"), vec!["Cabinet 4"]);
    }

    #[test]
    fn synonyms_ignore_case_spacing_and_punctuation() {
        for (title, role) in [
            ("IP Address", Role::Address),
            ("ip_address", Role::Address),
            ("Mgmt-IP", Role::Address),
            ("IPv6", Role::Address),
            ("MAC address", Role::Mac),
            ("Physical Address", Role::Mac),
            ("Asset Tag", Role::AssetTag),
            ("FQDN", Role::Hostname),
            ("Manufacturer", Role::Vendor),
            ("Order number", Role::Model),
            ("Operating System", Role::Os),
            ("SW Version", Role::Firmware),
            ("S/N", Role::Serial),
            ("Function", Role::Function),
            ("Device Type", Role::DeviceType),
            ("Purdue", Role::Level),
            ("Rack", Role::Location),
            ("Remarks", Role::Description),
            ("VLAN ID", Role::Vlan),
            ("Netmask", Role::Subnet),
            ("Responsible", Role::Contact),
        ] {
            assert_eq!(Role::named(title), Some(role), "{title}");
        }
        for title in [
            "Gateway",
            "Default Gateway",
            "DNS",
            "DNS server",
            "Broadcast",
            "Cost",
            "",
        ] {
            assert_eq!(Role::named(title), None, "{title}");
        }
    }

    #[test]
    fn purdue_levels_become_one_digit() {
        for (cell, level) in [
            ("2", "2"),
            ("L2", "2"),
            ("Level 2", "2"),
            ("level 0", "0"),
            ("Lvl 5", "5"),
            ("Purdue Level 1", "1"),
            ("3.5", "3"),
            ("Level 3,5", "3"),
            ("2 - Supervisory", "2"),
            ("3.5 (DMZ)", "3"),
        ] {
            assert_eq!(level_of(cell).as_deref(), Some(level), "{cell}");
        }
        for cell in [
            "6",
            "12",
            "25",
            "3/4",
            "DMZ",
            "2nd floor",
            "Line 2",
            "low",
            "",
        ] {
            assert_eq!(level_of(cell), None, "{cell}");
        }
        // A column called Level that holds storeys is not Purdue levels.
        let survey = parse("Name,IP,Level\nplc-1,192.168.10.1,Ground\nplc-2,192.168.10.2,First\n");
        assert_eq!(values(&survey.devices[0], "purdue-level"), NONE);
        assert_eq!(
            survey.notes,
            vec!["Read columns: Name (hostname), IP (address). Ignored: Level."]
        );
    }

    #[test]
    fn vlans_and_subnets_are_normalised() {
        assert_eq!(vlans_in("10"), vec!["10"]);
        assert_eq!(vlans_in("VLAN 10"), vec!["10"]);
        assert_eq!(vlans_in("Vlan10"), vec!["10"]);
        assert_eq!(vlans_in("10, 20"), vec!["10", "20"]);
        assert_eq!(vlans_in("010"), vec!["10"]);
        assert_eq!(vlans_in("Control"), vec!["Control"]);
        assert_eq!(vlans_in("VLAN 4095"), vec!["VLAN 4095"]);

        let own = ips(&["192.168.10.77"]);
        let none: Vec<String> = Vec::new();
        assert_eq!(subnets_in("192.168.10.0/24", &[]), vec!["192.168.10.0/24"]);
        assert_eq!(subnets_in("192.168.10.77/24", &[]), vec!["192.168.10.0/24"]);
        assert_eq!(subnets_in("10.0.0.0/255.255.0.0", &[]), vec!["10.0.0.0/16"]);
        assert_eq!(subnets_in("fd00:10::/64", &[]), vec!["fd00:10::/64"]);
        assert_eq!(subnets_in("/26", &own), vec!["192.168.10.64/26"]);
        assert_eq!(subnets_in("24", &own), vec!["192.168.10.0/24"]);
        assert_eq!(subnets_in("255.255.255.0", &own), vec!["192.168.10.0/24"]);
        // No address to apply a mask to, a name, an address with no length,
        // a network's number.
        assert_eq!(subnets_in("255.255.255.0", &[]), none);
        assert_eq!(subnets_in("OT network", &own), none);
        assert_eq!(subnets_in("192.168.10.0", &own), none);
        assert_eq!(subnets_in("2", &own), none);
    }

    #[test]
    fn a_table_without_address_columns_says_so() {
        let text = "\
Name,Cost,Owner
Pump skid,1200,Maintenance
Valve rack,800,Maintenance
Panel,450,Operations
";
        assert_eq!(looks_like(text), Err(Some(NO_ADDRESSES.to_string())));
        assert_eq!(
            super::super::sniff(text.as_bytes(), Some("csv")),
            Err(NO_ADDRESSES.to_string())
        );

        // `Address` over street addresses is not an address column, and
        // telephone numbers are not MACs.
        let contacts = "\
Name,Address,Phone
Pump house,12 Example Road,555-0100
Valve house,14 Example Road,555-0101
Gate house,16 Example Road,004712345678
";
        let reason = looks_like(contacts).unwrap_err().unwrap();
        assert!(reason.contains("columns: Name, Address, Phone"), "{reason}");

        // A column called IP with no address in it is not enough.
        let unaddressed = "Name,IP\nplc-1,DHCP\nplc-2,DHCP\nplc-3,DHCP\n";
        let reason = looks_like(unaddressed).unwrap_err().unwrap();
        assert!(reason.contains("columns: Name, IP"), "{reason}");

        // A first row of numbers is not a row of titles.
        let reason = looks_like("1,2,3\n4,5,6\n7,8,9\n").unwrap_err().unwrap();
        assert!(reason.contains("a table of 3 columns"), "{reason}");

        // A header and nothing under it.
        let reason = looks_like("IP,MAC,Name\n").unwrap_err().unwrap();
        assert!(
            reason.contains("only a header row (IP, MAC, Name)"),
            "{reason}"
        );
    }

    #[test]
    fn prose_logs_and_code_are_not_tables() {
        let prose = "\
Meeting notes
Bring the laptop, the cables and the spare switch.
We start at nine; lunch is at noon.
The gateway is 192.168.10.254, the laptop is 192.168.10.50.
";
        assert_eq!(looks_like(prose), Err(None));
        let reason = super::super::sniff(prose.as_bytes(), Some("txt")).unwrap_err();
        assert!(reason.contains("purdungeon reads"), "{reason}");

        let log = "\
2026-12-03 10:00:01 INFO  service started
2026-12-03 10:00:02 WARN  disk at 91%
2026-12-03 10:00:03 INFO  client 192.168.10.50 connected
";
        assert_eq!(looks_like(log), Err(None));

        let code = "\
fn main() {
    let x = vec![1, 2, 3];
    let (a, b) = (x[0], x[1]);
    println!(\"{}, {}\", a, b);
}
";
        assert_eq!(looks_like(code), Err(None));

        let c = "\
#include <stdio.h>
int main(void) {
    int total = 0;
    for (int i = 0; i < 10; i++) {
        total += i;
    }
    printf(\"%d\\n\", total);
    return 0;
}
";
        assert_eq!(looks_like(c), Err(None));

        // A script with `IP` and `ip` standing where a title could.
        let script = "\
_arguments -C \\
  '--bind-server=[reply from an IP address]:{ssh|any|IP}' \\
  -+{rv,ls,j,ss,ptab,ip,tr} \\
  '--client[run the client helper]:_command_names -e' \\
  '--local[run locally]' && ret=0
";
        assert_eq!(looks_like(script), Err(None));
        // Lines that end in a delimiter are not rows of two columns.
        let declarations = "\
use std::collections::HashMap;
use std::net::IpAddr;
pub const HOSTNAME: &str = \"hostname\";
pub const ADDRESS: &str = \"address\";
pub const VENDOR: &str = \"vendor\";
pub const MODEL: &str = \"model\";
";
        assert_eq!(looks_like(declarations), Err(None));
        assert_eq!(looks_like("192.168.10.1\n192.168.10.2\n"), Err(None));
        assert_eq!(looks_like(""), Err(None));
    }

    #[test]
    fn the_start_of_a_file_is_enough_to_recognise_it() {
        // As the detector hands it over: cut off in the middle of a record.
        let text = "\
Name,IP,MAC
plc-1,192.168.10.1,00:1b:1b:44:55:66
plc-2,192.168.10.2,00:1b:1b:4";
        assert_eq!(looks_like(text), Ok(()));
        assert_eq!(
            super::super::sniff(text.as_bytes(), None),
            Ok(Format::Inventory)
        );
    }

    #[test]
    fn text_that_is_no_table_is_refused() {
        let error = read("Meeting notes\nBring the laptop.\n").unwrap_err();
        assert!(matches!(error, CoreError::Parse(_)), "{error}");
        assert!(
            error.to_string().contains("splits it into columns"),
            "{error}"
        );

        let error = read("Cost,Year\n100,2020\n200,2021\n").unwrap_err();
        assert!(error.to_string().contains("no column holds"), "{error}");

        // Names alone are enough to read by, though not to be recognised by.
        let survey = parse("Name,Cost,Owner\nPump skid,1200,Maintenance\n");
        assert_eq!(
            claims(&survey.devices[0]),
            vec![
                ("hostname", "Pump skid", 0.8),
                ("contact", "Maintenance", 0.8)
            ]
        );
    }
}
