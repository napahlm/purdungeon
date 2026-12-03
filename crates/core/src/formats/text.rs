//! What the text readers share: decoding whatever encoding a file arrived
//! in, and reading the MAC addresses, addresses and dates tools print.

use std::borrow::Cow;
use std::net::IpAddr;

/// Decode a text file. Tools write UTF-8, but a table redirected to a file
/// from Windows `PowerShell` arrives as UTF-16 with a byte-order mark, and a
/// spreadsheet export may carry a UTF-8 one. Bytes that are not valid text
/// become U+FFFD rather than an error: one stray byte in a banner must not
/// cost the rest of the file.
#[must_use]
pub fn decode(bytes: &[u8]) -> Cow<'_, str> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return Cow::Owned(decode_utf16(rest, u16::from_le_bytes));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return Cow::Owned(decode_utf16(rest, u16::from_be_bytes));
    }
    String::from_utf8_lossy(bytes)
}

fn decode_utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let units = bytes.chunks_exact(2).map(|pair| unit([pair[0], pair[1]]));
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Whether `bytes` start with a UTF-16 byte-order mark.
#[must_use]
pub fn is_utf16(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF])
}

/// A MAC address in any of the spellings tools use: `00:1b:1b:aa:bb:cc`,
/// `00-1B-1B-AA-BB-CC` (Windows), `001b.1baa.bbcc` (Cisco), `001B1BAABBCC`
/// (SNMP), and BSD's unpadded `0:1b:1b:a:bb:cc`.
#[must_use]
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let text = text.trim();
    let mut out = [0u8; 6];
    if text.contains(':') || text.contains('-') {
        let mut parts = text.split([':', '-']);
        for slot in &mut out {
            let part = parts.next()?;
            if part.is_empty() || part.len() > 2 {
                return None;
            }
            *slot = u8::from_str_radix(part, 16).ok()?;
        }
        return parts.next().is_none().then_some(out);
    }
    let digits: String = text.chars().filter(|c| *c != '.').collect();
    let dotted_ok = !text.contains('.') || text.split('.').all(|group| group.len() == 4);
    if digits.len() != 12 || !dotted_ok || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// MAC addresses that name no single device: broadcast, multicast, all
/// zeroes, and the virtual addresses first-hop redundancy protocols share
/// between routers (VRRP, HSRP, GLBP).
#[must_use]
pub fn is_shared_mac(mac: &[u8; 6]) -> bool {
    const VIRTUAL_PREFIXES: &[&[u8]] = &[
        &[0x00, 0x00, 0x5e, 0x00, 0x01], // VRRP IPv4
        &[0x00, 0x00, 0x5e, 0x00, 0x02], // VRRP IPv6
        &[0x00, 0x00, 0x0c, 0x07, 0xac], // HSRP v1
        &[0x00, 0x00, 0x0c, 0x9f, 0xf0], // HSRP v2
        &[0x00, 0x05, 0x73, 0xa0],       // HSRP v2 IPv6
        &[0x00, 0x07, 0xb4, 0x00],       // GLBP
    ];
    *mac == [0; 6]
        || mac[0] & 1 == 1
        || VIRTUAL_PREFIXES
            .iter()
            .any(|prefix| mac.starts_with(prefix))
}

/// An address that can belong to a device: not unspecified, loopback,
/// multicast or broadcast. Scans of `localhost` and a table's multicast
/// rows describe nothing on the network.
#[must_use]
pub fn is_device_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast())
        }
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast()),
    }
}

/// An IP address as tools print it: bare, in brackets, or with an IPv6 zone
/// (`fe80::1%en0`), which is the observer's business and not the device's.
#[must_use]
pub fn parse_ip(text: &str) -> Option<IpAddr> {
    let text = text
        .trim()
        .trim_start_matches(['(', '['])
        .trim_end_matches([')', ']', ',']);
    let text = text.split('%').next()?;
    text.parse().ok()
}

/// Days from 1970-01-01 to a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Epoch seconds for a calendar time, read as UTC.
#[must_use]
pub fn epoch(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> Option<f64> {
    let valid = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..=60).contains(&second);
    valid.then(|| {
        (days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second) as f64
    })
}

fn month_number(name: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let lower = name.to_ascii_lowercase();
    MONTHS
        .iter()
        .position(|m| lower.starts_with(m))
        .map(|i| i as i64 + 1)
}

fn clock(text: &str) -> Option<(i64, i64, i64)> {
    let mut parts = text.split(':');
    let hour = parts.next()?.parse().ok()?;
    let minute = parts.next()?.parse().ok()?;
    let second = parts.next().map_or(Some(0), |s| s.parse().ok())?;
    Some((hour, minute, second))
}

/// The date nmap, masscan and Nessus print in their text headers, C's
/// `asctime`: `Thu Dec  3 15:50:39 2026`. It is the scanner's local time
/// with no zone, so it is read as UTC: right to within a day, which is what
/// a text export can promise. The XML outputs carry real epoch seconds.
#[must_use]
pub fn parse_asctime(text: &str) -> Option<f64> {
    let mut words = text.split_whitespace();
    let first = words.next()?;
    // The weekday is optional; a month in first place means it was left out.
    let month_word = if month_number(first).is_some() && first.len() == 3 {
        first
    } else {
        words.next()?
    };
    let month = month_number(month_word)?;
    let day: i64 = words.next()?.parse().ok()?;
    let (hour, minute, second) = clock(words.next()?)?;
    let year: i64 = words.next()?.parse().ok()?;
    epoch(year, month, day, hour, minute, second)
}

/// Collapse runs of whitespace, so two files quoting the same command line
/// agree whatever padding their writer used.
#[must_use]
pub fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `Some(trimmed)` unless the text is empty.
#[must_use]
pub fn non_empty(text: &str) -> Option<String> {
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_spellings() {
        let mac = Some([0x00, 0x1b, 0x1b, 0xaa, 0xbb, 0xcc]);
        assert_eq!(parse_mac("00:1b:1b:aa:bb:cc"), mac);
        assert_eq!(parse_mac("00-1B-1B-AA-BB-CC"), mac);
        assert_eq!(parse_mac("001b.1baa.bbcc"), mac);
        assert_eq!(parse_mac("001B1BAABBCC"), mac);
        assert_eq!(parse_mac("0:1b:1b:aa:bb:cc"), mac);
        assert_eq!(parse_mac("(incomplete)"), None);
        assert_eq!(parse_mac("00:1b:1b:aa:bb"), None);
        assert_eq!(parse_mac("00:1b:1b:aa:bb:cc:dd"), None);
        assert_eq!(parse_mac("192.168.10.1"), None);
        assert_eq!(parse_mac("0011.2233.44"), None);
    }

    #[test]
    fn shared_macs_are_not_identities() {
        assert!(is_shared_mac(&[0xff; 6]));
        assert!(is_shared_mac(&[0x01, 0x00, 0x5e, 0, 0, 0xfb]));
        assert!(is_shared_mac(&[0, 0, 0x5e, 0, 1, 10]));
        assert!(is_shared_mac(&[0, 0, 0x0c, 0x07, 0xac, 1]));
        assert!(!is_shared_mac(&[0x00, 0x1b, 0x1b, 0xaa, 0xbb, 0xcc]));
    }

    #[test]
    fn asctime_dates() {
        // 2026-12-03T15:50:39Z
        assert_eq!(
            parse_asctime("Thu Dec  3 15:50:39 2026"),
            Some(1_796_313_039.0)
        );
        assert_eq!(parse_asctime("Dec 3 15:50:39 2026"), Some(1_796_313_039.0));
        assert_eq!(parse_asctime("Thu Jan  1 00:00:00 1970"), Some(0.0));
        assert_eq!(parse_asctime("not a date"), None);
    }

    #[test]
    fn utf16_tables_decode() {
        let text = "Interface: 10.0.0.5";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(decode(&bytes), text);
        assert!(is_utf16(&bytes));
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(b"ip,mac");
        assert_eq!(decode(&with_bom), "ip,mac");
    }

    #[test]
    fn addresses_with_decoration() {
        assert_eq!(parse_ip("(192.168.1.1)"), "192.168.1.1".parse().ok());
        assert_eq!(parse_ip("fe80::1%en0"), "fe80::1".parse().ok());
        assert_eq!(parse_ip("gateway"), None);
        assert!(!is_device_address("224.0.0.251".parse().unwrap()));
        assert!(!is_device_address("127.0.0.1".parse().unwrap()));
        assert!(is_device_address("10.0.0.1".parse().unwrap()));
    }
}
