//! The capturing machine's own neighbour table for the interface it
//! captures on: which MAC its operating system has for which address.
//!
//! A capture names a router only once the router says which MAC is its own,
//! and that can take a while: everything it forwards carries its MAC, but
//! its own address is in none of those frames. The machine doing the
//! capture already knows, because it sends its own traffic through that
//! router. Reading its table is reading what the system holds: nothing is
//! sent on the network for it.
//!
//! The table is only ever used to name a MAC the capture itself sees (see
//! `Ingester::set_neighbours`), so a neighbour that never shows up in the
//! capture is not brought into the project.

use std::net::{IpAddr, Ipv4Addr};

/// The neighbours the operating system knows on `interface`, as address and
/// MAC. `own` is the interface's own addresses, which is how Windows names
/// an interface in its table. Not knowing is no reason not to capture: any
/// failure is an empty list.
pub(crate) fn of_interface(interface: &str, own: &[IpAddr]) -> Vec<(IpAddr, [u8; 6])> {
    #[cfg(target_os = "linux")]
    {
        let _ = own;
        std::fs::read_to_string("/proc/net/arp")
            .map_or_else(|_| Vec::new(), |table| parse_proc(&table, interface))
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let _ = own;
        // Without a name lookup (`-n`): that would be slow, and would send.
        run("/usr/sbin/arp", &["-an", "-i", interface])
            .map_or_else(Vec::new, |table| parse_bsd(&table, interface))
    }
    #[cfg(windows)]
    {
        let _ = interface;
        let arp = std::env::var_os("SystemRoot").map_or_else(
            || std::path::PathBuf::from("arp.exe"),
            |root| std::path::Path::new(&root).join("System32").join("arp.exe"),
        );
        run(&arp, &["-a"]).map_or_else(Vec::new, |table| parse_windows(&table, own))
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        windows
    )))]
    {
        let _ = (interface, own);
        Vec::new()
    }
}

/// What a system tool printed, when it ran and said it succeeded.
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    windows
))]
fn run<P: AsRef<std::ffi::OsStr>>(program: P, args: &[&str]) -> Option<String> {
    use std::process::{Command, Stdio};
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console window flashing up beside the app.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = command.output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// A MAC written with `separator` between its six bytes, each one or two
/// hex digits: macOS drops leading zeros (`0:1b:63:8:45:e6`).
fn mac(text: &str, separator: char) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split(separator);
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// A table row worth keeping: one device's own address and its own MAC. A
/// group address, the broadcast address and an entry still being resolved
/// (all zeros) name no device.
fn neighbour(ip: Ipv4Addr, mac: [u8; 6]) -> Option<(IpAddr, [u8; 6])> {
    let device = !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast());
    let own_mac = mac[0] & 1 == 0 && mac != [0; 6];
    (device && own_mac).then_some((IpAddr::V4(ip), mac))
}

/// `arp -an` on macOS and the BSDs:
/// `? (10.0.1.1) at 0:1b:63:84:45:e6 on en0 ifscope [ethernet]`.
#[cfg(any(
    test,
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn parse_bsd(table: &str, interface: &str) -> Vec<(IpAddr, [u8; 6])> {
    table
        .lines()
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let at = tokens.iter().position(|t| *t == "at")?;
            let on = tokens.iter().position(|t| *t == "on")?;
            if tokens.get(on + 1) != Some(&interface) {
                return None;
            }
            let address = tokens
                .get(at.checked_sub(1)?)?
                .strip_prefix('(')?
                .strip_suffix(')')?;
            neighbour(address.parse().ok()?, mac(tokens.get(at + 1)?, ':')?)
        })
        .collect()
}

/// Linux's `/proc/net/arp`: address, hardware type, flags, MAC, mask and
/// device in columns, under one line of headings.
#[cfg(any(test, target_os = "linux"))]
fn parse_proc(table: &str, interface: &str) -> Vec<(IpAddr, [u8; 6])> {
    // The entry is complete: the kernel has an answer for it.
    const ATF_COM: u32 = 0x2;
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let [address, _, flags, hardware, _, device] = tokens[..] else {
                return None;
            };
            let flags = u32::from_str_radix(flags.trim_start_matches("0x"), 16).ok()?;
            if device != interface || flags & ATF_COM == 0 {
                return None;
            }
            neighbour(address.parse().ok()?, mac(hardware, ':')?)
        })
        .collect()
}

/// Windows' `arp -a`: one table per interface, each headed by a line with
/// that interface's own address and `---`, whatever language the words
/// around them are in. Only the tables of the capturing interface count.
#[cfg(any(test, windows))]
fn parse_windows(table: &str, own: &[IpAddr]) -> Vec<(IpAddr, [u8; 6])> {
    let mut ours = false;
    let mut out = Vec::new();
    for line in table.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.contains(&"---") {
            ours = tokens
                .iter()
                .filter_map(|t| t.parse::<IpAddr>().ok())
                .any(|address| own.contains(&address));
            continue;
        }
        if !ours {
            continue;
        }
        let (Some(address), Some(hardware)) = (tokens.first(), tokens.get(1)) else {
            continue;
        };
        if let (Ok(ip), Some(mac)) = (address.parse(), mac(hardware, '-')) {
            out.extend(neighbour(ip, mac));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn reads_the_table_macos_prints() {
        let table = "\
? (10.10.10.1) at 0:1b:63:8:45:e6 on en0 ifscope [ethernet]
? (10.10.10.23) at a4:83:e7:11:22:33 on en0 ifscope permanent [ethernet]
? (10.10.10.40) at (incomplete) on en0 ifscope [ethernet]
? (10.10.10.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.64.2) at 52:54:0:aa:bb:cc on bridge100 ifscope [bridge]
";
        assert_eq!(
            parse_bsd(table, "en0"),
            [
                (v4("10.10.10.1"), [0x00, 0x1b, 0x63, 0x08, 0x45, 0xe6]),
                (v4("10.10.10.23"), [0xa4, 0x83, 0xe7, 0x11, 0x22, 0x33]),
            ]
        );
        assert_eq!(
            parse_bsd(table, "bridge100"),
            [(v4("192.168.64.2"), [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc])]
        );
        assert_eq!(parse_bsd("arp: nothing here", "en0"), []);
    }

    #[test]
    fn reads_the_table_linux_keeps() {
        let table = "\
IP address       HW type     Flags       HW address            Mask     Device
10.10.10.1       0x1         0x2         00:1b:63:08:45:e6     *        eth0
10.10.10.40      0x1         0x0         00:00:00:00:00:00     *        eth0
10.10.10.41      0x1         0x6         52:54:00:aa:bb:cc     *        eth0
172.17.0.2       0x1         0x2         02:42:ac:11:00:02     *        docker0
";
        assert_eq!(
            parse_proc(table, "eth0"),
            [
                (v4("10.10.10.1"), [0x00, 0x1b, 0x63, 0x08, 0x45, 0xe6]),
                (v4("10.10.10.41"), [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]),
            ]
        );
        assert_eq!(parse_proc("", "eth0"), []);
    }

    #[test]
    fn reads_the_table_windows_prints_in_any_language() {
        let table = "\r
Interface: 10.10.10.23 --- 0x4\r
  Internet Address      Physical Address      Type\r
  10.10.10.1            00-1b-63-08-45-e6     dynamic\r
  10.10.10.255          ff-ff-ff-ff-ff-ff     static\r
  224.0.0.22            01-00-5e-00-00-16     static\r
\r
Schnittstelle: 192.168.56.1 --- 0x9\r
  Internetadresse       Physische Adresse     Typ\r
  192.168.56.7          08-00-27-aa-bb-cc     dynamisch\r
";
        assert_eq!(
            parse_windows(table, &[v4("10.10.10.23"), "fe80::23".parse().unwrap()]),
            [(v4("10.10.10.1"), [0x00, 0x1b, 0x63, 0x08, 0x45, 0xe6])]
        );
        assert_eq!(
            parse_windows(table, &[v4("192.168.56.1")]),
            [(v4("192.168.56.7"), [0x08, 0x00, 0x27, 0xaa, 0xbb, 0xcc])]
        );
        assert_eq!(parse_windows(table, &[v4("10.0.0.1")]), []);
    }

    /// Against the real system, where it has a table: whatever comes back
    /// names devices, never a group or an unresolved entry.
    #[test]
    fn the_systems_own_table_holds_only_devices() {
        let Ok(devices) = super::super::libpcap::devices() else {
            return;
        };
        for device in devices {
            let own: Vec<IpAddr> = device.addresses.iter().map(|(ip, _)| *ip).collect();
            for (ip, mac) in of_interface(&device.name, &own) {
                assert!(!ip.is_multicast() && !ip.is_unspecified(), "{ip}");
                assert!(mac[0] & 1 == 0 && mac != [0; 6], "{mac:x?}");
            }
        }
    }
}
