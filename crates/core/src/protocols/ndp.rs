//! IPv6 Neighbor Discovery (RFC 4861), read for what it says about the
//! link a capture was taken on: which interface holds which address, and
//! which address ranges are on the link at all.
//!
//! It is IPv6's ARP. A neighbour solicitation or advertisement names the
//! MAC behind an address first hand, and a router advertisement lists the
//! prefixes whose addresses are neighbours rather than somewhere beyond the
//! router. Without it a dual-stack device looks like two (its IPv4 address
//! and its IPv6 one), and its own global IPv6 address looks like something
//! out on the Internet.

use std::net::Ipv6Addr;

const ROUTER_SOLICITATION: u8 = 133;
const ROUTER_ADVERTISEMENT: u8 = 134;
const NEIGHBOR_SOLICITATION: u8 = 135;
const NEIGHBOR_ADVERTISEMENT: u8 = 136;

const OPT_SOURCE_LINK_ADDR: u8 = 1;
const OPT_TARGET_LINK_ADDR: u8 = 2;
const OPT_PREFIX_INFORMATION: u8 = 3;

/// The "on-link" flag of a prefix information option.
const PREFIX_ON_LINK: u8 = 0x80;

/// What one Neighbor Discovery message says.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NdpInfo {
    /// The MAC of the interface that sent the message, when the message
    /// names it. It belongs to the packet's source address.
    pub sender_mac: Option<[u8; 6]>,
    /// An address the message vouches for, and the MAC behind it when the
    /// message names one: the target of a neighbour advertisement. Without
    /// a MAC, the frame's own source MAC is the one, since an advertisement
    /// is sent by the interface that holds the address.
    pub advertised: Option<(Ipv6Addr, Option<[u8; 6]>)>,
    /// Prefixes a router says are on this link, with their lengths.
    pub on_link: Vec<(Ipv6Addr, u8)>,
    /// The sender is a router announcing itself.
    pub is_router: bool,
}

fn mac_at(bytes: &[u8]) -> Option<[u8; 6]> {
    bytes.get(..6)?.try_into().ok()
}

fn address_at(bytes: &[u8]) -> Option<Ipv6Addr> {
    let octets: [u8; 16] = bytes.get(..16)?.try_into().ok()?;
    Some(Ipv6Addr::from(octets))
}

/// Walk the options of a message. Each is a type, a length in units of
/// eight octets, and a body; a zero length ends a malformed message.
fn options(mut bytes: &[u8], info: &mut NdpInfo) {
    while let [kind, units, ..] = *bytes {
        let len = usize::from(units) * 8;
        if len == 0 || len > bytes.len() {
            return;
        }
        let body = &bytes[2..len];
        match kind {
            OPT_SOURCE_LINK_ADDR => info.sender_mac = mac_at(body),
            OPT_TARGET_LINK_ADDR => {
                if let Some((_, mac)) = info.advertised.as_mut() {
                    *mac = mac_at(body);
                }
            }
            // Prefix length, flags, two lifetimes, four reserved octets,
            // then the prefix.
            OPT_PREFIX_INFORMATION => {
                if let (Some(&length), Some(&flags), Some(prefix)) = (
                    body.first(),
                    body.get(1),
                    body.get(14..).and_then(address_at),
                ) {
                    if flags & PREFIX_ON_LINK != 0 && (1..=128).contains(&length) {
                        info.on_link.push((prefix, length));
                    }
                }
            }
            _ => {}
        }
        bytes = &bytes[len..];
    }
}

/// Read an `ICMPv6` message (from its type octet on). `None` when it is not
/// Neighbor Discovery or is too short to be.
#[must_use]
pub fn parse(message: &[u8]) -> Option<NdpInfo> {
    let (&kind, rest) = message.split_first()?;
    // Code and checksum, then four octets every one of these messages has.
    let body = rest.get(7..)?;
    let mut info = NdpInfo::default();
    match kind {
        ROUTER_SOLICITATION => options(body, &mut info),
        ROUTER_ADVERTISEMENT => {
            info.is_router = true;
            // Reachable time and retransmission timer come first.
            options(body.get(8..)?, &mut info);
        }
        NEIGHBOR_SOLICITATION => options(body.get(16..)?, &mut info),
        NEIGHBOR_ADVERTISEMENT => {
            info.advertised = Some((address_at(body)?, None));
            options(body.get(16..)?, &mut info);
        }
        _ => return None,
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x00, 0x1b, 0x1b, 0xaa, 0xbb, 0xcc];

    fn message(kind: u8, fixed: &[u8], opts: &[u8]) -> Vec<u8> {
        // Type, code, checksum, four reserved or flag octets.
        let mut bytes = vec![kind, 0, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(fixed);
        bytes.extend_from_slice(opts);
        bytes
    }

    fn link_addr(kind: u8) -> Vec<u8> {
        let mut option = vec![kind, 1];
        option.extend_from_slice(&MAC);
        option
    }

    fn prefix_information(prefix: Ipv6Addr, length: u8, flags: u8) -> Vec<u8> {
        let mut option = vec![OPT_PREFIX_INFORMATION, 4, length, flags];
        option.extend_from_slice(&[0; 12]);
        option.extend_from_slice(&prefix.octets());
        option
    }

    #[test]
    fn a_solicitation_names_its_sender() {
        let target: Ipv6Addr = "2001:db8:10::40".parse().unwrap();
        let info = parse(&message(
            NEIGHBOR_SOLICITATION,
            &target.octets(),
            &link_addr(OPT_SOURCE_LINK_ADDR),
        ))
        .unwrap();
        assert_eq!(info.sender_mac, Some(MAC));
        assert_eq!(info.advertised, None);
    }

    #[test]
    fn an_advertisement_vouches_for_its_target() {
        let target: Ipv6Addr = "2001:db8:10::23".parse().unwrap();
        let with_mac = parse(&message(
            NEIGHBOR_ADVERTISEMENT,
            &target.octets(),
            &link_addr(OPT_TARGET_LINK_ADDR),
        ))
        .unwrap();
        assert_eq!(with_mac.advertised, Some((target, Some(MAC))));
        // A solicited advertisement may leave the option out.
        let bare = parse(&message(NEIGHBOR_ADVERTISEMENT, &target.octets(), &[])).unwrap();
        assert_eq!(bare.advertised, Some((target, None)));
    }

    #[test]
    fn a_router_advertisement_lists_what_is_on_the_link() {
        let prefix: Ipv6Addr = "2001:db8:10::".parse().unwrap();
        let elsewhere: Ipv6Addr = "2001:db8:99::".parse().unwrap();
        let mut opts = link_addr(OPT_SOURCE_LINK_ADDR);
        opts.extend(prefix_information(prefix, 64, PREFIX_ON_LINK | 0x40));
        // A prefix announced for address configuration only is not on-link.
        opts.extend(prefix_information(elsewhere, 64, 0x40));
        let info = parse(&message(ROUTER_ADVERTISEMENT, &[0; 8], &opts)).unwrap();
        assert!(info.is_router);
        assert_eq!(info.sender_mac, Some(MAC));
        assert_eq!(info.on_link, [(prefix, 64)]);
    }

    #[test]
    fn anything_else_and_anything_cut_short_is_left_alone() {
        // An echo request is not Neighbor Discovery.
        assert_eq!(parse(&[128, 0, 0, 0, 0, 1, 0, 1]), None);
        assert_eq!(
            parse(&[NEIGHBOR_ADVERTISEMENT, 0, 0, 0, 0, 0, 0, 0, 1, 2]),
            None
        );
        assert_eq!(parse(&[]), None);
        // An option that claims more than is there, and one of length zero,
        // end the walk without a panic.
        let target: Ipv6Addr = "fe80::1".parse().unwrap();
        let cut = parse(&message(
            NEIGHBOR_SOLICITATION,
            &target.octets(),
            &[1, 4, 0, 0],
        ))
        .unwrap();
        assert_eq!(cut.sender_mac, None);
        let empty = parse(&message(
            ROUTER_SOLICITATION,
            &[],
            &[1, 0, 0, 0, 0, 0, 0, 0],
        ))
        .unwrap();
        assert_eq!(empty.sender_mac, None);
    }
}
