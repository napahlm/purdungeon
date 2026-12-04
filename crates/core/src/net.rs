//! Address ranges: the networks devices sit in.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A network as `address/length`, with the host bits cleared: `10.0.1.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cidr {
    network: IpAddr,
    length: u8,
}

impl Cidr {
    /// The network of `length` bits that `ip` sits in. `None` when the
    /// length is longer than the address.
    #[must_use]
    pub fn new(ip: IpAddr, length: u8) -> Option<Self> {
        let bits = u32::from(length);
        let network = match ip {
            IpAddr::V4(v4) if bits <= 32 => {
                let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) if bits <= 128 => {
                let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
            _ => return None,
        };
        Some(Self { network, length })
    }

    /// Read `10.0.1.0/24` or `fd00:1::/64`. An address inside the network
    /// is accepted in place of the network's own (`10.0.1.7/24`); a bare
    /// address is not a network.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, length) = text.trim().split_once('/')?;
        Self::new(address.trim().parse().ok()?, length.trim().parse().ok()?)
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        // Both must be of one family: an IPv4 network holds no IPv6 address.
        ip.is_ipv4() == self.network.is_ipv4() && Self::new(ip, self.length) == Some(*self)
    }

    #[must_use]
    pub fn is_ipv4(&self) -> bool {
        self.network.is_ipv4()
    }

    /// How many leading bits the network fixes. Longer is more specific.
    #[must_use]
    pub fn length(&self) -> u8 {
        self.length
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    #[test]
    fn parses_and_clears_host_bits() {
        assert_eq!(cidr("10.0.1.7/24").to_string(), "10.0.1.0/24");
        assert_eq!(cidr(" 192.168.0.0/16 ").to_string(), "192.168.0.0/16");
        assert_eq!(cidr("fd00:1::5/64").to_string(), "fd00:1::/64");
        assert_eq!(cidr("0.0.0.0/0").to_string(), "0.0.0.0/0");
        assert_eq!(cidr("10.0.0.1/32").to_string(), "10.0.0.1/32");
        assert_eq!(Cidr::parse("10.0.1.0"), None);
        assert_eq!(Cidr::parse("10.0.1.0/33"), None);
        assert_eq!(Cidr::parse("fd00::/129"), None);
        assert_eq!(Cidr::parse("plant/24"), None);
    }

    #[test]
    fn contains_only_its_own_family_and_range() {
        let net = cidr("10.0.1.0/24");
        assert!(net.contains("10.0.1.200".parse().unwrap()));
        assert!(!net.contains("10.0.2.1".parse().unwrap()));
        assert!(!net.contains("::ffff:10.0.1.5".parse().unwrap()));
        assert!(cidr("0.0.0.0/0").contains("8.8.8.8".parse().unwrap()));
        assert!(!cidr("0.0.0.0/0").contains("::1".parse().unwrap()));
        assert!(cidr("fe80::/10").contains("fe80::1234".parse().unwrap()));
    }

    #[test]
    fn orders_ipv4_before_ipv6_and_by_address() {
        let mut nets = [cidr("fd00::/64"), cidr("10.0.2.0/24"), cidr("10.0.1.0/24")];
        nets.sort();
        let text: Vec<String> = nets.iter().map(ToString::to_string).collect();
        assert_eq!(text, ["10.0.1.0/24", "10.0.2.0/24", "fd00::/64"]);
    }
}
