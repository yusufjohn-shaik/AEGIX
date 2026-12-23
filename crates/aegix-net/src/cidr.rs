//! IPv4/IPv6 CIDR representation and Bogon / Cloud Metadata detection.

use crate::error::NetError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// CIDR representation supporting IPv4 and IPv6 subnet ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cidr {
    V4 { network: Ipv4Addr, prefix: u8 },
    V6 { network: Ipv6Addr, prefix: u8 },
}

impl Cidr {
    /// Parse a CIDR notation string (e.g., `192.168.1.0/24` or `10.0.0.1` or `2001:db8::/32`).
    ///
    /// If no slash is present, the prefix defaults to 32 for IPv4 and 128 for IPv6.
    pub fn parse(s: &str) -> Result<Self, NetError> {
        let s = s.trim();
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let prefix: u8 = prefix_str.parse().map_err(|_| {
                NetError::InvalidTarget(format!("Invalid CIDR prefix length: {prefix_str}"))
            })?;

            if let Ok(ipv4) = Ipv4Addr::from_str(ip_str) {
                if prefix > 32 {
                    return Err(NetError::InvalidTarget(format!(
                        "IPv4 prefix length must be 0-32: {prefix}"
                    )));
                }
                Ok(Self::V4 {
                    network: ipv4,
                    prefix,
                })
            } else if let Ok(ipv6) = Ipv6Addr::from_str(ip_str) {
                if prefix > 128 {
                    return Err(NetError::InvalidTarget(format!(
                        "IPv6 prefix length must be 0-128: {prefix}"
                    )));
                }
                Ok(Self::V6 {
                    network: ipv6,
                    prefix,
                })
            } else {
                Err(NetError::InvalidTarget(format!(
                    "Invalid IP address in CIDR: {ip_str}"
                )))
            }
        } else if let Ok(ipv4) = Ipv4Addr::from_str(s) {
            Ok(Self::V4 {
                network: ipv4,
                prefix: 32,
            })
        } else if let Ok(ipv6) = Ipv6Addr::from_str(s) {
            Ok(Self::V6 {
                network: ipv6,
                prefix: 128,
            })
        } else {
            Err(NetError::InvalidTarget(format!(
                "Unrecognized CIDR format: {s}"
            )))
        }
    }

    /// Check if the given `IpAddr` is contained within this CIDR range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        // If an IPv6 CIDR specifically targets the IPv4-mapped prefix
        // (`::ffff:0:0/96`), match against the original IPv6 address before
        // collapsing mapped/compatible forms to IPv4.
        if let (Self::V6 { network, prefix }, IpAddr::V6(orig)) = (self, ip) {
            if orig.to_ipv4_mapped().is_some()
                && *prefix >= 96
                && network.octets()[..10] == [0; 10]
                && network.octets()[10..12] == [0xff, 0xff]
            {
                let mask = !0u128 << (128 - *prefix);
                return (u128::from(orig) & mask) == (u128::from(*network) & mask);
            }
        }

        // Canonicalize IPv4-mapped and IPv4-compatible IPv6 addresses
        // (e.g. `::ffff:192.168.1.1` and `::192.168.1.1`) before matching.
        let effective_ip = canonicalize_ipv4_forms(ip);

        match (self, effective_ip) {
            (Self::V4 { network, prefix }, IpAddr::V4(target)) => {
                if *prefix == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - *prefix);
                (u32::from(target) & mask) == (u32::from(*network) & mask)
            }
            (Self::V6 { network, prefix }, IpAddr::V6(target)) => {
                if *prefix == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - *prefix);
                (u128::from(target) & mask) == (u128::from(*network) & mask)
            }
            _ => false, // IPv4/IPv6 mismatch
        }
    }
}

/// Collapse IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible (`::a.b.c.d`)
/// IPv6 addresses to their IPv4 form.
///
/// `::` and `::1` are left as IPv6 so they keep their unspecified and loopback
/// meaning instead of becoming `0.0.0.0` and `0.0.0.1`.
#[must_use]
pub fn canonicalize_ipv4_forms(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else {
        return ip;
    };

    if let Some(v4) = v6.to_ipv4_mapped() {
        return IpAddr::V4(v4);
    }

    if v6.is_unspecified() || v6.is_loopback() {
        return IpAddr::V6(v6);
    }

    let octets = v6.octets();
    if octets[..12].iter().all(|byte| *byte == 0) {
        return IpAddr::V4(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ));
    }

    IpAddr::V6(v6)
}

/// Checks if an IP is a blacklisted bogon, cloud metadata endpoint, private/reserved range,
/// or unsafe address. Returns the reason if blacklisted, or `None` if the address is globally
/// routable.
///
/// Private and loopback ranges are reported here so callers can require explicit scope
/// authorization. Use [`is_hard_block_bogon`] to distinguish addresses that must never be
/// scanned (metadata, link-local, multicast, unspecified) from ranges that may be scanned only
/// when a signed scope explicitly lists them.
#[must_use]
pub fn is_bogon_or_metadata(ip: IpAddr) -> Option<&'static str> {
    // Canonicalize IPv4-mapped and IPv4-compatible IPv6 addresses before the
    // bogon checks, so `::169.254.169.254` is treated like `169.254.169.254`.
    let ip = canonicalize_ipv4_forms(ip);

    match ip {
        IpAddr::V4(ipv4) => {
            let u = u32::from(ipv4);

            // 169.254.0.0/16 (Link Local & AWS/GCP Metadata 169.254.169.254)
            if (u & 0xFFFF_0000) == 0xA9FE_0000 {
                return Some("Link-Local / Cloud Instance Metadata Service (169.254.0.0/16)");
            }

            // 168.63.129.16/32 (Azure WireServer / Host Protected Channel)
            if u == 0xA83F_8110 {
                return Some("Azure WireServer Host Channel (168.63.129.16)");
            }

            // 100.100.100.200/32 (Alibaba Cloud Instance Metadata Service)
            if u == 0x6464_64C8 {
                return Some("Alibaba Cloud Instance Metadata Service (100.100.100.200)");
            }

            // 127.0.0.0/8 (Loopback)
            if (u & 0xFF00_0000) == 0x7F00_0000 {
                return Some("Loopback range (127.0.0.0/8)");
            }

            // 10.0.0.0/8 (Private)
            if (u & 0xFF00_0000) == 0x0A00_0000 {
                return Some("Private-use range (10.0.0.0/8, RFC 1918)");
            }

            // 172.16.0.0/12 (Private)
            if (u & 0xFFF0_0000) == 0xAC10_0000 {
                return Some("Private-use range (172.16.0.0/12, RFC 1918)");
            }

            // 192.168.0.0/16 (Private)
            if (u & 0xFFFF_0000) == 0xC0A8_0000 {
                return Some("Private-use range (192.168.0.0/16, RFC 1918)");
            }

            // 100.64.0.0/10 (Carrier-Grade NAT)
            if (u & 0xFFC0_0000) == 0x6440_0000 {
                return Some("Carrier-Grade NAT range (100.64.0.0/10, RFC 6598)");
            }

            // 192.0.0.0/24 (IETF Protocol Assignments)
            if (u & 0xFFFF_FF00) == 0xC000_0000 {
                return Some("IETF Protocol Assignments (192.0.0.0/24)");
            }

            // 192.0.2.0/24 (TEST-NET-1)
            if (u & 0xFFFF_FF00) == 0xC000_0200 {
                return Some("Documentation range (192.0.2.0/24, TEST-NET-1)");
            }

            // 198.18.0.0/15 (Benchmarking)
            if (u & 0xFFFE_0000) == 0xC612_0000 {
                return Some("Benchmarking range (198.18.0.0/15, RFC 2544)");
            }

            // 198.51.100.0/24 (TEST-NET-2)
            if (u & 0xFFFF_FF00) == 0xC633_6400 {
                return Some("Documentation range (198.51.100.0/24, TEST-NET-2)");
            }

            // 203.0.113.0/24 (TEST-NET-3)
            if (u & 0xFFFF_FF00) == 0xCB00_7100 {
                return Some("Documentation range (203.0.113.0/24, TEST-NET-3)");
            }

            // 0.0.0.0/8 (This host on this network)
            if (u & 0xFF00_0000) == 0 {
                return Some("Unspecified network range (0.0.0.0/8)");
            }

            // 224.0.0.0/4 (Multicast)
            if (u & 0xF000_0000) == 0xE000_0000 {
                return Some("Multicast range (224.0.0.0/4)");
            }

            // 240.0.0.0/4 (Reserved, includes 255.255.255.255/32 broadcast)
            if (u & 0xF000_0000) == 0xF000_0000 {
                return Some("Reserved/Broadcast range (240.0.0.0/4)");
            }

            None
        }
        IpAddr::V6(ipv6) => {
            let u = u128::from(ipv6);

            // fe80::/10 (IPv6 Link-Local)
            if (u & 0xFFC0_0000_0000_0000_0000_0000_0000_0000)
                == 0xFE80_0000_0000_0000_0000_0000_0000_0000
            {
                return Some("IPv6 Link-Local address (fe80::/10)");
            }

            // fc00::/7 (IPv6 Unique Local Address)
            if (u & 0xFE00_0000_0000_0000_0000_0000_0000_0000)
                == 0xFC00_0000_0000_0000_0000_0000_0000_0000
            {
                // AWS IMDSv6 lives inside the ULA range and is a hard block.
                if ipv6 == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254) {
                    return Some("AWS IMDSv6 endpoint (fd00:ec2::254)");
                }
                return Some("IPv6 Unique Local Address range (fc00::/7, RFC 4193)");
            }

            // fec0::/10 (Deprecated IPv6 Site-Local)
            if (u & 0xFFC0_0000_0000_0000_0000_0000_0000_0000)
                == 0xFEC0_0000_0000_0000_0000_0000_0000_0000
            {
                return Some("Deprecated IPv6 Site-Local range (fec0::/10)");
            }

            // ::1/128 (IPv6 Loopback)
            if ipv6.is_loopback() {
                return Some("IPv6 Loopback address (::1)");
            }

            // ::/128 (IPv6 Unspecified)
            if ipv6.is_unspecified() {
                return Some("IPv6 Unspecified address (::)");
            }

            // ff00::/8 (IPv6 Multicast)
            if ipv6.is_multicast() {
                return Some("IPv6 Multicast range (ff00::/8)");
            }

            // 2001:db8::/32 (Documentation)
            if (u & 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000)
                == 0x2001_0DB8_0000_0000_0000_0000_0000_0000
            {
                return Some("IPv6 Documentation range (2001:db8::/32)");
            }

            // 2002::/16 (6to4 transition)
            if (u & 0xFFFF_0000_0000_0000_0000_0000_0000_0000)
                == 0x2002_0000_0000_0000_0000_0000_0000_0000
            {
                return Some("IPv6 6to4 transition range (2002::/16)");
            }

            // 64:ff9b::/96 (NAT64 well-known prefix)
            if (u & 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_0000_0000)
                == 0x0064_FF9B_0000_0000_0000_0000_0000_0000
            {
                return Some("IPv6 NAT64 well-known prefix (64:ff9b::/96)");
            }

            // 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
            if (u & 0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000)
                == 0x0064_FF9B_0001_0000_0000_0000_0000_0000
            {
                return Some("IPv6 local-use NAT64 prefix (64:ff9b:1::/48)");
            }

            // 2001:0000::/32 (Teredo tunneling)
            if (u & 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000)
                == 0x2001_0000_0000_0000_0000_0000_0000_0000
            {
                return Some("IPv6 Teredo tunneling range (2001::/32)");
            }

            // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated)
            if (u & 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_0000_0000)
                == 0x0000_0000_0000_0000_FFFF_0000_0000_0000
            {
                return Some("IPv6 IPv4-translated range (::ffff:0:0:0/96)");
            }

            // 100::/64 (RFC 6666 discard-only)
            if (u & 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000)
                == 0x0100_0000_0000_0000_0000_0000_0000_0000
            {
                return Some("IPv6 discard-only prefix (100::/64)");
            }

            None
        }
    }
}

/// Returns `true` for addresses that must never be contacted, even when a scope explicitly
/// authorizes them: cloud metadata services, link-local, multicast, unspecified, and other
/// special-purpose ranges.
///
/// Private, loopback, CGNAT, ULA, and documentation ranges return `false` here; they may be
/// scanned only when a signed scope explicitly lists them.
#[must_use]
pub fn is_hard_block_bogon(ip: IpAddr) -> bool {
    let ip = canonicalize_ipv4_forms(ip);

    match ip {
        IpAddr::V4(ipv4) => {
            let u = u32::from(ipv4);
            // Unspecified, link-local/metadata, Azure/AWS/Alibaba metadata, multicast,
            // reserved, and broadcast.
            (u & 0xFF00_0000) == 0
                || (u & 0xFFFF_0000) == 0xA9FE_0000
                || u == 0xA83F_8110
                || u == 0x6464_64C8
                || (u & 0xF000_0000) == 0xE000_0000
                || (u & 0xF000_0000) == 0xF000_0000
        }
        IpAddr::V6(ipv6) => {
            let u = u128::from(ipv6);
            ipv6.is_unspecified()
                || (u & 0xFFC0_0000_0000_0000_0000_0000_0000_0000)
                    == 0xFE80_0000_0000_0000_0000_0000_0000_0000
                || ipv6.is_multicast()
                || ipv6 == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
                || (u & 0xFFFF_0000_0000_0000_0000_0000_0000_0000)
                    == 0x2002_0000_0000_0000_0000_0000_0000_0000
                || (u & 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_0000_0000)
                    == 0x0064_FF9B_0000_0000_0000_0000_0000_0000
                || (u & 0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000)
                    == 0x0064_FF9B_0001_0000_0000_0000_0000_0000
                || (u & 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000)
                    == 0x2001_0000_0000_0000_0000_0000_0000_0000
                || (u & 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_0000_0000)
                    == 0x0000_0000_0000_0000_FFFF_0000_0000_0000
                || (u & 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000)
                    == 0x0100_0000_0000_0000_0000_0000_0000_0000
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_ipv4_compatible_metadata() {
        let compatible: IpAddr = "::169.254.169.254".parse().expect("parse");
        let mapped: IpAddr = "::ffff:169.254.169.254".parse().expect("parse");

        assert!(is_hard_block_bogon(compatible));
        assert!(is_hard_block_bogon(mapped));
        assert!(is_bogon_or_metadata(compatible).is_some());
        assert!(is_bogon_or_metadata(mapped).is_some());
    }

    #[test]
    fn ipv4_compatible_addresses_match_ipv4_cidrs() {
        let cidr = Cidr::parse("10.0.0.0/8").expect("parse cidr");
        let compatible: IpAddr = "::10.0.0.5".parse().expect("parse");
        assert!(cidr.contains(compatible));
    }

    #[test]
    fn loopback_and_unspecified_keep_ipv6_meaning() {
        let loopback: IpAddr = "::1".parse().expect("parse");
        let unspecified: IpAddr = "::".parse().expect("parse");

        assert!(is_bogon_or_metadata(loopback).is_some());
        assert!(is_bogon_or_metadata(unspecified).is_some());
        assert!(!Cidr::parse("127.0.0.0/8")
            .expect("parse cidr")
            .contains(loopback));
    }

    #[test]
    fn publicly_routable_compatible_address_is_not_a_bogon() {
        let public: IpAddr = "::8.8.8.8".parse().expect("parse");
        assert!(is_bogon_or_metadata(public).is_none());
        assert!(!is_hard_block_bogon(public));
    }

    #[test]
    fn ipv4_mapped_v6_cidr_matches_mapped_address() {
        let cidr = Cidr::parse("::ffff:0:0/96").expect("parse cidr");
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().expect("parse");
        assert!(cidr.contains(mapped));
    }

    #[test]
    fn extended_ipv6_transition_prefixes_are_hard_blocked() {
        for raw in ["64:ff9b:1::1", "2001::1", "::ffff:0:192.0.2.1", "100::1"] {
            let ip: IpAddr = raw.parse().expect("parse");
            assert!(is_bogon_or_metadata(ip).is_some(), "{ip} must be bogon");
            assert!(is_hard_block_bogon(ip), "{ip} must be hard blocked");
        }
    }
}
