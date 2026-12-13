//! D: the destinations the controller adds to the deny list of every rule
//! that a system administrator does not own (v10 §9). The set mirrors the
//! client-chosen destinations Q6 always refuses
//! ([`crate::shadowsocks::never_a_destination`]), written as the CIDR
//! patterns `deny_destinations` understands. Agents already enforce that
//! list on resolved addresses, so no agent or schema change is needed.
use ipnet::IpNet;
use std::net::IpAddr;

/// The 23 reserved entries, in the canonical form `IpNet` prints, so a
/// rule's list can be checked for them by plain string comparison.
pub const RESTRICTED: [&str; 23] = [
    // Loopback.
    "127.0.0.0/8",
    "::1/128",
    // Unspecified; `::/128` is inside `::/96` below.
    "0.0.0.0/8",
    // Link-local, which holds 169.254.169.254.
    "169.254.0.0/16",
    "fe80::/10",
    // Multicast.
    "224.0.0.0/4",
    "ff00::/8",
    // Broadcast.
    "255.255.255.255/32",
    // Cloud metadata.
    "100.100.100.200/32",
    "168.63.129.16/32",
    "fd00:ec2::254/128",
    "fd20:ce::254/128",
    // IPv4-compatible, including the unspecified IPv6 address.
    "::/96",
    // The well-known NAT64 prefix carrying the IPv4 ranges above; a public
    // IPv4 address under it (DNS64) stays reachable.
    "64:ff9b::/104",
    "64:ff9b::7f00:0/104",
    "64:ff9b::a9fe:0/112",
    "64:ff9b::e000:0/100",
    "64:ff9b::ffff:ffff/128",
    "64:ff9b::6464:64c8/128",
    "64:ff9b::a83f:8110/128",
    // The local-use NAT64 prefix, whole: the operator picks where the IPv4
    // address sits, which no CIDR can follow. Stricter than Q6.
    "64:ff9b:1::/48",
    // 6to4 and Teredo.
    "2002::/16",
    "2001::/32",
];

/// Whether `deny` holds every reserved entry: the mark of a list D has
/// completed. A system administrator's rule without it keeps its exemption
/// while nobody changes it (§9.5 condition 2).
pub fn carries_all(deny: &[String]) -> bool {
    RESTRICTED
        .iter()
        .all(|entry| deny.iter().any(|d| d == entry))
}

/// Whether `entry` is one of the reserved entries.
pub fn is_reserved_entry(entry: &str) -> bool {
    RESTRICTED.contains(&entry)
}

/// Whether `ip` falls in the reserved set. Mapped IPv4 addresses are judged
/// as the IPv4 address, as the resolver hands them to the deny list.
pub fn reserved(ip: IpAddr) -> bool {
    let ip = crate::model::canonical_ip(ip);
    RESTRICTED
        .iter()
        .any(|entry| entry.parse::<IpNet>().is_ok_and(|net| net.contains(&ip)))
}

/// The entry D adds for one of the node's own listening addresses.
pub fn self_entry(ip: IpAddr) -> String {
    IpNet::from(crate::model::canonical_ip(ip)).to_string()
}

/// The address of an entry that has the form [`self_entry`] writes.
pub fn self_entry_ip(entry: &str) -> Option<IpAddr> {
    let net = entry.parse::<IpNet>().ok()?;
    (net.prefix_len() == net.max_prefix_len()
        && net.to_string() == entry
        && crate::model::canonical_ip(net.addr()) == net.addr())
    .then(|| net.addr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shadowsocks::never_a_destination;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn every_entry_is_canonical_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for entry in RESTRICTED {
            let net: IpNet = entry.parse().unwrap();
            assert_eq!(net.to_string(), entry, "{entry} is not in canonical form");
            assert_eq!(net.trunc(), net, "{entry} has host bits");
            assert!(seen.insert(entry));
        }
        assert_eq!(seen.len(), 23);
    }

    fn v4_samples() -> Vec<Ipv4Addr> {
        let mut samples = vec![];
        for a in 0..=255u8 {
            for b in [0u8, 1, 63, 64, 100, 127, 128, 168, 169, 254, 255] {
                for (c, d) in [(0u8, 0u8), (0, 1), (129, 16), (100, 200), (255, 255)] {
                    samples.push(Ipv4Addr::new(a, b, c, d));
                }
            }
        }
        samples
    }

    /// The same verdict as Q6 on IPv4, on IPv4 inside the well-known NAT64
    /// prefix, and on IPv4-mapped addresses; the other IPv6 ranges agree
    /// too, except `64:ff9b:1::/48`, which D refuses whole.
    #[test]
    fn reserved_matches_q6_never_a_destination() {
        for v4 in v4_samples() {
            let ip = IpAddr::V4(v4);
            assert_eq!(reserved(ip), never_a_destination(ip), "{v4}");
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            assert_eq!(reserved(mapped), never_a_destination(mapped), "{mapped}");
            let o = v4.octets();
            let nat64 = IpAddr::V6(Ipv6Addr::new(
                0x64,
                0xff9b,
                0,
                0,
                0,
                0,
                u16::from_be_bytes([o[0], o[1]]),
                u16::from_be_bytes([o[2], o[3]]),
            ));
            // Q6 judges the well-known NAT64 form as the IPv4 address it
            // carries (`shadowsocks::admits`).
            assert_eq!(reserved(nat64), never_a_destination(ip), "{nat64}");
            let compatible = IpAddr::V6(Ipv6Addr::new(
                0,
                0,
                0,
                0,
                0,
                0,
                u16::from_be_bytes([o[0], o[1]]),
                u16::from_be_bytes([o[2], o[3]]),
            ));
            assert!(reserved(compatible) && never_a_destination(compatible));
        }
        for text in [
            "::1",
            "::",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "fd00:ec2::254",
            "fd20:ce::254",
            "2002:7f00:1::1",
            "2002:808:808::1",
            "2001:0:4136:e378::1",
            "2001:db8::1",
            "2606:4700::1111",
            "fd00:ec2::253",
            "fc00::1",
            "64:ff9b:1::7f00:1",
        ] {
            let ip: IpAddr = text.parse().unwrap();
            assert_eq!(reserved(ip), never_a_destination(ip), "{text}");
        }
        // Stricter than Q6: a public IPv4 under the local-use prefix.
        let local: IpAddr = "64:ff9b:1::808:808".parse().unwrap();
        assert!(reserved(local) && !never_a_destination(local));
    }

    #[test]
    fn self_entries_round_trip_and_reject_other_forms() {
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        let v6: IpAddr = "2001:db8::5".parse().unwrap();
        assert_eq!(self_entry(v4), "203.0.113.5/32");
        assert_eq!(self_entry(v6), "2001:db8::5/128");
        assert_eq!(
            self_entry("::ffff:203.0.113.5".parse().unwrap()),
            "203.0.113.5/32"
        );
        assert_eq!(self_entry_ip("203.0.113.5/32"), Some(v4));
        assert_eq!(self_entry_ip("2001:db8::5/128"), Some(v6));
        for other in [
            "203.0.113.5",
            "203.0.113.0/24",
            "2001:db8:0::5/128",
            "example.org",
        ] {
            assert_eq!(self_entry_ip(other), None, "{other}");
        }
    }
}
