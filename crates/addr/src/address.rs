//! The address rule: which addresses a connection may go to (docs/runner.md,
//! *The address rule*; proposal 0003, H-6).
//!
//! **Ported** on 2026-11-29 from an earlier, unpublished web-fetch broker by
//! the same author, **MIT OR Apache-2.0**; its cases came along as
//! `tests/addresses.txt`.
//!
//! One change from the original, as docs/runner.md asks: 6to4 (`2002::/16`)
//! is refused whole rather than unwrapped to the IPv4 address it carries.
//!
//! The rule is written as an allow list, so that a block nobody thought of
//! is refused rather than let through. An address is allowed only if it is
//! global unicast:
//!
//! - an IPv4 address in no block of IANA's IPv4 special-purpose address
//!   registry, and not multicast;
//! - an IPv6 address inside global unicast (the block whose first three
//!   bits are 001), in no block of IANA's IPv6 special-purpose address
//!   registry, and not 6to4;
//! - and in neither case one of the host's own addresses or on-link
//!   prefixes.
//!
//! Every block of the registries is refused, whatever the registry says of
//! its reach: none of them serves what a sandbox may reach, and some
//! (anycast services, benchmarking) are reachable in ways a guest has no
//! business with.
//!
//! Two IPv6 forms carry an IPv4 address and are judged by it: IPv4-mapped
//! and the NAT64 well-known prefix. Every other IPv6 form that holds
//! an IPv4 address (IPv4-compatible, deprecated, Teredo, 6to4, the NAT64
//! local-use prefix, the IPv4-translated form) lies in a block refused
//! whole, whatever it carries.
//!
//! The tables below are written with the standard library's constructors;
//! the cases in `tests/addresses.txt` give each block in its usual notation.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Why an address was refused: a closed list, for the log and the
/// counters. It never holds the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressReason {
    /// The unspecified address of either family, or anywhere in IPv4's
    /// "this network" block.
    Unspecified,
    /// A multicast address of either family.
    Multicast,
    /// In a block of the special-purpose registries, 6to4, or, for IPv6,
    /// outside global unicast.
    NotGlobal,
    /// One of the host's own addresses, or in one of its on-link prefixes.
    Own,
}

impl AddressReason {
    /// The reason as one word for the log.
    pub const fn as_str(self) -> &'static str {
        match self {
            AddressReason::Unspecified => "unspecified",
            AddressReason::Multicast => "multicast",
            AddressReason::NotGlobal => "not_global",
            AddressReason::Own => "own_address",
        }
    }
}

impl fmt::Display for AddressReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every block of IANA's IPv4 special-purpose address registry but "this
/// network" (the first octet 0, judged as unspecified). A block that holds
/// smaller entries stands for them all.
const V4_REFUSED: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(10, 0, 0, 0), 8),      // Private-Use
    (Ipv4Addr::new(100, 64, 0, 0), 10),   // Shared Address Space (where the tailnet is)
    (Ipv4Addr::new(127, 0, 0, 0), 8),     // Loopback
    (Ipv4Addr::new(169, 254, 0, 0), 16),  // Link Local
    (Ipv4Addr::new(172, 16, 0, 0), 12),   // Private-Use
    (Ipv4Addr::new(192, 0, 0, 0), 24),    // IETF Protocol Assignments, and each entry in it
    (Ipv4Addr::new(192, 0, 2, 0), 24),    // Documentation (TEST-NET-1)
    (Ipv4Addr::new(192, 31, 196, 0), 24), // AS112-v4
    (Ipv4Addr::new(192, 52, 193, 0), 24), // AMT
    (Ipv4Addr::new(192, 88, 99, 0), 24), // Deprecated (6to4 Relay Anycast), and the 6a44 relay in it
    (Ipv4Addr::new(192, 168, 0, 0), 16), // Private-Use
    (Ipv4Addr::new(192, 175, 48, 0), 24), // Direct Delegation AS112 Service
    (Ipv4Addr::new(198, 18, 0, 0), 15),  // Benchmarking
    (Ipv4Addr::new(198, 51, 100, 0), 24), // Documentation (TEST-NET-2)
    (Ipv4Addr::new(203, 0, 113, 0), 24), // Documentation (TEST-NET-3)
    (Ipv4Addr::new(240, 0, 0, 0), 4),    // Reserved, and Limited Broadcast at its end
];

/// IPv4 multicast, from IANA's multicast registry.
const V4_MULTICAST: (Ipv4Addr, u8) = (Ipv4Addr::new(224, 0, 0, 0), 4);

/// Global unicast: the only part of IPv6 any address may come from.
const V6_GLOBAL_UNICAST: (Ipv6Addr, u8) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

/// The blocks of IANA's IPv6 special-purpose address registry that lie
/// inside global unicast. Every other block of the registry (loopback,
/// IPv4-mapped, the NAT64 well-known prefix, discard-only,
/// the dummy prefix, segment routing, unique-local, link-local) lies outside
/// it and is refused with everything else there, but for the three forms
/// that are unwrapped. 6to4 is here too, as docs/runner.md refuses it
/// whole.
const V6_REFUSED: &[(Ipv6Addr, u8)] = &[
    // IETF Protocol Assignments, and each entry in it: Teredo, the anycast
    // addresses, benchmarking, AMT, AS112-v6, ORCHID, ORCHIDv2, DETs.
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    // Documentation.
    (Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32),
    // 6to4: refused whole (docs/runner.md), not unwrapped.
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    // Direct Delegation AS112 Service.
    (Ipv6Addr::new(0x2620, 0x004f, 0x8000, 0, 0, 0, 0, 0), 48),
    // Documentation.
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

fn in_v4(ip: Ipv4Addr, (base, len): (Ipv4Addr, u8)) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    ip.to_bits() & mask == base.to_bits() & mask
}

fn in_v6(ip: Ipv6Addr, (base, len): (Ipv6Addr, u8)) -> bool {
    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
    ip.to_bits() & mask == base.to_bits() & mask
}

/// The IPv4 address an IPv6 address carries, for the two forms judged by
/// it: IPv4-mapped and the NAT64 well-known prefix. The IPv4-compatible
/// form (`::/96`, deprecated) is not one: it is refused whole, with the
/// rest of the space outside global unicast.
pub fn carried_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let v4 = |hi: u16, lo: u16| Ipv4Addr::from_bits((u32::from(hi) << 16) | u32::from(lo));
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, hi, lo] => Some(v4(hi, lo)),
        [0x0064, 0xff9b, 0, 0, 0, 0, hi, lo] => Some(v4(hi, lo)),
        _ => None,
    }
}

fn judge_v4(ip: Ipv4Addr) -> Result<(), AddressReason> {
    if ip.octets()[0] == 0 {
        Err(AddressReason::Unspecified)
    } else if in_v4(ip, V4_MULTICAST) {
        Err(AddressReason::Multicast)
    } else if V4_REFUSED.iter().any(|block| in_v4(ip, *block)) {
        Err(AddressReason::NotGlobal)
    } else {
        Ok(())
    }
}

fn judge_v6(ip: Ipv6Addr) -> Result<(), AddressReason> {
    if ip.is_unspecified() {
        Err(AddressReason::Unspecified)
    } else if ip.is_multicast() {
        Err(AddressReason::Multicast)
    } else if let Some(v4) = carried_v4(ip) {
        judge_v4(v4)
    } else if !in_v6(ip, V6_GLOBAL_UNICAST) || V6_REFUSED.iter().any(|block| in_v6(ip, *block)) {
        Err(AddressReason::NotGlobal)
    } else {
        Ok(())
    }
}

/// Whether any prefix in `list` holds `ip`, or the IPv4 address it carries.
fn listed(list: &[Prefix], ip: IpAddr) -> bool {
    let carried = match ip {
        IpAddr::V6(v6) => carried_v4(v6).map(IpAddr::V4),
        IpAddr::V4(_) => None,
    };
    list.iter()
        .any(|p| p.contains(ip) || carried.is_some_and(|v4| p.contains(v4)))
}

/// Judges one address. `own` is the host's own addresses and on-link
/// prefixes, refused like any address the registries name; an IPv6 address
/// is refused when the IPv4 address it carries is one of them.
pub fn judge(ip: IpAddr, own: &[Prefix]) -> Result<(), AddressReason> {
    match ip {
        IpAddr::V4(v4) => judge_v4(v4)?,
        IpAddr::V6(v6) => judge_v6(v6)?,
    }
    if listed(own, ip) {
        return Err(AddressReason::Own);
    }
    Ok(())
}

/// Judges the answers of one name lookup. Every answer is judged, and the
/// name is refused if any one fails: the reason is the first failure's.
/// Otherwise every answer passed, and they are returned, in order, for the
/// caller to connect to one of them and to nothing else.
///
/// No answers refuses nothing and returns none: the name did not resolve,
/// which is the caller's own refusal (`no_answer`), not the rule's.
pub fn judge_lookup(answers: &[IpAddr], own: &[Prefix]) -> Result<Vec<IpAddr>, AddressReason> {
    for ip in answers {
        judge(*ip, own)?;
    }
    Ok(answers.to_vec())
}

/// One address, or a block of them written as `address/length`: an entry of
/// the host's own prefixes.
///
/// Written as the standard library reads an address (IPv4 in four decimal
/// parts, no leading zeros); a length within the family's bits, in decimal
/// digits alone; and no bits set past the length, so that a mistyped block
/// is refused rather than read as a wider one. [`Prefix::contains`] masks
/// both sides, so a prefix made with its fields holds what its length says
/// even so.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    /// The block's first address.
    pub addr: IpAddr,
    /// The block's length, in bits.
    pub len: u8,
}

impl Prefix {
    pub fn parse(text: &str) -> Result<Prefix, String> {
        let (address, len) = match text.split_once('/') {
            Some((address, len)) => (address, Some(len)),
            None => (text, None),
        };
        let base: IpAddr = address
            .parse()
            .map_err(|_| format!("{text:?} is not an address or a block of addresses"))?;
        let bits: u8 = if base.is_ipv4() { 32 } else { 128 };
        let len = match len {
            None => bits,
            Some(len) if !len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()) => len
                .parse()
                .map_err(|_| format!("{text:?} is not an address or a block of addresses"))?,
            Some(_) => return Err(format!("{text:?} is not an address or a block of addresses")),
        };
        if len > bits {
            return Err(format!("{text:?} is not an address or a block of addresses"));
        }
        let prefix = Prefix { addr: base, len };
        if prefix.first() != base {
            return Err(format!("{text:?} has bits set past its length"));
        }
        Ok(prefix)
    }

    /// The first address of the block: `addr` with the bits past the length
    /// cleared, which is also how the block is written.
    pub fn first(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(v4) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from_bits(v4.to_bits() & mask))
            }
            IpAddr::V6(v6) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.len)).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & mask))
            }
        }
    }

    /// Whether the block holds `ip`. An address of the other family is
    /// never in it.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => in_v4(ip, (base, self.len)),
            (IpAddr::V6(base), IpAddr::V6(ip)) => in_v6(ip, (base, self.len)),
            _ => false,
        }
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.first(), self.len)
    }
}

impl FromStr for Prefix {
    type Err = String;

    fn from_str(text: &str) -> Result<Prefix, String> {
        Prefix::parse(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_is_parsed_strictly() {
        assert_eq!(Prefix::parse("10.0.0.0/8"), Ok(Prefix { addr: "10.0.0.0".parse().unwrap(), len: 8 }));
        assert_eq!(Prefix::parse("10.1.2.3"), Ok(Prefix { addr: "10.1.2.3".parse().unwrap(), len: 32 }));
        assert_eq!(Prefix::parse("fd00::/8").unwrap().len, 8);
        assert_eq!(Prefix::parse("::1").unwrap().len, 128);
        for bad in [
            "10.0.0.1/8",     // bits set past the length
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/ 8",
            "10.0.0.0/+8",
            "10.0.0.0/0x8",
            "010.0.0.0/8",
            "nope",
            "10.0.0.0/8/9",
            "",
        ] {
            assert!(Prefix::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(Prefix::parse("0.0.0.0/0").unwrap().first(), "0.0.0.0".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn a_made_prefix_masks() {
        // Fields set by hand, with host bits: the block is what its length says.
        let p = Prefix { addr: "11.22.33.44".parse().unwrap(), len: 24 };
        assert_eq!(p.to_string(), "11.22.33.0/24");
        assert!(p.contains("11.22.33.44".parse().unwrap()));
        assert!(p.contains("11.22.33.255".parse().unwrap()));
        assert!(!p.contains("11.22.34.0".parse().unwrap()));
        assert!(!p.contains("::ffff:11.22.33.44".parse().unwrap()), "an IPv6 address is never in an IPv4 block");
        let p = Prefix { addr: "3a00:1:2::1".parse().unwrap(), len: 48 };
        assert_eq!(p.to_string(), "3a00:1:2::/48");
        assert!(!p.contains("3a00:1:3::".parse().unwrap()));
    }

    #[test]
    fn what_the_spec_lists_is_refused() {
        let own = [];
        for block in [
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
            "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
            "224.0.0.0/4", "240.0.0.0/4", "2001::/32", "2001:db8::/32", "2002::/16",
        ] {
            let p = Prefix::parse(block).unwrap();
            let first = p.first();
            assert!(judge(first, &own).is_err(), "{block}: {first}");
        }
        // Outside 2000::/3, either end.
        assert!(judge("1fff:ffff::".parse().unwrap(), &own).is_err());
        assert!(judge("4000::".parse().unwrap(), &own).is_err());
        // The forms that carry an IPv4 address are judged as it.
        assert_eq!(judge("::ffff:8.8.8.8".parse().unwrap(), &own), Ok(()));
        assert_eq!(judge("64:ff9b::808:808".parse().unwrap(), &own), Ok(()));
        for carrying in ["::ffff:10.0.0.1", "64:ff9b::a00:1", "::ffff:127.0.0.1", "64:ff9b::7f00:1"] {
            assert!(judge(carrying.parse().unwrap(), &own).is_err(), "{carrying}");
        }
        // The IPv4-compatible form is refused whole, whatever it carries.
        for refused in ["::1", "::2", "::a00:1", "::b00:1", "::7f00:1", "::11.22.40.5", "::11.22.33.44"] {
            assert_eq!(judge(refused.parse().unwrap(), &own), Err(AddressReason::NotGlobal), "{refused}");
        }
        // Teredo and 6to4, refused whatever they carry.
        for refused in ["2001:0:b00:1::f4ff:fffe", "2002:b00:1::", "2002:808:808::", "2002::"] {
            assert_eq!(judge(refused.parse().unwrap(), &own), Err(AddressReason::NotGlobal), "{refused}");
        }
    }

    #[test]
    fn an_own_prefix_is_refused_through_the_forms_that_carry_an_address() {
        let own = [Prefix::parse("11.22.40.0/24").unwrap()];
        assert_eq!(judge("11.22.40.5".parse().unwrap(), &own), Err(AddressReason::Own));
        assert_eq!(judge("::ffff:11.22.40.5".parse().unwrap(), &own), Err(AddressReason::Own));
        assert_eq!(judge("64:ff9b::b16:2805".parse().unwrap(), &own), Err(AddressReason::Own));
        assert_eq!(judge("::b16:2805".parse().unwrap(), &own), Err(AddressReason::NotGlobal), "IPv4-compatible is refused first");
        assert_eq!(judge("11.22.41.5".parse().unwrap(), &own), Ok(()));
    }
}
