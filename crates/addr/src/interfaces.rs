//! The host's own addresses and their on-link prefixes, from `getifaddrs`:
//! every interface's address with its netmask, read when the proxy process
//! starts (docs/runner.md, *The address rule*), so at each guest's start.
//!
//! `getifaddrs` walks the interfaces once; each AF_INET or AF_INET6 entry
//! gives an address and, where the interface has one, a netmask. A prefix
//! is the address with the netmask's bits kept: the whole on-link block, so
//! the router, a NAS on the same network and a hosting provider's
//! neighbours on the subnet are out of reach, not the host alone. An
//! address with no netmask (a tunnel's, a point-to-point peer's) is a
//! prefix of its own length, and so is one whose netmask is of another
//! family than the address or all zeros: a `/0` would refuse every address
//! of the family, every guest's every name, not the on-link block alone.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::address::Prefix;

/// The host's own addresses and their on-link prefixes, from `getifaddrs`
/// (address and netmask).
pub fn interface_prefixes() -> io::Result<Vec<Prefix>> {
    // SAFETY: `getifaddrs` writes a list it allocates and `freeifaddrs`
    // frees; every pointer followed is one it wrote, read only, and the
    // sockaddr structures are cast only after their family says which one
    // they are (the kernel's are whole).
    unsafe {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut list) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut prefixes = Vec::new();
        let mut item = list;
        while !item.is_null() {
            let ifa = &*item;
            item = ifa.ifa_next;
            if ifa.ifa_addr.is_null() {
                continue;
            }
            match (*ifa.ifa_addr).sa_family as libc::c_int {
                libc::AF_INET => {
                    let addr = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let mask = or_host_v4(netmask_v4(ifa.ifa_netmask));
                    let addr = u32::from_be(addr.sin_addr.s_addr);
                    prefixes.push(prefix_v4(addr, mask));
                }
                libc::AF_INET6 => {
                    let addr = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    let addr = u128::from_be_bytes(addr.sin6_addr.s6_addr);
                    let mask = or_host_v6(netmask_v6(ifa.ifa_netmask));
                    prefixes.push(prefix_v6(addr, mask));
                }
                _ => {}
            }
        }
        libc::freeifaddrs(list);
        Ok(prefixes)
    }
}

/// An AF_INET entry's netmask, where it has one of that family.
///
/// # Safety
/// `nm` is null or a `sockaddr` whose family says what it is (getifaddrs's
/// are): it is read as a `sockaddr_in` only once its family says it is one.
unsafe fn netmask_v4(nm: *const libc::sockaddr) -> Option<u32> {
    if nm.is_null() || (*nm).sa_family as libc::c_int != libc::AF_INET {
        return None;
    }
    Some(u32::from_be((*(nm as *const libc::sockaddr_in)).sin_addr.s_addr))
}

/// An AF_INET6 entry's netmask, as [`netmask_v4`].
///
/// # Safety
/// As [`netmask_v4`], for a `sockaddr_in6`.
unsafe fn netmask_v6(nm: *const libc::sockaddr) -> Option<u128> {
    if nm.is_null() || (*nm).sa_family as libc::c_int != libc::AF_INET6 {
        return None;
    }
    Some(u128::from_be_bytes((*(nm as *const libc::sockaddr_in6)).sin6_addr.s6_addr))
}

/// The netmask a prefix is made with: the entry's, or every bit (the host's
/// own address) where it has none of its family or one of all zeros.
fn or_host_v4(mask: Option<u32>) -> u32 {
    mask.filter(|&m| m != 0).unwrap_or(u32::MAX)
}

/// As [`or_host_v4`].
fn or_host_v6(mask: Option<u128>) -> u128 {
    mask.filter(|&m| m != 0).unwrap_or(u128::MAX)
}

/// The on-link prefix of an IPv4 address: its netmask's leading ones are
/// the length, and the bits past them are cleared.
pub(crate) fn prefix_v4(addr: u32, mask: u32) -> Prefix {
    let len = leading_ones(u128::from(mask), 32);
    let keep = u32::MAX.checked_shl(32 - len as u32).unwrap_or(0);
    Prefix { addr: IpAddr::V4(Ipv4Addr::from_bits(addr & keep)), len }
}

/// The on-link prefix of an IPv6 address, as [`prefix_v4`].
pub(crate) fn prefix_v6(addr: u128, mask: u128) -> Prefix {
    let len = leading_ones(mask, 128);
    let keep = u128::MAX.checked_shl(128 - len as u32).unwrap_or(0);
    Prefix { addr: IpAddr::V6(Ipv6Addr::from_bits(addr & keep)), len }
}

/// The leading ones of a netmask of `bits` bits: a netmask that is not a
/// run of ones (never one Linux reports) is read as its longest run.
fn leading_ones(mask: u128, bits: u8) -> u8 {
    let mut len = 0u8;
    while len < bits && mask & (1u128 << (bits - 1 - len)) != 0 {
        len += 1;
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_netmask_is_a_length_and_the_bits_past_it_are_cleared() {
        let v4 = |addr: [u8; 4], mask: [u8; 4]| prefix_v4(u32::from_be_bytes(addr), u32::from_be_bytes(mask));
        assert_eq!(v4([192, 168, 1, 10], [255, 255, 255, 0]).to_string(), "192.168.1.0/24");
        assert_eq!(v4([10, 1, 2, 3], [255, 0, 0, 0]).to_string(), "10.0.0.0/8");
        assert_eq!(v4([100, 100, 101, 102], [255, 255, 255, 255]).to_string(), "100.100.101.102/32");
        assert_eq!(v4([1, 2, 3, 4], [255, 255, 255, 252]).to_string(), "1.2.3.4/30");
        assert_eq!(v4([1, 2, 3, 4], [0, 0, 0, 0]).to_string(), "0.0.0.0/0");
        assert_eq!(v4([1, 2, 3, 4], [255, 0, 255, 0]).to_string(), "1.0.0.0/8", "not a run of ones: its longest run");
        let v6 = |addr: u128, mask: u128| prefix_v6(addr, mask);
        assert_eq!(v6(u128::from_be_bytes([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), u128::MAX.checked_shl(64).unwrap()).to_string(), "2001:db8::/64");
        assert_eq!(v6(u128::from_be_bytes([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), u128::MAX).to_string(), "fd00::1/128");
        assert_eq!(v6(1, u128::MAX.checked_shl(118).unwrap()).to_string(), "::/10");
    }

    #[test]
    fn a_netmask_of_another_family_or_of_zeros_is_the_host_s_own() {
        // SAFETY (each call): a whole sockaddr of the family it says, or null.
        let v4 = |mask: [u8; 4]| libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(mask) },
            sin_zero: [0; 8],
        };
        let v6 = |mask: u128| libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr { s6_addr: mask.to_be_bytes() },
            sin6_scope_id: 0,
        };
        let p4 = |nm: *const libc::sockaddr| prefix_v4(u32::from_be_bytes([192, 168, 1, 10]), or_host_v4(unsafe { netmask_v4(nm) })).to_string();
        let p6 = |nm: *const libc::sockaddr| prefix_v6(0xfd00 << 112 | 1, or_host_v6(unsafe { netmask_v6(nm) })).to_string();
        let mask24 = v4([255, 255, 255, 0]);
        let zero4 = v4([0, 0, 0, 0]);
        let mask64 = v6(u128::MAX << 64);
        let zero6 = v6(0);
        assert_eq!(p4(&mask24 as *const _ as *const libc::sockaddr), "192.168.1.0/24", "a netmask of its family");
        assert_eq!(p4(std::ptr::null()), "192.168.1.10/32", "no netmask");
        assert_eq!(p4(&zero4 as *const _ as *const libc::sockaddr), "192.168.1.10/32", "all zeros: not 0.0.0.0/0");
        assert_eq!(p4(&mask64 as *const _ as *const libc::sockaddr), "192.168.1.10/32", "of another family");
        assert_eq!(p6(&mask64 as *const _ as *const libc::sockaddr), "fd00::/64");
        assert_eq!(p6(std::ptr::null()), "fd00::1/128");
        assert_eq!(p6(&zero6 as *const _ as *const libc::sockaddr), "fd00::1/128", "all zeros: not ::/0");
        assert_eq!(p6(&mask24 as *const _ as *const libc::sockaddr), "fd00::1/128", "of another family");
    }

    #[test]
    fn every_interface_is_there_with_its_prefix() {
        let prefixes = interface_prefixes().expect("getifaddrs");
        // Loopback, which every host has.
        assert!(prefixes.contains(&Prefix { addr: "127.0.0.0".parse().unwrap(), len: 8 }), "{prefixes:?}");
        // Every entry is written as the standard notation, and its first address is in it.
        for p in &prefixes {
            assert_eq!(Prefix::parse(&p.to_string()).as_ref(), Ok(p));
            assert!(p.contains(p.addr));
            assert!(p.len <= 128);
        }
    }
}
