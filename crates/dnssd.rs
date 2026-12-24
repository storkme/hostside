//! The Mac's lookup: mDNSResponder asked over its Unix socket (`dns_sd.h`), in place of `getaddrinfo`, which there
//! also speaks Mach messages. The proxy's and the gateway's profiles refuse those (their `profile.sb`): a taken-over
//! process could queue kernel memory without bound with them. One file for both, which include it by `#[path]`.
//!
//! What it shares with `getaddrinfo`: it is the same daemon, so `/etc/hosts`, the system's and a VPN's resolvers,
//! and `.local` by multicast are answered as before. The name is asked with its root's dot, so no search domain
//! is tried. What differs: the answers are in the order they came, not sorted by RFC 6724; and the wait for
//! an answer ends at the caller's deadline. A daemon that stalls in the middle of a message still holds the thread,
//! as a stalled `getaddrinfo` does: each caller bounds how many (`LOOKUPS_AT_ONCE`).

use std::ffi::{CString, c_char, c_int, c_void};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// The most addresses one name may have: a lookup with more fails.
const ANSWERS_MAX: usize = 64;
/// How long the other family is waited for once one has answered with an address.
const OTHER_FAMILY: Duration = Duration::from_secs(1);

const MORE_COMING: u32 = 0x1;
const ADD: u32 = 0x2;
const RETURN_INTERMEDIATES: u32 = 0x1000;
const TIMEOUT: u32 = 0x10000;
const BOTH_FAMILIES: u32 = 0x1 | 0x2;

/// `DNSServiceGetAddrInfoReply`.
///
/// # Safety
/// As [`reply`] says.
type Reply = unsafe extern "C" fn(*mut c_void, u32, u32, i32, *const c_char, *const libc::sockaddr, u32, *mut c_void);

// SAFETY: as <dns_sd.h> declares them.
unsafe extern "C" {
    fn DNSServiceGetAddrInfo(service: *mut *mut c_void, flags: u32, interface: u32, protocol: u32, name: *const c_char, reply: Reply, context: *mut c_void) -> i32;
    fn DNSServiceRefSockFD(service: *mut c_void) -> c_int;
    fn DNSServiceProcessResult(service: *mut c_void) -> i32;
    fn DNSServiceRefDeallocate(service: *mut c_void);
}

#[derive(Default)]
struct Answers {
    addresses: Vec<IpAddr>,
    v4: bool,
    v6: bool,
    more: bool,
    failed: bool,
    too_many: bool,
}

/// One answer: an address, or a family's error ("no such record" is one), which leaves the other family's answers.
///
/// # Safety
/// `context` is the `Answers` of the call that is processing, and `address` null or a `sockaddr` of its family's size.
unsafe extern "C" fn reply(_: *mut c_void, flags: u32, _: u32, error: i32, _: *const c_char, address: *const libc::sockaddr, _: u32, context: *mut c_void) {
    // SAFETY: as above; nothing else holds the reference while DNSServiceProcessResult runs.
    let answers = unsafe { &mut *context.cast::<Answers>() };
    answers.more = flags & MORE_COMING != 0;
    if address.is_null() {
        // An error of the whole lookup: one of a family's own names it.
        answers.failed |= error != 0;
        return;
    }
    // SAFETY: not null, and of the size its family says.
    let ip = unsafe {
        match c_int::from((*address).sa_family) {
            libc::AF_INET => {
                answers.v4 = true;
                IpAddr::V4(Ipv4Addr::from(u32::from_be((*address.cast::<libc::sockaddr_in>()).sin_addr.s_addr)))
            }
            libc::AF_INET6 => {
                answers.v6 = true;
                IpAddr::V6(Ipv6Addr::from((*address.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr))
            }
            _ => return,
        }
    };
    if error != 0 {
        return;
    }
    // One taken back is no answer; one too many fails the lookup, since every answer has to be judged.
    answers.addresses.retain(|a| *a != ip);
    if flags & ADD != 0 {
        answers.addresses.push(ip);
        answers.too_many |= answers.addresses.len() > ANSWERS_MAX;
    }
}

struct Service(*mut c_void);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: a reference DNSServiceGetAddrInfo made, given back once.
        unsafe { DNSServiceRefDeallocate(self.0) }
    }
}

/// The addresses of `name` (with its root's dot), by `deadline`. No address is an error, as with `getaddrinfo`.
pub fn lookup(name: &str, deadline: Instant) -> io::Result<Vec<IpAddr>> {
    let name = CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut answers = Box::new(Answers::default());
    let context: *mut Answers = &raw mut *answers;
    let mut service = std::ptr::null_mut();
    // SAFETY: the name is NUL-terminated; the context outlives the service, which is dropped first.
    let error = unsafe { DNSServiceGetAddrInfo(&raw mut service, RETURN_INTERMEDIATES | TIMEOUT, 0, BOTH_FAMILIES, name.as_ptr(), reply, context.cast()) };
    if error != 0 {
        return Err(io::Error::other("dns_sd"));
    }
    let service = Service(service);
    // SAFETY: a live reference.
    let fd = unsafe { DNSServiceRefSockFD(service.0) };
    let mut until = deadline;
    loop {
        // SAFETY: read between calls of the callback, which alone writes it.
        let now_is = unsafe { &*context };
        if now_is.failed || now_is.too_many || (now_is.v4 && now_is.v6 && !now_is.more) {
            break;
        }
        if !now_is.addresses.is_empty() {
            until = until.min(Instant::now() + OTHER_FAMILY);
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let mut poll = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd, over the call.
        let ready = unsafe { libc::poll(&raw mut poll, 1, c_int::try_from(left.as_millis().max(1)).unwrap_or(c_int::MAX)) };
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a live reference whose socket has something to read.
        if ready > 0 && unsafe { DNSServiceProcessResult(service.0) } != 0 {
            break;
        }
    }
    drop(service);
    if answers.too_many || answers.addresses.is_empty() { Err(io::ErrorKind::NotFound.into()) } else { Ok(answers.addresses) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(answers: &mut Answers, flags: u32, last: u8) {
        // SAFETY: an all-zero `sockaddr_in` is a valid one.
        let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_addr.s_addr = u32::from_ne_bytes([192, 0, 2, last]);
        // SAFETY: the answers and the address are this frame's, and of their kinds.
        unsafe { reply(std::ptr::null_mut(), flags, 0, 0, std::ptr::null(), (&raw const a).cast(), 0, (&raw mut *answers).cast()) }
    }

    #[test]
    fn one_family_s_error_ends_that_family_alone() {
        let mut a = Answers::default();
        // SAFETY: an all-zero `sockaddr_in6` is a valid one.
        let mut six: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        six.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        // SAFETY: as in `told`.
        unsafe { reply(std::ptr::null_mut(), ADD, 0, -65537, std::ptr::null(), (&raw const six).cast(), 0, (&raw mut a).cast()) }
        assert!(a.v6 && !a.v4 && !a.failed && a.addresses.is_empty());
        told(&mut a, ADD, 1);
        assert!(a.v4 && a.addresses.len() == 1);
    }

    #[test]
    fn an_answer_taken_back_is_gone_and_one_too_many_fails_the_lookup() {
        let mut a = Answers::default();
        told(&mut a, ADD, 1);
        told(&mut a, ADD, 2);
        told(&mut a, ADD, 2);
        told(&mut a, 0, 1);
        assert_eq!(a.addresses, [IpAddr::from([192, 0, 2, 2])]);
        (0..63).for_each(|n| told(&mut a, ADD, 10 + n));
        assert!(!a.too_many);
        told(&mut a, ADD, 200);
        assert!(a.too_many);
    }
}
