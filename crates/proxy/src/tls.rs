//! The name check of a tunnel's first bytes (docs/runner.md, *One
//! connection*, step 8): the guest's first TLS record must hold a whole
//! ClientHello whose `server_name` is the name the connection was granted
//! for, exactly. Without it a policy that allows a name on a shared edge
//! allows every site on that edge: the address rule judges the address, not
//! the name the guest then asks the edge for.
//!
//! The parser is this crate's own and takes nothing on trust: every read is
//! bounded by the bytes at hand, and a hello that is short, long, or odd in
//! any field is [`Refusal::NotTls`], never a panic. It reads bytes it is
//! given and keeps none: what a guest sent is never logged or counted but
//! as a word (G-9).

use std::str::FromStr;

use crate::refusal::Refusal;

/// A TLS record's header: type, version, length.
const HEADER: usize = 5;
/// The most payload of one TLSPlaintext record (2^14).
const PAYLOAD_MAX: usize = 1 << 14;
/// The record type of a handshake.
const HANDSHAKE: u8 = 0x16;
/// The handshake type of a ClientHello.
const CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const EXT_ECH: u16 = 0xfe0d;
const NAME_TYPE_HOST: u8 = 0;

/// What the proxy does with the first record of a tunnel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsNameCheck {
    /// No check, no count. The library's zero: the runner always names its
    /// mode, and the binary's absent argument is `enforce`.
    #[default]
    Off,
    /// The guest's bytes pass unchanged and undelayed; a record that would
    /// be refused is counted as `warned`.
    Log,
    /// Nothing reaches the outside until the first record is whole and
    /// passes; else the tunnel is refused.
    Enforce,
}

impl TlsNameCheck {
    pub const fn word(self) -> &'static str {
        match self {
            TlsNameCheck::Off => "off",
            TlsNameCheck::Log => "log",
            TlsNameCheck::Enforce => "enforce",
        }
    }
}

impl FromStr for TlsNameCheck {
    type Err = ();

    fn from_str(text: &str) -> Result<TlsNameCheck, ()> {
        match text {
            "off" => Ok(TlsNameCheck::Off),
            "log" => Ok(TlsNameCheck::Log),
            "enforce" => Ok(TlsNameCheck::Enforce),
            _ => Err(()),
        }
    }
}

/// Where a tunnel's first record stands.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Not whole yet, and nothing so far is wrong.
    More,
    /// A whole record, a whole ClientHello, the name the granted one.
    Pass,
    /// Refused, for this word: one of the four of this check.
    Fail(Refusal),
}

/// The first bytes of a tunnel, judged as far as they go: wrong from the
/// first byte that cannot be a handshake record's, whole once the record's
/// own length is in.
pub(crate) fn verdict(first: &[u8], name: &str) -> Verdict {
    match record_len(first) {
        Err(word) => Verdict::Fail(word),
        Ok(None) => Verdict::More,
        Ok(Some(total)) if first.len() < total => Verdict::More,
        Ok(Some(total)) => match client_hello(&first[HEADER..total], name) {
            Ok(()) => Verdict::Pass,
            Err(word) => Verdict::Fail(word),
        },
    }
}

/// The whole length of the record the bytes begin (header and payload), once
/// its header is in; `None` while it is not. An error as soon as a byte
/// cannot be a handshake record's: the type, the major version (3), a length
/// that cannot hold a handshake header or is past 2^14.
fn record_len(first: &[u8]) -> Result<Option<usize>, Refusal> {
    if first.first().is_some_and(|&b| b != HANDSHAKE) || first.get(1).is_some_and(|&b| b != 3) {
        return Err(Refusal::NotTls);
    }
    let Some(head) = first.get(..HEADER) else {
        return Ok(None);
    };
    let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
    if !(4..=PAYLOAD_MAX).contains(&len) {
        return Err(Refusal::NotTls);
    }
    Ok(Some(HEADER + len))
}

/// How many more bytes of the first record the check needs before it can
/// say more than `More`: the rest of the header, then the rest of the
/// record. At least 1. Never more than the record's own 5 + 2^14 bytes in
/// all, so a check that takes no more than this holds no more than that.
pub(crate) fn wanted(first: &[u8]) -> usize {
    match record_len(first) {
        Ok(Some(total)) => total.saturating_sub(first.len()).max(1),
        _ => HEADER.saturating_sub(first.len()).max(1),
    }
}

/// The most bytes of a tunnel's first record the check holds.
#[cfg(test)]
pub(crate) const HELD_MAX: usize = HEADER + PAYLOAD_MAX;

/// A cursor over bytes that never reads past their end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Option<usize> {
        self.take(3).map(|b| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }

    /// A vector with a one-byte length.
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u8()?);
        self.take(n)
    }

    /// A vector with a two-byte length.
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The record's payload: a ClientHello that fits in it, whose extensions
/// say what the check needs. Anything malformed is `not_tls`; then ECH,
/// whatever the outer name; then no name; then a name that differs.
fn client_hello(payload: &[u8], name: &str) -> Result<(), Refusal> {
    let (ech, host) = parse(payload).ok_or(Refusal::NotTls)?;
    if ech {
        return Err(Refusal::TlsEch);
    }
    match host {
        None => Err(Refusal::TlsNoName),
        Some(host) if host.eq_ignore_ascii_case(name.as_bytes()) => Ok(()),
        Some(_) => Err(Refusal::TlsName),
    }
}

/// Whether the hello carries the ECH extension, and its `host_name`, if it
/// has one. `None` for a payload that is not a whole ClientHello.
fn parse(payload: &[u8]) -> Option<(bool, Option<&[u8]>)> {
    let mut record = Reader(payload);
    if record.u8()? != CLIENT_HELLO {
        return None;
    }
    let hello_len = record.u24()?;
    // The hello must fit in this record: a fragmented one is not judged.
    let mut hello = Reader(record.take(hello_len)?);
    // And nothing else in it: one record holding one whole ClientHello and no more, so no byte
    // goes outside that was not judged (HS-226 review).
    if !record.is_empty() {
        return None;
    }
    hello.take(2 + 32)?; // legacy_version, random
    hello.vec8()?; // legacy_session_id
    hello.vec16()?; // cipher_suites
    hello.vec8()?; // legacy_compression_methods
    if hello.is_empty() {
        // A hello with no extensions has no name.
        return Some((false, None));
    }
    let mut extensions = Reader(hello.vec16()?);
    if !hello.is_empty() {
        return None;
    }
    let (mut ech, mut host, mut seen_name) = (false, None, false);
    while !extensions.is_empty() {
        let ty = extensions.u16()?;
        let data = extensions.vec16()?;
        match ty {
            EXT_ECH => ech = true,
            EXT_SERVER_NAME => {
                if seen_name {
                    return None;
                }
                seen_name = true;
                host = server_name(data)?;
            }
            _ => {}
        }
    }
    Some((ech, host))
}

/// The `host_name` of a `server_name` extension's data: `None` inside
/// `Some` when the list has none, `None` for data that is malformed or has
/// two.
fn server_name(data: &[u8]) -> Option<Option<&[u8]>> {
    let mut outer = Reader(data);
    let mut list = Reader(outer.vec16()?);
    if !outer.is_empty() {
        return None;
    }
    let mut host = None;
    while !list.is_empty() {
        let ty = list.u8()?;
        let name = list.vec16()?;
        if ty == NAME_TYPE_HOST {
            if host.is_some() {
                return None;
            }
            host = Some(name);
        }
    }
    Some(host)
}

#[cfg(test)]
pub(crate) mod hello {
    //! Handcrafted ClientHellos, for this crate's tests.

    fn put16(out: &mut Vec<u8>, n: usize) {
        out.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
    }

    pub fn extension(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut out = ty.to_be_bytes().to_vec();
        put16(&mut out, data.len());
        out.extend_from_slice(data);
        out
    }

    pub fn sni_extension(host: &str) -> Vec<u8> {
        let mut list = vec![0u8];
        put16(&mut list, host.len());
        list.extend_from_slice(host.as_bytes());
        let mut data = Vec::new();
        put16(&mut data, list.len());
        data.extend_from_slice(&list);
        extension(0, &data)
    }

    /// A handshake record holding one ClientHello with these extensions
    /// (already encoded).
    pub fn record(extensions: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0); // an empty session id
        put16(&mut body, 4);
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
        body.extend_from_slice(&[1, 0]);
        let ext: Vec<u8> = extensions.concat();
        put16(&mut body, ext.len());
        body.extend_from_slice(&ext);
        wrap(&body)
    }

    /// The same, from a hello body that is already encoded.
    pub fn wrap(body: &[u8]) -> Vec<u8> {
        let mut handshake = vec![1];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(body);
        let mut out = vec![0x16, 3, 1];
        put16(&mut out, handshake.len());
        out.extend_from_slice(&handshake);
        out
    }

    pub fn for_host(host: &str) -> Vec<u8> {
        record(&[sni_extension(host), extension(0x000a, &[0, 2, 0, 29])])
    }
}

#[cfg(test)]
mod tests {
    use super::hello::*;
    use super::*;

    #[test]
    fn a_matching_name_passes_whatever_its_case() {
        assert_eq!(verdict(&for_host("registry.npmjs.org"), "registry.npmjs.org"), Verdict::Pass);
        assert_eq!(verdict(&for_host("Registry.NPMJS.org"), "registry.npmjs.org"), Verdict::Pass);
    }

    #[test]
    fn the_name_must_be_equal_not_just_allowed() {
        assert_eq!(verdict(&for_host("chatgpt.com"), "registry.npmjs.org"), Verdict::Fail(Refusal::TlsName));
        assert_eq!(verdict(&for_host("b.googleapis.com"), "a.googleapis.com"), Verdict::Fail(Refusal::TlsName));
        // A trailing dot is not the name as it was normalised.
        assert_eq!(verdict(&for_host("a.example.com."), "a.example.com"), Verdict::Fail(Refusal::TlsName));
        assert_eq!(verdict(&for_host(""), "a.example.com"), Verdict::Fail(Refusal::TlsName));
    }

    #[test]
    fn no_name_and_ech() {
        assert_eq!(verdict(&record(&[]), "a.example.com"), Verdict::Fail(Refusal::TlsNoName));
        assert_eq!(verdict(&record(&[extension(0x000a, &[0, 2, 0, 29])]), "a.example.com"), Verdict::Fail(Refusal::TlsNoName));
        // A server_name extension whose list has no host_name has no name.
        assert_eq!(verdict(&record(&[extension(0, &[0, 0])]), "a.example.com"), Verdict::Fail(Refusal::TlsNoName));
        // ECH is refused even when the outer name is the granted one.
        let ech = extension(0xfe0d, &[0, 1, 2, 3]);
        assert_eq!(verdict(&record(&[sni_extension("a.example.com"), ech.clone()]), "a.example.com"), Verdict::Fail(Refusal::TlsEch));
        assert_eq!(verdict(&record(&[ech]), "a.example.com"), Verdict::Fail(Refusal::TlsEch));
    }

    #[test]
    fn what_is_not_a_whole_hello_in_one_record_is_not_tls() {
        let not_tls = Verdict::Fail(Refusal::NotTls);
        let name = "a.example.com";
        assert_eq!(verdict(b"GET / HTTP/1.1\r\n", name), not_tls);
        assert_eq!(verdict(&[0x17, 3, 3, 0, 5, 1, 2, 3, 4, 5], name), not_tls);
        assert_eq!(verdict(&[0x16, 2, 0, 0, 5], name), not_tls);
        assert_eq!(verdict(&[0x16, 3, 1, 0, 3, 1, 0, 0], name), not_tls, "a record too short for a handshake header");
        assert_eq!(verdict(&[0x16, 3, 1, 0x40, 1], name), not_tls, "a record past 2^14");
        // A handshake that is not a ClientHello.
        let mut other = for_host(name);
        other[5] = 2;
        assert_eq!(verdict(&other, name), not_tls);
        // A hello longer than the record holding it.
        let mut long = for_host(name);
        long[8] = 0xff;
        assert_eq!(verdict(&long, name), not_tls);
        // Two host_name entries, two server_name extensions.
        let mut two = vec![0u8, 0, 1, b'a', 0, 0, 1, b'b'];
        two.splice(0..0, [0, 8]);
        assert_eq!(verdict(&record(&[extension(0, &two)]), name), not_tls);
        assert_eq!(verdict(&record(&[sni_extension(name), sni_extension(name)]), name), not_tls);
        // Bytes after the extensions block, and an extension that overruns it.
        let mut trailing = for_host(name);
        trailing.push(0);
        trailing[4] += 1; // the record's length
        trailing[8] += 1; // the handshake's
        assert_eq!(verdict(&trailing, name), not_tls);
        // A byte after the whole hello, inside the record: the record holds more than the hello.
        let mut after = for_host(name);
        after.push(0);
        after[4] += 1; // the record's length only
        assert_eq!(verdict(&after, name), not_tls);
        let mut overrun = record(&[extension(0x000a, &[0, 2, 0, 29])]);
        let at = overrun.len() - 5; // the extension's own length
        overrun[at] = 9;
        assert_eq!(verdict(&overrun, name), not_tls);
    }

    #[test]
    fn a_record_not_yet_whole_is_more_until_it_is_wrong() {
        let whole = for_host("a.example.com");
        for n in 0..whole.len() {
            assert_eq!(verdict(&whole[..n], "a.example.com"), Verdict::More, "{n} bytes");
        }
        assert_eq!(verdict(&[0x15], "a.example.com"), Verdict::Fail(Refusal::NotTls), "wrong at its first byte");
        assert_eq!(verdict(&[0x16, 4], "a.example.com"), Verdict::Fail(Refusal::NotTls));
        // Bytes after the record are not the record's.
        let mut more = whole.clone();
        more.extend_from_slice(b"anything after");
        assert_eq!(verdict(&more, "a.example.com"), Verdict::Pass);
    }

    /// Truncations and flips of a good hello, and plain garbage, never
    /// panic.
    #[test]
    fn nothing_a_guest_sends_panics() {
        let good = record(&[sni_extension("a.example.com"), extension(0xfe0d, &[1, 2, 3]), extension(0x000a, &[0, 2, 0, 29])]);
        for cut in 0..=good.len() {
            let _ = verdict(&good[..cut], "a.example.com");
            // A record header that says the cut is whole.
            if cut > 5 {
                let mut whole = good[..cut].to_vec();
                let len = (cut - 5) as u16;
                whole[3..5].copy_from_slice(&len.to_be_bytes());
                let _ = verdict(&whole, "a.example.com");
            }
        }
        for at in 0..good.len() {
            for flip in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                let mut bad = good.clone();
                bad[at] ^= flip;
                let _ = verdict(&bad, "a.example.com");
            }
        }
        // A cheap xorshift: no dependency for garbage.
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..2000 {
            let mut buf: Vec<u8> = (0..(x % 300)).map(|i| (x >> (i % 56)) as u8).collect();
            if let Some(first) = buf.get_mut(0) {
                *first = 0x16;
            }
            if buf.len() > 1 {
                buf[1] = 3;
            }
            let _ = verdict(&buf, "a.example.com");
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
        }
    }

    #[test]
    fn what_the_check_still_wants_is_bounded_by_the_record() {
        let whole = for_host("a.example.com");
        for n in 0..whole.len() {
            assert!(wanted(&whole[..n]) >= 1);
            assert!(n + wanted(&whole[..n]) <= whole.len().max(HEADER), "{n}");
        }
        let max = [0x16, 3, 1, 0x40, 0];
        assert_eq!(wanted(&max), HELD_MAX - 5);
        assert_eq!(wanted(&[]), 5);
        assert_eq!(wanted(b"GET /"), 1, "a failure needs no more");
    }

    #[test]
    fn the_mode_words_parse() {
        for mode in [TlsNameCheck::Off, TlsNameCheck::Log, TlsNameCheck::Enforce] {
            assert_eq!(mode.word().parse::<TlsNameCheck>(), Ok(mode));
        }
        assert!("Enforce".parse::<TlsNameCheck>().is_err());
        assert!("".parse::<TlsNameCheck>().is_err());
    }
}
