//! The refusal words, closed (docs/runner.md, *Refusal words*), and what
//! each one sends the guest before its connection is closed.
//!
//! A word is all the proxy says of a refusal, in its log and in
//! [`Counters::refused`](crate::Counters::refused) (and, for the name
//! check's four under `log`, [`Counters::warned`](crate::Counters::warned)): never the name asked
//! for, nor an address, nor a byte (G-9).

use std::fmt;

/// Every refusal the proxy makes, as one word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    /// The greeting was not SOCKS5's (no version 5, or no method 0), or the
    /// request's version or reserved byte was not SOCKS5's.
    Greeting,
    /// A command other than `CONNECT`.
    Command,
    /// An address type other than a name (an IPv4 or IPv6 literal).
    AddressType,
    /// The name is not a hostname as the proxy takes one: no dot, a literal,
    /// a bad label, too long.
    BadName,
    /// The name is not on the policy's list (and `any_name` is not set).
    NotAllowed,
    /// The port is not on the policy's list.
    Port,
    /// The lookup answered nothing.
    NoAnswer,
    /// The lookup did not answer in time.
    LookupTimeout,
    /// An answer of the lookup fails the address rule.
    AddressRule,
    /// The outside refused the connection.
    Refused,
    /// The outside could not be reached, or did not answer in time.
    Unreachable,
    /// The handshake did not finish in its 10 s.
    HandshakeTimeout,
    /// The policy changed under a connection, and the name no longer
    /// passes: before its reply, or as a live tunnel it is closed.
    PolicyChanged,
    /// A frame of the tunnel that is not the tunnel's: too long a payload,
    /// a `fin` or an `rst` with a payload, a length of zero, a type unknown.
    BadFrame,
    /// Past the cap of tunnels at once: closed before its greeting was read.
    Cap,
    /// The tunnel's first ClientHello names a host other than the one the
    /// connection was granted for (the name check, `tls_name_check`).
    TlsName,
    /// The first ClientHello has no `server_name`.
    TlsNoName,
    /// The first ClientHello carries `encrypted_client_hello`: the edge
    /// would route by the inner hello.
    TlsEch,
    /// The tunnel's first bytes are not one TLS handshake record holding a
    /// whole ClientHello: another protocol, a malformed or fragmented
    /// hello, or a record that was not whole in time.
    NotTls,
}

impl Refusal {
    /// Every one, in the order of the words list.
    pub const ALL: [Refusal; 19] = [
        Refusal::Greeting,
        Refusal::Command,
        Refusal::AddressType,
        Refusal::BadName,
        Refusal::NotAllowed,
        Refusal::Port,
        Refusal::NoAnswer,
        Refusal::LookupTimeout,
        Refusal::AddressRule,
        Refusal::Refused,
        Refusal::Unreachable,
        Refusal::HandshakeTimeout,
        Refusal::PolicyChanged,
        Refusal::BadFrame,
        Refusal::Cap,
        Refusal::TlsName,
        Refusal::TlsNoName,
        Refusal::TlsEch,
        Refusal::NotTls,
    ];

    /// The word.
    pub const fn word(self) -> &'static str {
        match self {
            Refusal::Greeting => "greeting",
            Refusal::Command => "command",
            Refusal::AddressType => "address_type",
            Refusal::BadName => "bad_name",
            Refusal::NotAllowed => "not_allowed",
            Refusal::Port => "port",
            Refusal::NoAnswer => "no_answer",
            Refusal::LookupTimeout => "lookup_timeout",
            Refusal::AddressRule => "address_rule",
            Refusal::Refused => "refused",
            Refusal::Unreachable => "unreachable",
            Refusal::HandshakeTimeout => "handshake_timeout",
            Refusal::PolicyChanged => "policy_changed",
            Refusal::BadFrame => "bad_frame",
            Refusal::Cap => "cap",
            Refusal::TlsName => "tls_name",
            Refusal::TlsNoName => "tls_no_name",
            Refusal::TlsEch => "tls_ech",
            Refusal::NotTls => "not_tls",
        }
    }

    /// Its place among the counters.
    pub const fn index(self) -> usize {
        self as usize
    }

    /// What is written to the guest for it, before the connection is
    /// closed: a SOCKS5 reply, the bound address always zero; for a
    /// greeting, the method selection `05 ff`. Nothing for those that send
    /// none: a tunnel's `bad_frame` and the name check's four are an `rst`
    /// of the tunnel's own, and a connection past the cap is closed unread.
    pub const fn reply(self) -> &'static [u8] {
        match self {
            Refusal::Greeting => &[5, 0xff],
            Refusal::Command => &[5, 0x07, 0, 1, 0, 0, 0, 0, 0, 0],
            Refusal::AddressType => &[5, 0x08, 0, 1, 0, 0, 0, 0, 0, 0],
            Refusal::BadName
            | Refusal::NotAllowed
            | Refusal::Port
            | Refusal::AddressRule
            | Refusal::PolicyChanged => &[5, 0x02, 0, 1, 0, 0, 0, 0, 0, 0],
            Refusal::NoAnswer
            | Refusal::LookupTimeout
            | Refusal::Unreachable
            | Refusal::HandshakeTimeout => &[5, 0x04, 0, 1, 0, 0, 0, 0, 0, 0],
            Refusal::Refused => &[5, 0x05, 0, 1, 0, 0, 0, 0, 0, 0],
            Refusal::BadFrame
            | Refusal::Cap
            | Refusal::TlsName
            | Refusal::TlsNoName
            | Refusal::TlsEch
            | Refusal::NotTls => &[],
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// The words, closed, in the order of [`Refusal::ALL`].
pub const REFUSAL_WORDS: [&str; 19] = [
    "greeting",
    "command",
    "address_type",
    "bad_name",
    "not_allowed",
    "port",
    "no_answer",
    "lookup_timeout",
    "address_rule",
    "refused",
    "unreachable",
    "handshake_timeout",
    "policy_changed",
    "bad_frame",
    "cap",
    "tls_name",
    "tls_no_name",
    "tls_ech",
    "not_tls",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_are_the_specs_and_each_is_its_own_index() {
        for (i, word) in REFUSAL_WORDS.iter().enumerate() {
            let r = Refusal::ALL[i];
            assert_eq!(r.word(), *word);
            assert_eq!(r.index(), i);
            assert_eq!(r.to_string(), *word);
        }
    }

    #[test]
    fn every_reply_code() {
        let rep = |r: Refusal| match r.reply() {
            [5, code, 0, 1, 0, 0, 0, 0, 0, 0] => *code,
            other => panic!("{other:?} is not a reply with a zero bound address"),
        };
        assert_eq!(Refusal::Greeting.reply(), [5, 0xff]);
        assert_eq!(rep(Refusal::Command), 0x07);
        assert_eq!(rep(Refusal::AddressType), 0x08);
        assert_eq!(rep(Refusal::BadName), 0x02);
        assert_eq!(rep(Refusal::NotAllowed), 0x02);
        assert_eq!(rep(Refusal::Port), 0x02);
        assert_eq!(rep(Refusal::NoAnswer), 0x04);
        assert_eq!(rep(Refusal::LookupTimeout), 0x04);
        assert_eq!(rep(Refusal::AddressRule), 0x02);
        assert_eq!(rep(Refusal::Refused), 0x05);
        assert_eq!(rep(Refusal::Unreachable), 0x04);
        assert_eq!(rep(Refusal::HandshakeTimeout), 0x04);
        assert_eq!(rep(Refusal::PolicyChanged), 0x02);
        assert!(Refusal::BadFrame.reply().is_empty());
        assert!(Refusal::Cap.reply().is_empty());
        for r in [Refusal::TlsName, Refusal::TlsNoName, Refusal::TlsEch, Refusal::NotTls] {
            assert!(r.reply().is_empty(), "{r}: an rst of the tunnel's, no SOCKS5 reply");
        }
        for r in Refusal::ALL {
            assert!(r.reply().len() == 10 || r == Refusal::Greeting || r.reply().is_empty());
        }
    }
}
