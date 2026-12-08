//! Runs every case in `addresses.txt` through the address rule (docs/runner.md,
//! *The address rule*). The file says how a case is written.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hostside_addr::{AddressReason, Prefix, judge, judge_lookup};

const CASES: &str = include_str!("addresses.txt");

/// What a case expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Allowed,
    Refused(AddressReason),
    /// A lookup with no answers.
    Empty,
}

fn verdict(word: &str) -> Verdict {
    match word {
        "allowed" => Verdict::Allowed,
        "empty" => Verdict::Empty,
        "unspecified" => Verdict::Refused(AddressReason::Unspecified),
        "multicast" => Verdict::Refused(AddressReason::Multicast),
        "not_global" => Verdict::Refused(AddressReason::NotGlobal),
        "own_address" => Verdict::Refused(AddressReason::Own),
        other => panic!("addresses.txt: no such verdict {other:?}"),
    }
}

/// The lines that hold something, as `(line number, words)`.
fn lines() -> impl Iterator<Item = (usize, Vec<&'static str>)> {
    CASES.lines().enumerate().filter_map(|(i, line)| {
        let words: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        (!words.is_empty()).then_some((i + 1, words))
    })
}

/// The first and last addresses of a block, worked out here rather than by
/// the crate under test.
fn ends(block: &str) -> [IpAddr; 2] {
    let (address, len) = block.split_once('/').expect("a block");
    let len: u32 = len.parse().expect("a block's length");
    match address.parse::<IpAddr>().expect("a block's address") {
        IpAddr::V4(base) => {
            let host = u32::MAX.checked_shr(len).unwrap_or(0);
            let first = base.to_bits() & !host;
            assert_eq!(first, base.to_bits(), "{block}: bits set past the length");
            [
                IpAddr::V4(Ipv4Addr::from_bits(first)),
                IpAddr::V4(Ipv4Addr::from_bits(first | host)),
            ]
        }
        IpAddr::V6(base) => {
            let host = u128::MAX.checked_shr(len).unwrap_or(0);
            let first = base.to_bits() & !host;
            assert_eq!(first, base.to_bits(), "{block}: bits set past the length");
            [
                IpAddr::V6(Ipv6Addr::from_bits(first)),
                IpAddr::V6(Ipv6Addr::from_bits(first | host)),
            ]
        }
    }
}

fn own() -> Vec<Prefix> {
    lines()
        .filter(|(_, words)| words[0] == "own")
        .map(|(n, words)| {
            assert_eq!(words.len(), 2, "addresses.txt:{n}: own takes one entry");
            Prefix::parse(words[1]).unwrap_or_else(|e| panic!("addresses.txt:{n}: {e}"))
        })
        .collect()
}

fn single(ip: IpAddr, own: &[Prefix]) -> Verdict {
    match judge(ip, own) {
        Ok(()) => Verdict::Allowed,
        Err(reason) => Verdict::Refused(reason),
    }
}

fn lookup(answers: &[IpAddr], own: &[Prefix]) -> Verdict {
    match judge_lookup(answers, own) {
        Ok(passed) if passed.is_empty() => Verdict::Empty,
        Ok(passed) => {
            assert_eq!(passed, answers, "every answer is returned, in order");
            Verdict::Allowed
        }
        Err(reason) => Verdict::Refused(reason),
    }
}

#[test]
fn every_case_in_the_table() {
    let own = own();
    let mut failures = Vec::new();
    let mut judged = 0;
    for (n, words) in lines() {
        if words[0] == "own" {
            continue;
        }
        let (case, expected) = if words[0] == "lookup" {
            assert!(
                words.len() >= 3,
                "addresses.txt:{n}: a lookup, a verdict, why"
            );
            (words[1], verdict(words[2]))
        } else {
            assert!(
                words.len() >= 2,
                "addresses.txt:{n}: a case, a verdict, why"
            );
            (words[0], verdict(words[1]))
        };
        let got: Vec<(String, Verdict)> = if words[0] == "lookup" {
            let answers: Vec<IpAddr> = if case == "none" {
                Vec::new()
            } else {
                case.split(',')
                    .map(|a| a.parse().expect("an answer"))
                    .collect()
            };
            vec![(case.to_string(), lookup(&answers, &own))]
        } else if case.contains('/') {
            ends(case)
                .iter()
                .map(|ip| (ip.to_string(), single(*ip, &own)))
                .collect()
        } else {
            let ip: IpAddr = case
                .parse()
                .unwrap_or_else(|_| panic!("addresses.txt:{n}: not an address"));
            vec![(case.to_string(), single(ip, &own))]
        };
        for (what, verdict) in got {
            judged += 1;
            if verdict != expected {
                failures.push(format!(
                    "addresses.txt:{n}: {what}: expected {expected:?}, got {verdict:?}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    assert!(judged > 150, "only {judged} cases were judged");
}

#[test]
fn the_table_names_the_deployments_own_addresses() {
    assert_eq!(own().len(), 3);
}

#[test]
fn the_host_s_own_on_link_prefixes_are_refused() {
    // Every interface's address and on-link prefix, as the proxy reads them
    // when it starts: each address is refused as the host's own.
    let prefixes = hostside_addr::interface_prefixes().expect("getifaddrs");
    assert!(
        prefixes.iter().any(|p| p.len == 8 && p.first() == "127.0.0.0".parse::<IpAddr>().unwrap()),
        "loopback's on-link prefix, 127.0.0.0/8, is among {:?}",
        prefixes
    );
    for p in &prefixes {
        let first = p.first();
        // Refused with the prefixes given: as the host's own, unless the
        // rule's fixed ranges refuse it first (loopback's, a private LAN's).
        let fixed = judge(first, &[]);
        let got = judge(first, &prefixes);
        let want = match fixed {
            Ok(()) => Err(AddressReason::Own),
            Err(reason) => Err(reason),
        };
        assert_eq!(got, want, "{p}: the block's first address is the host's own");
        // And it is written as the standard notation: no bits past the length.
        assert_eq!(Prefix::parse(&p.to_string()).as_ref(), Ok(p));
    }
}
