//! The log of a detached command (crates/agent, cmdlog.rs): what the writer wrote the reader
//! gives back, from any offset; and a file of any bytes, as a guest's crash may leave one, is
//! read as far as its records are whole and no further.
#![no_main]

#[path = "../../crates/agent/src/cmdlog.rs"]
#[allow(dead_code)]
mod cmdlog;

use std::fs::File;
use std::io::Write;

use cmdlog::{LogReader, Next, Outcome, Writer, HEADER, LOG_MAX, RECORD_MAX};
use hostside_fuzz::Src;
use libfuzzer_sys::fuzz_target;

fn file() -> File {
    File::from(rustix::fs::memfd_create("cmdlog", rustix::fs::MemfdFlags::CLOEXEC).expect("a file in memory"))
}

/// The output as (stream, byte) from the reader's position on, and where it stopped.
fn read(r: &mut LogReader, limit: u64) -> (Vec<(u8, Vec<u8>)>, bool, u64) {
    let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
    loop {
        match r.next_record(limit).expect("a read") {
            Next::Record(stream, bytes) => {
                assert!(!bytes.is_empty() && bytes.len() <= RECORD_MAX);
                match out.last_mut() {
                    Some((s, b)) if *s == stream => b.extend_from_slice(bytes),
                    _ => out.push((stream, bytes.to_vec())),
                }
            }
            Next::Wait => return (out, false, r.pos()),
            Next::Torn => return (out, true, r.pos()),
        }
    }
}

/// The same output without its first `n` bytes.
fn without(out: &[(u8, Vec<u8>)], mut n: usize) -> Vec<(u8, Vec<u8>)> {
    let mut rest = Vec::new();
    for (s, b) in out {
        let cut = n.min(b.len());
        n -= cut;
        if cut < b.len() {
            rest.push((*s, b[cut..].to_vec()));
        }
    }
    rest
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let how = s.u8();

    // Any bytes, and any length said to be committed.
    let mut raw = file();
    raw.write_all(s.0).unwrap();
    let limit = if how & 1 == 0 { s.0.len() as u64 } else { u64::from(how) * 3 };
    let (out, torn, pos) = read(&mut LogReader::new(raw.try_clone().unwrap()), limit);
    let mut at = 0usize;
    let mut plain = Vec::new();
    let due_torn = loop {
        if (at + HEADER) as u64 > limit {
            break false;
        }
        let Some(h) = s.0.get(at..at + HEADER) else { break true };
        let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
        if !(1..=2).contains(&h[0]) || !(1..=RECORD_MAX).contains(&len) {
            break true;
        }
        if (at + HEADER + len) as u64 > limit {
            break false;
        }
        let Some(b) = s.0.get(at + HEADER..at + HEADER + len) else { break true };
        plain.extend(b.iter().map(|b| (h[0], *b)));
        at += HEADER + len;
    };
    assert_eq!((torn, pos), (due_torn, at as u64));
    assert!(out.iter().flat_map(|(s, b)| b.iter().map(|b| (*s, *b))).eq(plain.iter().copied()));

    // The writer's file.
    let f = file();
    let mut w = Writer::new(f.try_clone().unwrap());
    let mut gave: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut total = 0;
    while !s.is_empty() {
        let op = s.u8();
        let stream = 1 + (op & 1);
        let bytes = match op {
            // Past the cap in one: it costs, so it is asked for twice over.
            0xfe if s.u8() == 0xfe => vec![op; LOG_MAX as usize + 7],
            0xf0.. => vec![op; RECORD_MAX - 1 + usize::from(s.u16()) * 2],
            _ => s.bytes().to_vec(),
        };
        let outcome = w.write(stream, &bytes).expect("a write");
        let took = (w.out_bytes() - total) as usize;
        total = w.out_bytes();
        assert_eq!(outcome == Outcome::Wrote, took == bytes.len() && total < LOG_MAX || bytes.is_empty());
        assert_eq!(w.capped(), total == LOG_MAX);
        if took > 0 {
            match gave.last_mut() {
                Some((s, b)) if *s == stream => b.extend_from_slice(&bytes[..took]),
                _ => gave.push((stream, bytes[..took].to_vec())),
            }
        }
        if w.capped() {
            break;
        }
    }
    let end = w.file_len();
    assert_eq!(f.metadata().unwrap().len(), end);
    let mut r = LogReader::new(f.try_clone().unwrap());
    assert!(read(&mut r, end) == (gave.clone(), false, end), "read back otherwise");
    r.seek(0);
    assert_eq!(r.scan(end).unwrap(), (total, end));
    for from in [0, 1, total / 2, total.saturating_sub(1), total, total + 1, u64::from(how) * 97] {
        let found = r.locate(from, end).unwrap();
        assert_eq!(found.offset, from.min(total));
        match found.mid {
            Some((stream, left)) => r.start_mid(stream, left, found.file_pos),
            None => r.seek(found.file_pos),
        }
        assert!(read(&mut r, end).0 == without(&gave, from.min(total) as usize), "from {from} it reads otherwise");
    }
    // Cut under it, as a guest that ended would leave it: whole records alone, and no fault.
    if end > 0 {
        let cut = end * u64::from(how) / 256;
        f.set_len(cut).unwrap();
        r.seek(0);
        let (bytes, stop) = r.scan(end).unwrap();
        assert!(stop <= cut && bytes <= total);
        r.seek(0);
        assert_eq!(r.scan(stop).unwrap(), (bytes, stop));
    }
});
