//! The SOCKS5 handshake (crates/proxy, socks.rs): the same in one piece and in many, the same
//! as RFC 1928 read plainly, and not a byte of the tunnel after it is taken. A refused request
//! is read to its end, so that the close is a clean one.
#![no_main]

use hostside_fuzz::{block_on, Io};
use hostside_proxy::fuzz::handshake;
use libfuzzer_sys::fuzz_target;

/// Where the request of a refused one ends, as far as its address type tells.
fn refused_end(at: usize, r: &[u8]) -> usize {
    at + 4 + match r[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => r.get(4).map_or(0, |&len| 1 + usize::from(len) + 2),
        _ => 0,
    }
}

/// The handshake read plainly: the answer, and how many bytes a whole one took.
fn plainly(b: &[u8]) -> Result<((Vec<u8>, u16), usize), (&'static str, usize)> {
    let closed = ("closed", b.len());
    let n = 2 + usize::from(*b.get(1).ok_or(closed)?);
    let methods = b.get(2..n).ok_or(closed)?;
    if b[0] != 5 || !methods.contains(&0) {
        return Err(("greeting", n));
    }
    let r = &b[n..];
    let head = r.get(..4).ok_or(closed)?;
    if head[0] != 5 || head[2] != 0 {
        return Err(("malformed", refused_end(n, r)));
    }
    if head[1] != 1 {
        return Err(("command", refused_end(n, r)));
    }
    if head[3] != 3 {
        return Err(("address_type", refused_end(n, r)));
    }
    let len = usize::from(*r.get(4).ok_or(closed)?);
    let name = r.get(5..5 + len).ok_or(closed)?;
    let port = r.get(5 + len..7 + len).ok_or(closed)?;
    Ok(((name.to_vec(), u16::from_be_bytes([port[0], port[1]])), n + 7 + len))
}

fuzz_target!(|data: &[u8]| {
    let Some((&seed, bytes)) = data.split_first() else { return };
    let run = |seed| {
        let mut io = Io::new(bytes, seed);
        let said = block_on(handshake(&mut io));
        (said, io.left(), io.written)
    };
    let one = run(0);
    assert_eq!(run(seed), one, "in pieces and whole");
    let (said, left, written) = one;
    match plainly(bytes) {
        Ok((request, took)) => {
            assert_eq!(said, Ok(request));
            assert_eq!(left, bytes.len() - took, "bytes of the tunnel were taken");
        }
        Err((word, took)) => {
            assert_eq!(said, Err(word));
            assert_eq!(left, bytes.len().saturating_sub(took), "a refused request is not read to its end");
        }
    }
    let greeted = !matches!(said, Err("greeting")) && !written.is_empty();
    assert_eq!(written, if greeted { &[5u8, 0][..] } else { &[] });
});
