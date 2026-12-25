//! The capability front whole (crates/cap-front): a guest's frames in, and a gateway behind it
//! that reads plainly what it is sent.
//!
//! - No header whose name holds `capability` reaches the gateway, nor one of the hop's own.
//! - One request on a connection to the gateway, its end told in one way: nothing after it, so
//!   no second request is hidden in the first.
//! - The guest is answered in whole frames, and the front lets go of it.
#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use hostside_fuzz::{block_on, scratch, Src};
use hostside_gateway_front::{CapFront, BODY_MAX};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// The gateway's side of one connection. A panic here ends the process, as one in the target does.
async fn gateway(mut from: UnixStream) {
    let mut got = Vec::new();
    let mut buf = [0u8; 16384];
    let mut answered = false;
    loop {
        if !answered {
            if let Some(end) = request(&got) {
                assert_eq!(end, got.len(), "bytes after the request");
                answered = true;
                if from.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await.is_err() {
                    return;
                }
            }
        }
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                assert!(!answered, "bytes after the request");
                got.extend_from_slice(&buf[..n]);
            }
        }
    }
}

/// Where the request ends, once it is whole; its head is judged as soon as it is.
fn request(b: &[u8]) -> Option<usize> {
    let head = b.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let mut lines = b[..head - 4].split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let first = lines.next().unwrap();
    assert_eq!(first.iter().filter(|&&b| b == b' ').count(), 2, "{}", first.escape_ascii());
    assert!(first.ends_with(b" HTTP/1.1") || first.ends_with(b" HTTP/1.0"), "{}", first.escape_ascii());
    let (mut length, mut chunked) = (None, false);
    for line in lines {
        let colon = line.iter().position(|&b| b == b':').expect("a header without a colon");
        let name = std::str::from_utf8(&line[..colon]).expect("a header's name").to_ascii_lowercase();
        assert!(!name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic()), "{name:?}");
        assert!(!name.contains("capability"), "{name} reached the gateway");
        assert!(!["connection", "keep-alive", "te", "trailer", "upgrade", "proxy-connection", "proxy-authorization"].contains(&name.as_str()), "{name} reached the gateway");
        let value = line[colon + 1..].trim_ascii();
        assert!(!value.contains(&b'\r') && !value.contains(&0));
        if name == "content-length" {
            let n: usize = std::str::from_utf8(value).unwrap().parse().expect("a length");
            assert!(length.replace(n).is_none_or(|before| before == n), "two lengths");
        }
        if name == "transfer-encoding" {
            assert!(!chunked && value.eq_ignore_ascii_case(b"chunked"), "{}", value.escape_ascii());
            chunked = true;
        }
    }
    assert!(!(chunked && length.is_some()), "two ways to tell the end");
    if !chunked {
        let end = head + length.unwrap_or(0);
        assert!(end - head <= BODY_MAX);
        return (b.len() >= end).then_some(end);
    }
    let mut at = head;
    loop {
        let line = b[at..].windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&b[at..at + line]).unwrap().split(';').next().unwrap();
        let size = usize::from_str_radix(size, 16).expect("a chunk's size");
        at += line + 2;
        if size == 0 {
            // Trailers would be named here: the front passes none on.
            let rest = b.get(at..at + 2)?;
            assert_eq!(rest, b"\r\n", "a trailer reached the gateway");
            return Some(at + 2);
        }
        let end = b.get(at + size..at + size + 2)?;
        assert_eq!(end, b"\r\n");
        at += size + 2;
    }
}

fn http(s: &mut Src<'_>) -> Vec<u8> {
    const LINES: [&[u8]; 24] = [
        b"Host: cap", b"Capability-Client: x", b"capability_client: y", b"X-Capability.Grant: z", b"Connection: close", b"Connection: x-a, host", b"X-A: 1",
        b"Transfer-Encoding: chunked", b"Transfer-Encoding: gzip, chunked", b"Content-Length: 5", b"Content-Length: 0", b"Content-Length: 5, 5", b"Content-Length: +5",
        b"Transfer-Encoding : chunked", b"Upgrade: h2c", b"TE: trailers", b"Expect: 100-continue", b"Content-Length: 16777217", b" folded: 1", b"X-B: a\rCapability-C: 1",
        b"Proxy-Connection: keep-alive", b"Connection: content-length", b"Trailer: Capability-Client", b"Connection: transfer-encoding",
    ];
    const FIRST: [&[u8]; 8] = [
        b"POST /call/a HTTP/1.1", b"GET /call/a HTTP/1.1", b"POST /call/a HTTP/1.0", b"HEAD / HTTP/1.1", b"CONNECT a.example:443 HTTP/1.1", b"POST http://a.example/call/a?b HTTP/1.1",
        b"OPTIONS * HTTP/1.1", b"PRI * HTTP/2.0",
    ];
    let mut out = Vec::new();
    while !s.is_empty() {
        out.extend_from_slice(if s.u8() < 230 { s.pick(&FIRST) } else { s.bytes() });
        out.extend_from_slice(b"\r\n");
        for _ in 0..s.u8() % 8 {
            out.extend_from_slice(match s.u8() {
                n if n < 230 => LINES[usize::from(n) % LINES.len()],
                _ => s.bytes(),
            });
            out.extend_from_slice(s.pick(&[b"\r\n".as_slice(), b"\r\n", b"\r\n", b"\n"]));
        }
        out.extend_from_slice(b"\r\n");
        match s.u8() % 6 {
            0 | 1 => out.extend_from_slice(b"hello"),
            2 | 3 => {
                for _ in 0..s.u8() % 4 {
                    let data = s.bytes();
                    if !data.is_empty() {
                        out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
                        out.extend_from_slice(data);
                        out.extend_from_slice(b"\r\n");
                    }
                }
                out.extend_from_slice(s.pick(&[b"0\r\n\r\n".as_slice(), b"0\r\nCapability-Client: x\r\n\r\n", b"0\r\n", b"5\r\nhel"]));
            }
            4 => out.extend_from_slice(s.bytes()),
            _ => {}
        }
    }
    out
}

/// The bytes in frames of the seed's sizes, and the guest's end.
fn framed(bytes: &[u8], seed: u8, end: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in hostside_fuzz::pieces(bytes, seed) {
        out.extend_from_slice(&hostside_frame::head(piece.len() + 1));
        out.push(0);
        out.extend(piece);
    }
    match end % 8 {
        0 => out.extend_from_slice(&[0, 0, 0, 1, 2]),
        1 => out.extend_from_slice(&[0, 0, 0, 2, 1, 0]),
        2 => {}
        _ => out.extend_from_slice(&[0, 0, 0, 1, 1]),
    }
    out
}

static FRONT: OnceLock<(CapFront, std::path::PathBuf)> = OnceLock::new();

async fn start() {
    let dir = scratch("front");
    let guest = std::os::unix::net::UnixListener::bind(dir.join("guest")).expect("the guest's socket");
    let behind = UnixListener::bind(dir.join("gateway")).expect("the gateway's socket");
    tokio::spawn(async move {
        loop {
            let (from, _) = behind.accept().await.expect("accepted");
            tokio::spawn(gateway(from));
        }
    });
    let front = CapFront::from_listener(guest, dir.join("gateway")).expect("the front");
    let _ = FRONT.set((front, dir.join("guest")));
}

async fn guest(bytes: &[u8]) {
    let mut to = UnixStream::connect(&FRONT.get().unwrap().1).await.expect("connected");
    let (mut r, mut w) = to.split();
    let writes = async {
        let _ = w.write_all(bytes).await;
        let _ = w.shutdown().await;
    };
    let mut got = Vec::new();
    // A reset is an end like another.
    let _ = tokio::join!(writes, r.read_to_end(&mut got));
    let mut at = 0;
    let mut ended = 0;
    while at < got.len() {
        let head = got.get(at..at + 5).expect("a frame cut in its head");
        let len = hostside_frame::length(head[..4].try_into().unwrap()).expect("a frame's length");
        assert!(at + 4 + len <= got.len(), "a frame cut");
        assert!(head[4] == 0 || (len == 1 && head[4] <= 2));
        // After a `fin` a reset may still come, where the guest broke the framing; nothing else.
        assert!(ended == 0 || (ended == 1 && head[4] == 2), "a frame after the end");
        ended = head[4];
        at += 4 + len;
    }
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let (how, seed, end) = (s.u8(), s.u8(), s.u8());
    let bytes = match how % 4 {
        0 => s.0.to_vec(),
        1 => framed(s.0, seed, end),
        _ => framed(&http(&mut s), seed, end),
    };
    block_on(async {
        if FRONT.get().is_none() {
            start().await;
        }
        tokio::time::timeout(Duration::from_secs(8), guest(&bytes)).await.expect("the front held the guest");
        // And nothing of it stays.
        for _ in 0..2000 {
            if FRONT.get().unwrap().0.counters().tunnels_open == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("a tunnel stayed open");
    });
});
