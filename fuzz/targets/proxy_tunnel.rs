//! The guest's side of a tunnel (crates/proxy, tunnel.rs), over real sockets.
//!
//! The frames are read a second time here, plainly, and the outside must have got:
//! under `enforce`, every whole data frame's payload if the first record passes the name
//! check, else **nothing at all**; under `log` and with no check, every whole payload.
#![no_main]

use std::io::{ErrorKind, Read};
use std::sync::OnceLock;

use hostside_fuzz::{block_on, Src};
use hostside_proxy::fuzz::{uplink, verdict};
use libfuzzer_sys::fuzz_target;
use tokio::io::AsyncWriteExt;

const NAME: &str = "a.example";

fn hello() -> Vec<u8> {
    let list = [&[0, 0, NAME.len() as u8][..], NAME.as_bytes()].concat();
    let data = [&[0, list.len() as u8][..], &list].concat();
    let ext = [&[0, 0, 0, data.len() as u8][..], &data].concat();
    let body = [&[3, 3][..], &[7; 32], &[0, 0, 2, 0x13, 1, 1, 0, 0, ext.len() as u8], &ext].concat();
    [&[0x16, 3, 1, 0, body.len() as u8 + 4, 1, 0, 0, body.len() as u8][..], &body].concat()
}

/// The payload of every whole data frame up to the tunnel's end, and the end's word.
fn plainly(mut b: &[u8]) -> (Vec<u8>, &'static str, bool) {
    let mut payload = Vec::new();
    loop {
        if b.is_empty() {
            return (payload, "closed", false);
        }
        if b.len() < 5 {
            return (payload, "closed", false);
        }
        let len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
        match (len, b[4]) {
            (1, 1) => return (payload, "fin", false),
            (1, 2) => return (payload, "rst", false),
            (1..=65537, 0) => {}
            _ => return (payload, "bad_frame", false),
        }
        let Some(data) = b.get(5..4 + len) else { return (payload, "closed", b.len() > 5) };
        payload.extend_from_slice(data);
        b = &b[4 + len..];
    }
}

fn frames(s: &mut Src<'_>) -> Vec<u8> {
    let hello = hello();
    let mut at = 0;
    let mut out = Vec::new();
    while !s.is_empty() && out.len() < 120_000 {
        let (ty, data): (u8, Vec<u8>) = match s.u8() {
            0..=99 => {
                // The next piece of a good hello.
                let n = (1 + usize::from(s.u8())).min(hello.len() - at);
                at += n;
                (0, hello[at - n..at].to_vec())
            }
            100..=199 => (0, s.bytes().to_vec()),
            200..=209 => (1, Vec::new()),
            210..=214 => (2, Vec::new()),
            215..=219 => (0, vec![s.u8(); 65535 + usize::from(s.u8() % 3)]),
            220..=229 => (s.u8(), s.bytes().to_vec()),
            _ => {
                out.extend_from_slice(s.bytes());
                continue;
            }
        };
        out.extend_from_slice(&hostside_frame::head(data.len() + 1));
        out.push(ty);
        out.extend(data);
    }
    out
}

async fn run(bytes: &[u8], enforce: Option<bool>) -> (&'static str, u64, Vec<u8>) {
    static OUTSIDE: OnceLock<tokio::net::TcpListener> = OnceLock::new();
    if OUTSIDE.get().is_none() {
        let _ = OUTSIDE.set(tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a listener"));
    }
    let listener = OUTSIDE.get().unwrap();
    let to = listener.local_addr().unwrap();
    let (ours, far) = tokio::join!(tokio::net::TcpStream::connect(to), listener.accept());
    let (ours, far) = (ours.expect("connected"), far.expect("accepted").0);
    let (guest, mut mine) = tokio::net::UnixStream::pair().expect("a pair");
    let writes = async {
        // A reader that ended early is no fault of the writer's.
        let _ = mine.write_all(bytes).await;
        let _ = mine.shutdown().await;
    };
    let reads = async {
        let mut got = Vec::new();
        loop {
            let mut buf = [0u8; 65536];
            far.readable().await.expect("readable");
            match far.try_read(&mut buf) {
                Ok(0) => return got,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("the outside's read: {e}"),
            }
        }
    };
    let ((end, sent), got, ()) = tokio::join!(uplink(guest, ours, enforce, NAME), reads, writes);
    // No TIME_WAIT left behind: the next run's port is free at once.
    let far = far.into_std().unwrap();
    let linger = libc::linger { l_onoff: 1, l_linger: 0 };
    // SAFETY: a live descriptor, and a `linger` of the length given.
    unsafe {
        libc::setsockopt(std::os::fd::AsRawFd::as_raw_fd(&far), libc::SOL_SOCKET, libc::SO_LINGER, std::ptr::from_ref(&linger).cast(), size_of::<libc::linger>() as u32);
    }
    let _ = (&far).read(&mut [0u8; 1]);
    (end, sent, got)
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let how = s.u8();
    let enforce = [None, Some(false), Some(true), Some(true)][usize::from(how % 4)];
    let bytes = if how & 4 == 0 { frames(&mut s) } else { s.0.to_vec() };
    let (payload, end, cut) = plainly(&bytes);
    let (said, sent, got) = block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(8), run(&bytes, enforce)).await.expect("the uplink hung")
    });
    assert_eq!(sent, got.len() as u64, "the count is not what went out");
    let checked = verdict(&payload, NAME);
    match (enforce, checked) {
        (Some(true), Some(Ok(()))) | (Some(false) | None, _) => {
            assert!(got == payload, "the outside got other bytes ({} of {})", got.len(), payload.len());
            assert_eq!(said, end);
        }
        (Some(true), Some(Err(word))) => {
            assert!(got.is_empty(), "bytes went out past the name check");
            assert_eq!(said, word.word());
        }
        (Some(true), None) => {
            assert!(got.is_empty(), "bytes went out before the name check");
            let held = !payload.is_empty();
            let refused = matches!(end, "closed" | "fin") && (held || cut);
            assert_eq!(said, if refused { "not_tls" } else { end });
        }
    }
});
