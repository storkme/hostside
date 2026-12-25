//! The runner's one read of a guest (crates/runner, agent.rs): the `ready` frame.
//!
//! - What it keeps is three closed things: a version that is its own, a word of three, a build
//!   of the stamp's letters.
//! - Where the broker's reader takes the same frame, the two say the same.
#![no_main]

use std::io::Write;
use std::time::Duration;

use hostside_fuzz::{block_on, Src};
use hostside_proto::proto;
use hostside_runner::agent::{read_ready, AgentError, PROBE_FRAME_MAX};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let bytes = if s.u8() & 1 == 0 {
        s.0.to_vec()
    } else {
        let t = if s.u8() == 0xff { s.u8() } else { 1 };
        [&hostside_frame::head(s.0.len() + 1)[..], &[t], s.0].concat()
    };
    let said = block_on(async {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        // Within a socket's buffer, so no reader is needed first.
        (&theirs).write_all(&bytes[..bytes.len().min(32 * 1024)]).expect("written");
        drop(theirs);
        ours.set_nonblocking(true).expect("set");
        let mut ours = tokio::net::UnixStream::from_std(ours).expect("a stream");
        read_ready(&mut ours, Duration::from_secs(5)).await
    });
    match said {
        Err(AgentError::TimedOut(_)) => panic!("the probe waited"),
        Err(_) => {}
        Ok(ready) => {
            assert!(bytes.len() >= 5 && bytes[4] == 1);
            let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
            assert!(len <= PROBE_FRAME_MAX);
            assert_eq!(ready.v, u32::from(proto::VERSION));
            assert!(matches!(ready.work, None | Some("rw" | "ro" | "none")));
            if let Some(b) = &ready.build {
                assert!(b.len() <= 64 && b.bytes().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c)));
            }
            if let Some(theirs) = proto::parse::<proto::Ready>(&bytes[5..4 + len]) {
                assert_eq!(theirs.v, proto::VERSION);
                assert_eq!(ready.boot_ms, Some(theirs.boot_ms));
                assert!(ready.work.is_none_or(|w| w == theirs.work));
                assert!(ready.build.is_none() || ready.build == theirs.build);
            }
        }
    }
});
