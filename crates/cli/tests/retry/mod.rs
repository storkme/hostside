//! A socket read for tests that a signal does not end. With a read timeout set, Linux gives
//! `EINTR` rather than restart the call, and a signal can reach a test while it reads.

use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::time::Instant;

/// `read`, again while it is interrupted, for as long as the socket's read timeout from now:
/// each further try waits only what is left of it. Every other answer is the read's own.
pub fn read(s: &mut UnixStream, buf: &mut [u8]) -> io::Result<usize> {
    let limit = s.read_timeout()?.expect("the socket has a read timeout");
    let deadline = Instant::now() + limit;
    let answer = loop {
        match s.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break Err(io::ErrorKind::TimedOut.into());
                }
                s.set_read_timeout(Some(left))?;
            }
            answer => break answer,
        }
    };
    s.set_read_timeout(Some(limit))?;
    answer
}
