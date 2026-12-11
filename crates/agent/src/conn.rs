//! The one connection every operation runs on: its writer, one under a
//! lock so two frames never interleave, and its reads of the host's frames.
//!
//! The protocol itself (the frame, the type numbers, the refusal words and
//! the JSON bodies) is `hostside-proto`'s, shared with the broker and the runner:
//! docs/engine.md has the table.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use hostside_proto::frame;
use hostside_proto::proto::{code, cut, ty, Error, MESSAGE_MAX};
use serde::Serialize;

use crate::vsock::Stream;

/// A connection, written to from any thread: the frame writer is one, under
/// a lock, so two frames never interleave.
pub struct Conn {
    writer: Mutex<Stream>,
    closed: AtomicBool,
}

impl Conn {
    /// Takes the socket: the writer keeps it, and a reading handle comes
    /// back for the thread that reads the host's frames.
    pub fn new(stream: Stream) -> io::Result<(Arc<Conn>, Stream)> {
        let reader = stream.try_clone()?;
        let conn = Arc::new(Conn { writer: Mutex::new(stream), closed: AtomicBool::new(false) });
        Ok((conn, reader))
    }

    pub fn send(&self, t: u8, payload: &[u8]) -> io::Result<()> {
        let mut w = self.writer.lock().map_err(|_| poison())?;
        frame::write(&mut *w, t, payload)
    }

    pub fn send_json<T: Serialize>(&self, t: u8, body: &T) -> io::Result<()> {
        let json = serde_json::to_vec(body).map_err(|_| poison())?;
        self.send(t, &json)
    }

    /// The refusal: an `error` frame, the last of the operation. The
    /// message is cut to [`MESSAGE_MAX`]: a cause, never a page.
    pub fn refuse(&self, code: &str, message: impl Into<String>) {
        log_refusal(code);
        let message = cut(message.into(), MESSAGE_MAX);
        let _ = self.send_json(ty::ERROR, &Error { code: code.to_string(), message });
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// The end of the connection from this side: shut both ways, so a
    /// thread blocked in a read wakes, and whatever it reads is gone.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Ok(w) = self.writer.lock() {
            w.shutdown(libc::SHUT_RDWR);
        }
    }
}

fn poison() -> std::io::Error {
    std::io::Error::other("a lock is poisoned")
}

fn log_refusal(code: &str) {
    crate::log!("refused: {code}");
}

/// Reads one frame; `Ok(None)` is a connection gone at a frame boundary.
pub fn read_frame(reader: &mut Stream) -> Result<Option<(u8, Vec<u8>)>, ()> {
    match frame::read(reader) {
        Ok(Ok(frame::Found::Frame(t, p))) => Ok(Some((t, p))),
        Ok(Ok(frame::Found::Closed)) => Ok(None),
        Ok(Err(bad)) => {
            crate::log!("refused: {} ({})", code::BAD_FRAME, bad);
            Err(())
        }
        Err(e) => {
            crate::log!("connection gone: {}", e.kind());
            Err(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal is one `error` frame, its message cut to [`MESSAGE_MAX`] on
    /// a character's boundary; then the reader finds the connection gone.
    #[test]
    fn a_refusal_is_one_error_frame() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) }, 0);
        let (conn, _reader) = Conn::new(Stream::from_raw(fds[0])).unwrap();
        let mut host = Stream::from_raw(fds[1]);
        conn.refuse(code::ESCAPE, "3 entries");
        conn.refuse(code::IO_ERROR, format!("{}é", "x".repeat(MESSAGE_MAX - 1)));
        conn.close();
        assert!(conn.is_closed());
        let Ok(Ok(frame::Found::Frame(t, body))) = frame::read(&mut host) else { panic!("no frame") };
        assert_eq!((t, body.as_slice()), (ty::ERROR, &br#"{"code":"escape","message":"3 entries"}"#[..]));
        let Ok(Ok(frame::Found::Frame(t, body))) = frame::read(&mut host) else { panic!("no frame") };
        let e: Error = serde_json::from_slice(&body).unwrap();
        assert_eq!((t, e.code.as_str(), e.message.len()), (ty::ERROR, code::IO_ERROR, MESSAGE_MAX - 1));
        assert_eq!(read_frame(&mut host), Ok(None));
    }
}
