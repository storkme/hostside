//! Bidirectional framed tunnel relay between a guest stream (`TcpStream` or
//! `UnixStream`) and a framed host connection (`TUNNEL_DATA`, `TUNNEL_FIN`,
//! `TUNNEL_RST`).
//!
//! Used by both the outbound loopback bridge (`bridge.rs`) and inbound
//! `connect` (`connect.rs`).

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use hostside_proto::frame;
use hostside_proto::proto::ty;

use crate::conn::Conn;
use crate::vsock::Stream;

/// A guest-side byte stream that can be cloned for full-duplex relay,
/// half-closed on `TUNNEL_FIN`, and aborted on `TUNNEL_RST`.
pub trait Peer: Read + Write + Send + 'static {
    fn try_clone_peer(&self) -> io::Result<Self>
    where
        Self: Sized;
    fn shutdown_peer(&self, how: Shutdown);
    fn abort_peer(&self);
}

impl Peer for TcpStream {
    fn try_clone_peer(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_peer(&self, how: Shutdown) {
        let _ = self.shutdown(how);
    }

    /// Sets `SO_LINGER=0` so the peer sees a reset, not a quiet end.
    fn abort_peer(&self) {
        unsafe {
            let linger = libc::linger { l_onoff: 1, l_linger: 0 };
            libc::setsockopt(
                self.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &linger as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            );
        }
    }
}

impl Peer for UnixStream {
    fn try_clone_peer(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_peer(&self, how: Shutdown) {
        let _ = self.shutdown(how);
    }

    fn abort_peer(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

/// Relays bytes both ways between `peer` and the framed host stream (`host_w`,
/// `host_r`), joining the uplink thread before returning.
pub fn relay<P: Peer>(peer: P, host_w: Arc<Conn>, host_r: Stream) {
    let Ok(peer_r) = peer.try_clone_peer() else {
        let _ = host_w.send(ty::TUNNEL_RST, &[]);
        peer.shutdown_peer(Shutdown::Both);
        return;
    };
    let up_w = Arc::clone(&host_w);
    let Ok(up) = std::thread::Builder::new().spawn(move || uplink(peer_r, up_w)) else {
        let _ = host_w.send(ty::TUNNEL_RST, &[]);
        peer.shutdown_peer(Shutdown::Both);
        return;
    };
    downlink(peer, host_r, &host_w);
    let _ = up.join();
}

/// Guest peer to host: bytes as `TUNNEL_DATA`, clean EOF as `TUNNEL_FIN`,
/// read error as `TUNNEL_RST`.
fn uplink<P: Peer>(mut peer: P, host_w: Arc<Conn>) {
    let mut buf = vec![0u8; frame::DATA_MAX];
    loop {
        match peer.read(&mut buf) {
            Ok(0) => {
                let _ = host_w.send(ty::TUNNEL_FIN, &[]);
                return;
            }
            Ok(n) => {
                if host_w.send(ty::TUNNEL_DATA, &buf[..n]).is_err() {
                    host_w.close();
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = host_w.send(ty::TUNNEL_RST, &[]);
                return;
            }
        }
    }
}

/// Host to guest peer: `TUNNEL_DATA` written to peer, `TUNNEL_FIN` shuts down
/// peer's write half while continuing to watch `host` for `TUNNEL_RST` or EOF,
/// `TUNNEL_RST` aborts peer cleanly, and host EOF closes both directions.
fn downlink<P: Peer>(mut peer: P, mut host: Stream, host_w: &Conn) {
    let mut fin_seen = false;
    loop {
        match frame::read(&mut host) {
            Ok(Ok(frame::Found::Frame(ty::TUNNEL_DATA, payload))) => {
                if fin_seen || peer.write_all(&payload).is_err() {
                    let _ = host_w.send(ty::TUNNEL_RST, &[]);
                    break;
                }
            }
            Ok(Ok(frame::Found::Frame(ty::TUNNEL_FIN, _))) => {
                if fin_seen {
                    let _ = host_w.send(ty::TUNNEL_RST, &[]);
                    break;
                }
                fin_seen = true;
                // Far end will send no more: peer reads EOF on its read side.
                // Keep reading `host` so a later TUNNEL_RST or EOF still tears down `peer`.
                peer.shutdown_peer(Shutdown::Write);
            }
            Ok(Ok(frame::Found::Frame(ty::TUNNEL_RST, _))) => {
                peer.abort_peer();
                peer.shutdown_peer(Shutdown::Read);
                return;
            }
            // Host connection gone or unexpected frame: close peer both ways.
            _ => break,
        }
    }
    peer.shutdown_peer(Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fin_then_rst_or_eof_tears_down_peer() {
        let mut host_fds = [0i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, host_fds.as_mut_ptr()) }, 0);
        let (conn, reader) = Conn::new(Stream::from_raw(host_fds[0])).unwrap();
        let mut host = Stream::from_raw(host_fds[1]);

        let (peer_a, mut peer_b) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            relay(peer_a, conn, reader);
        });

        // Host sends TUNNEL_FIN; peer_b sees EOF on read, while peer_b has not closed write yet.
        frame::write(&mut host, ty::TUNNEL_FIN, &[]).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(peer_b.read(&mut buf).unwrap(), 0);

        // Host then sends TUNNEL_RST; downlink must still catch it and tear down peer_a so uplink wakes and relay exits.
        frame::write(&mut host, ty::TUNNEL_RST, &[]).unwrap();
        t.join().unwrap();
    }
}
