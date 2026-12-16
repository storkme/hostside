//! AF_VSOCK, by hand over `libc`: a listener the host connects to, and a
//! stream the bridge connects out on. The constants are Linux's own
//! (`include/uapi/linux/vm_sockets.h`), written here so that no crate stands
//! between the agent and the socket.
//!
//! One rule of the transport, measured twice on 2026-11-28 (proposal 0003,
//! section 5): **a half-close does not travel**, and a close is seen only
//! when it is whole. So nothing above this module reads an end of stream as
//! a message: a read that returns nothing means the connection is gone, and
//! every end is a frame (`frame` and `proto`).

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::io::AsFd;

pub const AF_VSOCK: libc::c_int = 40;
/// Any CID: what a listener binds to.
pub const VMADDR_CID_ANY: u32 = u32::MAX;
/// The host's CID, by the protocol's own definition.
pub const VMADDR_CID_HOST: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrVm {
    svm_family: u16,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_zero: [u8; 4],
}

impl SockAddrVm {
    fn new(cid: u32, port: u32) -> Self {
        SockAddrVm {
            svm_family: AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_zero: [0; 4],
        }
    }
}

fn last_os_error(what: &str) -> io::Error {
    io::Error::other(format!("{what}: {}", io::Error::last_os_error()))
}

/// A stream socket over the vsock.
pub struct Stream {
    fd: OwnedFd,
}

impl Stream {
    /// Connects to `cid` on `port`: the host's proxy, from the bridge.
    pub fn connect(cid: u32, port: u32) -> io::Result<Stream> {
        let fd = socket()?;
        let mut addr = SockAddrVm::new(cid, port);
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                &mut addr as *mut SockAddrVm as *mut libc::sockaddr,
                std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(last_os_error("vsock connect"));
        }
        Ok(Stream { fd })
    }

    /// The peer's CID, as the socket itself says (`getpeername`): the one
    /// fact the agent obeys the host by.
    pub fn peer_cid(&self) -> io::Result<u32> {
        let mut addr = SockAddrVm::new(0, 0);
        let mut len = std::mem::size_of::<SockAddrVm>() as libc::socklen_t;
        let rc = unsafe {
            libc::getpeername(
                self.fd.as_raw_fd(),
                &mut addr as *mut SockAddrVm as *mut libc::sockaddr,
                &mut len,
            )
        };
        if rc < 0 {
            return Err(last_os_error("vsock getpeername"));
        }
        Ok(addr.svm_cid)
    }

    /// A connected pair of streams, as `socketpair(2)` with `SOCK_CLOEXEC`: for a test that
    /// wants the agent's `Stream` over one end.
    #[cfg(test)]
    pub(crate) fn pair() -> io::Result<(Stream, Stream)> {
        use std::os::unix::net::UnixStream;
        let (a, b) = UnixStream::pair()?;
        Ok((Stream { fd: a.into() }, Stream { fd: b.into() }))
    }

    /// Another handle on the same socket, for a thread of its own.
    pub fn try_clone(&self) -> io::Result<Stream> {
        let fd = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(last_os_error("vsock dup"));
        }
        Ok(Stream { fd: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    /// Ends one way of the stream, or both. A wake-up for a thread blocked
    /// in a read on this socket, never a message.
    pub fn shutdown(&self, how: libc::c_int) {
        unsafe {
            libc::shutdown(self.fd.as_raw_fd(), how);
        }
    }

}

impl AsFd for Stream {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe { libc::write(self.fd.as_raw_fd(), buf.as_ptr() as *const _, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A listening socket: the host's door into the agent.
pub struct Listener {
    fd: OwnedFd,
    port: u32,
}

impl Listener {
    /// Binds to every CID on `port` and listens. The CIDs that may speak
    /// are judged at accept, by the peer's.
    pub fn bind(port: u32, backlog: i32) -> io::Result<Listener> {
        let fd = socket()?;
        let mut addr = SockAddrVm::new(VMADDR_CID_ANY, port);
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &mut addr as *mut SockAddrVm as *mut libc::sockaddr,
                std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(last_os_error("vsock bind"));
        }
        let rc = unsafe { libc::listen(fd.as_raw_fd(), backlog) };
        if rc < 0 {
            return Err(last_os_error("vsock listen"));
        }
        Ok(Listener { fd, port })
    }

    pub fn port(&self) -> u32 {
        self.port
    }

    /// The next connection and its peer's CID. A connection that fails at
    /// accept is skipped by the caller, as a listener does.
    pub fn accept(&self) -> io::Result<(Stream, u32)> {
        let fd = unsafe { libc::accept4(self.fd.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let stream = Stream { fd: unsafe { OwnedFd::from_raw_fd(fd) } };
        let cid = stream.peer_cid()?;
        Ok((stream, cid))
    }
}

fn socket() -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(last_os_error("vsock socket"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_constants_are_linux_s() {
        assert_eq!(std::mem::size_of::<SockAddrVm>(), 16);
        assert_eq!(VMADDR_CID_HOST, 2);
    }
}
