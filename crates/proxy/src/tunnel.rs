//! The tunnel, framed on the guest's side (docs/runner.md, *One connection*,
//! step 8; docs/engine.md, *The bridge*): frames `u32_be length | u8 type |
//! payload`, where **length counts the type byte and the payload**.
//!
//! The header of a frame is judged before a byte of its payload is read:
//! data of at most 64 KiB of payload, `fin` and `rst` with none, and
//! nothing else. Anything else is `bad_frame`: an `rst` to the guest, the
//! outside dropped.
//!
//! | type | from the guest | to the guest |
//! |---|---|---|
//! | `0x00` data | written to the outside | what the outside sent |
//! | `0x01` fin | `shutdown(Write)` on the outside | the outside's end of stream |
//! | `0x02` rst | the outside dropped at once | the outside failed or reset |
//!
//! **Backpressure** is structural: each direction holds one frame, read
//! whole and written whole before the next is read, so a direction is never
//! read faster than the other end drains it, and at most 64 KiB and a
//! header are held per direction (the bound is 256 KiB). A guest that stops
//! reading stalls the outside's sender in the kernel's buffers, not here.
//!
//! The tunnel ends when both ways have had their fin, at an rst, when the
//! guest's connection closes (the outside is dropped), or when the policy
//! or a shutdown says so. Both directions are polled on one task and the
//! end is decided in one place: what is still running is dropped there, so
//! the guest's `rst` never interleaves with a data frame, and the outside's
//! close is a reset (a linger of zero) when it is a drop, a quiet close
//! when both ways had their fin.

use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use crate::proxy::Shared;
use crate::refusal::Refusal;

/// The most payload of a data frame, each way.
pub const DATA_MAX: usize = 64 << 10;
/// A frame's header: the length and the type.
const HEADER: usize = 5;
/// The most a frame's length says: a data frame's payload and the type byte.
const DATA_FRAME_MAX: u32 = DATA_MAX as u32 + 1;
const DATA: u8 = 0x00;
const FIN: u8 = 0x01;
const RST: u8 = 0x02;
/// `rst` as the guest reads it: length 1, type `0x02`.
const RST_FRAME: [u8; HEADER] = [0, 0, 0, 1, RST];

/// How a tunnel ended, for the log: a word, and the bytes each way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Both ways had their fin.
    BothFin,
    /// The guest sent `rst`.
    GuestRst,
    /// The outside failed or was reset: an `rst` went to the guest.
    OutsideRst,
    /// The guest's connection closed before both fins.
    GuestClosed,
    /// A write to the outside failed after the outside's own fin: nothing
    /// to say.
    OutsideFailed,
    /// A frame that is not the tunnel's.
    BadFrame,
    /// The policy changed, and the tunnel no longer passes.
    PolicyChanged,
    /// The proxy's shutdown.
    Shutdown,
    /// A socket could not be cloned for the tunnel's directions.
    Fault,
}

impl End {
    pub const fn word(self) -> &'static str {
        match self {
            End::BothFin => "both_fin",
            End::GuestRst => "guest_rst",
            End::OutsideRst => "outside_rst",
            End::GuestClosed => "guest_closed",
            End::OutsideFailed => "outside_failed",
            End::BadFrame => "bad_frame",
            End::PolicyChanged => "policy_changed",
            End::Shutdown => "shutdown",
            End::Fault => "fault",
        }
    }

    /// The refusal word it is counted under, if any.
    pub const fn refusal(self) -> Option<Refusal> {
        match self {
            End::BadFrame => Some(Refusal::BadFrame),
            End::PolicyChanged => Some(Refusal::PolicyChanged),
            _ => None,
        }
    }

    /// Whether an `rst` is written to the guest before the close.
    const fn resets_guest(self) -> bool {
        matches!(self, End::BadFrame | End::OutsideRst | End::PolicyChanged)
    }

    /// Whether the outside is dropped with a reset rather than closed.
    const fn drops_outside(self) -> bool {
        !matches!(self, End::BothFin | End::OutsideFailed)
    }
}

/// Runs one tunnel until its end, which it logs (the word and the bytes
/// each way; never a name, an address or a byte).
pub async fn run(guest: UnixStream, outside: TcpStream, live: &crate::proxy::Live, shared: &Arc<Shared>) -> End {
    let guest = guest;
    let outside = outside;
    let counts = Arc::clone(&shared.counts);
    // A clone of each socket for each direction, and the originals kept
    // here: a clone's drop closes nothing (tokio's split halves shut down
    // on drop, which would turn a reset into a quiet end), so the tunnel's
    // end is decided once, below.
    let (guest_r, guest_w, outside_r, outside_w) = match (
        dup(&guest),
        dup(&guest),
        dup(&outside),
        dup(&outside),
    ) {
        (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
        _ => {
            tracing::info!(how = End::Fault.word(), "ended");
            return End::Fault;
        }
    };
    let mut up: Option<Up> = Some(Box::pin(uplink(guest_r, outside_w, Arc::clone(&counts))));
    let mut down: Option<Down> = Some(Box::pin(downlink(outside_r, guest_w, Arc::clone(&counts))));
    let mut stop = Box::pin(live.stop.notified());
    let (mut guest_fin, mut outside_fin) = (false, false);
    // Whether the outside's failure already sent its `rst` (the downlink's).
    let mut rst_sent = false;
    let (mut egress, mut ingress) = (0u64, 0u64);
    let outcome = 'tunnel: loop {
        let next = PollFn { stop: &mut stop, up: up.as_mut(), down: down.as_mut() }.await;
        match next {
            Next::Stop => break 'tunnel Outcome::Stopped,
            Next::Up((end, guest_r, sent)) => {
                egress += sent;
                match end {
                    UpEnd::FinSent => {
                        guest_fin = true;
                        if down.is_none() {
                            break 'tunnel Outcome::Done(End::BothFin);
                        }
                        // Nothing more comes from the guest but an rst or its close.
                        up = Some(Box::pin(watch(guest_r)));
                    }
                    UpEnd::Rst => break 'tunnel Outcome::Teardown(End::GuestRst),
                    UpEnd::Closed => {
                        if guest_fin && down.is_none() {
                            break 'tunnel Outcome::Done(End::BothFin);
                        }
                        break 'tunnel Outcome::Teardown(End::GuestClosed);
                    }
                    UpEnd::BadFrame => break 'tunnel Outcome::Teardown(End::BadFrame),
                    UpEnd::OutsideFailed => {
                        if outside_fin {
                            break 'tunnel Outcome::Done(End::OutsideFailed);
                        }
                        break 'tunnel Outcome::Teardown(End::OutsideRst);
                    }
                }
            }
            Next::Down((end, sent)) => {
                ingress += sent;
                match end {
                    DownEnd::FinSent => {
                        outside_fin = true;
                        down = None;
                        if guest_fin {
                            break 'tunnel Outcome::Done(End::BothFin);
                        }
                    }
                    DownEnd::OutsideFailed => {
                        rst_sent = true;
                        break 'tunnel Outcome::Teardown(End::OutsideRst);
                    }
                    DownEnd::GuestGone => break 'tunnel Outcome::Teardown(End::GuestClosed),
                }
            }
        }
    };
    let end = match outcome {
        Outcome::Done(end) | Outcome::Teardown(end) => end,
        Outcome::Stopped => {
            if shared.stopping.load(Ordering::SeqCst) {
                End::Shutdown
            } else {
                End::PolicyChanged
            }
        }
    };
    // The end, in one place: what still runs is dropped, the guest is told
    // if it is a reset, the outside is dropped as a reset or closed.
    drop(up);
    drop(down);
    if end.resets_guest() && !rst_sent {
        // Not waited for: a guest that stopped reading gets the close alone.
        let _ = guest.try_write(&RST_FRAME);
    }
    if end.drops_outside() {
        reset(&outside);
    }
    drop(guest);
    drop(outside);
    tracing::info!(how = end.word(), egress, ingress, "ended");
    end
}

type Up = Pin<Box<dyn Future<Output = (UpEnd, UnixStream, u64)> + Send>>;
type Down = Pin<Box<dyn Future<Output = (DownEnd, u64)> + Send>>;

enum UpEnd {
    /// The guest's fin: the outside's write side is shut.
    FinSent,
    Rst,
    /// The guest's connection ended.
    Closed,
    BadFrame,
    /// A write to the outside failed.
    OutsideFailed,
}

enum DownEnd {
    /// The outside's end of stream: a `fin` was written to the guest.
    FinSent,
    /// The outside failed: an `rst` was written to the guest.
    OutsideFailed,
    /// A write to the guest failed: it is gone.
    GuestGone,
}

enum Outcome {
    Done(End),
    Teardown(End),
    Stopped,
}

enum Next {
    Stop,
    Up((UpEnd, UnixStream, u64)),
    Down((DownEnd, u64)),
}

/// Polls the stop first, then each direction that still runs; the first
/// ready ends the poll, the others stay.
struct PollFn<'a, S: Future<Output = ()>> {
    stop: &'a mut Pin<Box<S>>,
    up: Option<&'a mut Up>,
    down: Option<&'a mut Down>,
}

impl<S: Future<Output = ()>> Future for PollFn<'_, S> {
    type Output = Next;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Next> {
        let this = self.get_mut();
        if this.stop.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Next::Stop);
        }
        if let Some(up) = this.up.as_mut() {
            if let Poll::Ready(x) = up.as_mut().poll(cx) {
                return Poll::Ready(Next::Up(x));
            }
        }
        if let Some(down) = this.down.as_mut() {
            if let Poll::Ready(x) = down.as_mut().poll(cx) {
                return Poll::Ready(Next::Down(x));
            }
        }
        Poll::Pending
    }
}

/// What a frame's header said.
enum Got {
    Data(usize),
    Fin,
    Rst,
}

/// Reads one frame from the guest: its header, judged before a byte of
/// payload is read, then its payload into `buf`. `Ok(None)` is the guest's
/// connection ended (at a frame's boundary, or cut inside one); `Err` is a
/// header that is not the tunnel's.
async fn read_frame(guest: &mut UnixStream, buf: &mut [u8]) -> Result<Option<Got>, ()> {
    if guest.read_exact(&mut buf[..HEADER]).await.is_err() {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let got = match (len, buf[4]) {
        (1, FIN) => Got::Fin,
        (1, RST) => Got::Rst,
        (1..=DATA_FRAME_MAX, DATA) => Got::Data(len as usize - 1),
        _ => return Err(()),
    };
    if let Got::Data(n) = got {
        if n > 0 && guest.read_exact(&mut buf[HEADER..HEADER + n]).await.is_err() {
            return Ok(None);
        }
    }
    Ok(Some(got))
}

/// The guest to the outside, until the guest's fin, its rst, its close, a
/// bad frame, or the outside's failure.
async fn uplink(mut guest_r: UnixStream, mut outside_w: TcpStream, counts: Arc<crate::proxy::Counts>) -> (UpEnd, UnixStream, u64) {
    let mut buf = vec![0u8; HEADER + DATA_MAX];
    let mut sent = 0u64;
    let end = loop {
        match read_frame(&mut guest_r, &mut buf).await {
            Ok(None) => break UpEnd::Closed,
            Err(()) => break UpEnd::BadFrame,
            Ok(Some(Got::Data(n))) => {
                if outside_w.write_all(&buf[HEADER..HEADER + n]).await.is_err() {
                    break UpEnd::OutsideFailed;
                }
                sent += n as u64;
                counts.egress.fetch_add(n as u64, Ordering::Relaxed);
            }
            Ok(Some(Got::Fin)) => {
                let _ = outside_w.shutdown().await;
                break UpEnd::FinSent;
            }
            Ok(Some(Got::Rst)) => break UpEnd::Rst,
        }
    };
    (end, guest_r, sent)
}

/// After the guest's fin: it may still send an `rst` (the outside is
/// dropped) or close (the same); anything else is a frame it said it would
/// not send, a bad one.
async fn watch(mut guest_r: UnixStream) -> (UpEnd, UnixStream, u64) {
    let mut head = [0u8; HEADER];
    let end = if guest_r.read_exact(&mut head).await.is_err() {
        UpEnd::Closed
    } else {
        match (u32::from_be_bytes([head[0], head[1], head[2], head[3]]), head[4]) {
            (1, RST) => UpEnd::Rst,
            _ => UpEnd::BadFrame,
        }
    };
    (end, guest_r, 0)
}

/// The outside to the guest, until the outside's end of stream (a `fin`),
/// its failure (an `rst`), or the guest's going.
async fn downlink(mut outside_r: TcpStream, mut guest_w: UnixStream, counts: Arc<crate::proxy::Counts>) -> (DownEnd, u64) {
    let mut buf = vec![0u8; HEADER + DATA_MAX];
    let mut sent = 0u64;
    let end = loop {
        let n = match outside_r.read(&mut buf[HEADER..]).await {
            Ok(0) => {
                break match send(&mut guest_w, FIN, &[]).await {
                    Ok(()) => DownEnd::FinSent,
                    Err(()) => DownEnd::GuestGone,
                };
            }
            Ok(n) => n,
            Err(_) => {
                break match send(&mut guest_w, RST, &[]).await {
                    Ok(()) => DownEnd::OutsideFailed,
                    Err(()) => DownEnd::GuestGone,
                };
            }
        };
        buf[..4].copy_from_slice(&(n as u32 + 1).to_be_bytes());
        buf[4] = DATA;
        if guest_w.write_all(&buf[..HEADER + n]).await.is_err() {
            break DownEnd::GuestGone;
        }
        sent += n as u64;
        counts.ingress.fetch_add(n as u64, Ordering::Relaxed);
    };
    (end, sent)
}

/// One frame to the guest, whole.
async fn send(guest_w: &mut UnixStream, ty: u8, payload: &[u8]) -> Result<(), ()> {
    let mut head = [0u8; HEADER];
    head[..4].copy_from_slice(&(payload.len() as u32 + 1).to_be_bytes());
    head[4] = ty;
    guest_w.write_all(&head).await.map_err(|_| ())?;
    guest_w.write_all(payload).await.map_err(|_| ())
}

/// A second descriptor for a socket, as a stream of its own: dropping it
/// closes nothing while another is open, unlike tokio's split halves, which
/// shut down a side on drop.
fn dup<S: Dup>(socket: &S) -> io::Result<S> {
    // SAFETY: `fcntl` on a live descriptor; the copy it returns is whole.
    let fd = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    S::from_dup(fd)
}

trait Dup: Sized + AsRawFd {
    /// Takes over a descriptor that is a copy of this stream's.
    fn from_dup(fd: std::os::unix::io::RawFd) -> io::Result<Self>;
}

impl Dup for TcpStream {
    fn from_dup(fd: std::os::unix::io::RawFd) -> io::Result<TcpStream> {
        TcpStream::from_std(unsafe { std::net::TcpStream::from_raw_fd(fd) })
    }
}

impl Dup for UnixStream {
    fn from_dup(fd: std::os::unix::io::RawFd) -> io::Result<UnixStream> {
        UnixStream::from_std(unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) })
    }
}

/// Closes the socket, when it is dropped, so the peer sees a reset, not a
/// quiet end: a linger of zero. Set before the drop: a `shutdown` first
/// would send the fin.
fn reset(socket: &TcpStream) {
    // SAFETY: `setsockopt` on a live socket with a pointer to a whole value.
    unsafe {
        let linger = libc::linger { l_onoff: 1, l_linger: 0 };
        let _ = libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ends_words_and_counts() {
        assert_eq!(End::BadFrame.refusal(), Some(Refusal::BadFrame));
        assert_eq!(End::PolicyChanged.refusal(), Some(Refusal::PolicyChanged));
        assert_eq!(End::BothFin.refusal(), None);
        for end in [End::GuestRst, End::GuestClosed, End::BadFrame, End::OutsideRst, End::PolicyChanged, End::Shutdown, End::Fault] {
            assert!(end.drops_outside(), "{end:?}");
        }
        for end in [End::BothFin, End::OutsideFailed] {
            assert!(!end.drops_outside(), "{end:?}");
        }
        for end in [End::BadFrame, End::OutsideRst, End::PolicyChanged] {
            assert!(end.resets_guest(), "{end:?}");
        }
        for end in [End::BothFin, End::GuestRst, End::GuestClosed, End::OutsideFailed, End::Shutdown, End::Fault] {
            assert!(!end.resets_guest(), "{end:?}");
        }
        assert_eq!(DATA_MAX, 64 << 10);
    }
}
