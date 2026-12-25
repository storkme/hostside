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
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use crate::proxy::Shared;
use crate::record::Tally;
use crate::refusal::Refusal;
use crate::tls::{self, Verdict};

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
    /// The name check refused the first record, for this word.
    Tls(Refusal),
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
            End::Tls(refusal) => refusal.word(),
        }
    }

    /// The refusal word it is counted under, if any.
    pub const fn refusal(self) -> Option<Refusal> {
        match self {
            End::BadFrame => Some(Refusal::BadFrame),
            End::PolicyChanged => Some(Refusal::PolicyChanged),
            End::Tls(refusal) => Some(refusal),
            _ => None,
        }
    }

    /// Whether an `rst` is written to the guest before the close.
    const fn resets_guest(self) -> bool {
        matches!(self, End::BadFrame | End::OutsideRst | End::PolicyChanged | End::Tls(_))
    }

    /// Whether the outside is dropped with a reset rather than closed.
    const fn drops_outside(self) -> bool {
        !matches!(self, End::BothFin | End::OutsideFailed)
    }
}

/// The name check of the tunnel's first record (`tls`), as one tunnel has
/// it: under `enforce` nothing is written to the outside until the record
/// is whole and passes; under `log` the bytes pass as they come and a copy
/// is judged.
pub struct First {
    pub enforce: bool,
    /// The name the tunnel was granted for.
    pub name: String,
    /// By when the whole record must be in, under `enforce`.
    pub deadline: tokio::time::Instant,
}

/// Runs one tunnel until its end, which it logs (the word and the bytes
/// each way; never a name, an address or a byte).
pub async fn run(guest: UnixStream, outside: TcpStream, live: &crate::proxy::Live, shared: &Arc<Shared>, first: Option<First>) -> End {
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
    // The tunnel's bytes so far, for its connection record (HS-111): counted as the directions
    // forward, so they are known even to a tunnel interrupted here. `None` while the recording
    // is off: then no byte is counted into any tally of the record's.
    let up_tally = live.tally.clone();
    let down_tally = live.tally.clone();
    let mut up: Option<Up> = Some(Box::pin(uplink(guest_r, outside_w, Arc::clone(&counts), up_tally, first)));
    let mut down: Option<Down> = Some(Box::pin(downlink(outside_r, guest_w, Arc::clone(&counts), down_tally)));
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
                    UpEnd::Tls(refusal) => break 'tunnel Outcome::Teardown(End::Tls(refusal)),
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
    /// The first record failed the name check, under `enforce`.
    Tls(Refusal),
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
    /// The guest's connection ended inside a frame, after this many bytes of its payload.
    Cut(usize),
}

/// Reads one frame from the guest: its header, judged before a byte of
/// payload is read, then its payload into `buf`. `Ok(None)` is the guest's
/// connection ended at a frame's boundary, `Got::Cut` inside one; `Err` is a
/// header that is not the tunnel's.
async fn read_frame(guest: &mut UnixStream, buf: &mut [u8]) -> Result<Option<Got>, ()> {
    match guest.read(&mut buf[..1]).await {
        Ok(1) => {}
        _ => return Ok(None),
    }
    if guest.read_exact(&mut buf[1..HEADER]).await.is_err() {
        return Ok(Some(Got::Cut(0)));
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let got = match (len, buf[4]) {
        (1, FIN) => Got::Fin,
        (1, RST) => Got::Rst,
        (1..=DATA_FRAME_MAX, DATA) => Got::Data(len as usize - 1),
        _ => return Err(()),
    };
    if let Got::Data(n) = got {
        // Read by hand, to know how much of a cut payload came.
        let mut got = 0;
        while got < n {
            match guest.read(&mut buf[HEADER + got..HEADER + n]).await {
                Ok(0) | Err(_) => return Ok(Some(Got::Cut(got))),
                Ok(m) => got += m,
            }
        }
    }
    Ok(Some(got))
}

/// The guest to the outside, until the guest's fin, its rst, its close, a
/// bad frame, or the outside's failure.
///
/// With a `first`, the tunnel's first record is checked (`tls`). Under
/// `enforce` the payloads are held, unwritten, until the record is whole
/// and passes (then all held is written, in the order it came), or until it
/// fails or is late: the held bytes are dropped and the tunnel is refused.
/// Under `log` every payload is written as it arrives, before it is looked
/// at, and a copy of the first bytes is judged; a failure is counted as a
/// warning, and the tunnel goes on.
async fn uplink(mut guest_r: UnixStream, mut outside_w: TcpStream, counts: Arc<crate::proxy::Counts>, tally: Option<Arc<Tally>>, mut first: Option<First>) -> (UpEnd, UnixStream, u64) {
    let mut buf = vec![0u8; HEADER + DATA_MAX];
    let mut sent = 0u64;
    // The first bytes: held under `enforce`, a copy under `log`.
    let mut seen: Vec<u8> = Vec::new();
    let mut cut = false;
    let end = loop {
        let frame = match &first {
            Some(f) if f.enforce => match tokio::time::timeout_at(f.deadline, read_frame(&mut guest_r, &mut buf)).await {
                Ok(frame) => frame,
                Err(_) => break UpEnd::Tls(Refusal::NotTls),
            },
            _ => read_frame(&mut guest_r, &mut buf).await,
        };
        match frame {
            // The guest's end, at a frame's boundary or inside one: a plain close, unless
            // `enforce` holds some of a first record, which it will never be whole.
            Ok(None) => {
                break if first.as_ref().is_some_and(|f| f.enforce) && !seen.is_empty() { UpEnd::Tls(Refusal::NotTls) } else { UpEnd::Closed };
            }
            Ok(Some(Got::Cut(partial))) => {
                // Payload bytes of a first frame that were cut are bytes of a first record that
                // will never be whole, though none was held.
                cut = partial > 0;
                break if first.as_ref().is_some_and(|f| f.enforce) && (cut || !seen.is_empty()) { UpEnd::Tls(Refusal::NotTls) } else { UpEnd::Closed };
            }
            Err(()) => break UpEnd::BadFrame,
            Ok(Some(Got::Data(n))) => {
                let payload = &buf[HEADER..HEADER + n];
                if let Some(f) = first.as_ref().filter(|f| f.enforce) {
                    // Only the first record is held, never more than its own 5 + 2^14 bytes:
                    // what follows it in this frame stays in the frame's buffer, unwritten, and
                    // goes after the record once it passes.
                    let mut rest = payload;
                    let mut verdict = Verdict::More;
                    while !rest.is_empty() {
                        let take = tls::wanted(&seen).min(rest.len());
                        seen.extend_from_slice(&rest[..take]);
                        rest = &rest[take..];
                        verdict = tls::verdict(&seen, &f.name);
                        if verdict != Verdict::More {
                            break;
                        }
                    }
                    match verdict {
                        Verdict::More => continue,
                        Verdict::Fail(word) => break UpEnd::Tls(word),
                        Verdict::Pass => {}
                    }
                    if outside_w.write_all(&seen).await.is_err() || outside_w.write_all(rest).await.is_err() {
                        break UpEnd::OutsideFailed;
                    }
                    let n = (seen.len() + rest.len()) as u64;
                    sent += n;
                    counts.egress.fetch_add(n, Ordering::Relaxed);
                    if let Some(t) = &tally {
                        t.egress.fetch_add(n, Ordering::Relaxed);
                    }
                    seen = Vec::new();
                    first = None;
                    continue;
                }
                if outside_w.write_all(payload).await.is_err() {
                    break UpEnd::OutsideFailed;
                }
                sent += n as u64;
                counts.egress.fetch_add(n as u64, Ordering::Relaxed);
                if let Some(t) = &tally {
                    t.egress.fetch_add(n as u64, Ordering::Relaxed);
                }
                if let Some(f) = &first {
                    seen.extend_from_slice(payload);
                    match tls::verdict(&seen, &f.name) {
                        Verdict::More => {}
                        Verdict::Fail(word) => {
                            counts.warn(word, &f.name);
                            first = None;
                            seen = Vec::new();
                        }
                        Verdict::Pass => {
                            first = None;
                            seen = Vec::new();
                        }
                    }
                }
            }
            Ok(Some(Got::Fin)) => {
                if first.as_ref().is_some_and(|f| f.enforce) && !seen.is_empty() {
                    break UpEnd::Tls(Refusal::NotTls);
                }
                let _ = outside_w.shutdown().await;
                break UpEnd::FinSent;
            }
            Ok(Some(Got::Rst)) => break UpEnd::Rst,
        }
    };
    // Under `log`, a first record that never became whole is not one.
    if let Some(f) = first.as_ref().filter(|f| !f.enforce && (cut || !seen.is_empty())) {
        counts.warn(Refusal::NotTls, &f.name);
    }
    (end, guest_r, sent)
}

/// The uplink alone, for the fuzz targets (`crate::fuzz`): how it ended, in a word, and the
/// bytes it says it sent.
#[cfg(fuzzing)]
pub(crate) async fn uplink_alone(guest: UnixStream, outside: TcpStream, first: Option<First>) -> (&'static str, u64) {
    let (end, _guest, sent) = uplink(guest, outside, Arc::default(), None, first).await;
    let word = match end {
        UpEnd::FinSent => "fin",
        UpEnd::Rst => "rst",
        UpEnd::Closed => "closed",
        UpEnd::BadFrame => "bad_frame",
        UpEnd::OutsideFailed => "outside_failed",
        UpEnd::Tls(refusal) => refusal.word(),
    };
    (word, sent)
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
async fn downlink(mut outside_r: TcpStream, mut guest_w: UnixStream, counts: Arc<crate::proxy::Counts>, tally: Option<Arc<Tally>>) -> (DownEnd, u64) {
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
        if let Some(t) = &tally {
            t.ingress.fetch_add(n as u64, Ordering::Relaxed);
        }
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
    socket.try_dup()
}

trait Dup: Sized {
    /// Another handle on this socket's, for a stream of its own.
    fn try_dup(&self) -> io::Result<Self>;
}

impl Dup for TcpStream {
    fn try_dup(&self) -> io::Result<TcpStream> {
        use std::os::fd::AsFd;
        TcpStream::from_std(std::net::TcpStream::from(self.as_fd().try_clone_to_owned()?))
    }
}

impl Dup for UnixStream {
    fn try_dup(&self) -> io::Result<UnixStream> {
        use std::os::fd::AsFd;
        UnixStream::from_std(std::os::unix::net::UnixStream::from(self.as_fd().try_clone_to_owned()?))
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
        assert_eq!(End::Tls(Refusal::TlsName).refusal(), Some(Refusal::TlsName));
        assert_eq!(End::Tls(Refusal::NotTls).word(), "not_tls");
        for end in [End::GuestRst, End::GuestClosed, End::BadFrame, End::OutsideRst, End::PolicyChanged, End::Shutdown, End::Fault, End::Tls(Refusal::TlsEch)] {
            assert!(end.drops_outside(), "{end:?}");
        }
        for end in [End::BothFin, End::OutsideFailed] {
            assert!(!end.drops_outside(), "{end:?}");
        }
        for end in [End::BadFrame, End::OutsideRst, End::PolicyChanged, End::Tls(Refusal::TlsNoName)] {
            assert!(end.resets_guest(), "{end:?}");
        }
        for end in [End::BothFin, End::GuestRst, End::GuestClosed, End::OutsideFailed, End::Shutdown, End::Fault] {
            assert!(!end.resets_guest(), "{end:?}");
        }
        assert_eq!(DATA_MAX, 64 << 10);
    }
}
