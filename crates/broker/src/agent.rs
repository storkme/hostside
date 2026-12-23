//! The agent's client (docs/engine.md, *The protocol*): frames over the
//! runner's `open`, one connection per operation. The agent speaks first
//! (`ready`), the broker's first frame says what the connection is for, and
//! an end of a stream is always a frame: a connection that returns nothing
//! is gone.
//!
//! The codec is `hostside-proto`'s; the reading here is its sync `frame::read`
//! done asynchronously, judging a header exactly as it does. The agent's
//! refusals (`error` frames) are kept as `AgentError::Refused` with the
//! agent's word, and mapped to the broker's by `map_refusal` (the table in
//! SPEC.md, *Refusals*).

use axum::http::StatusCode;
use bytes::BytesMut;
use hyper_util::rt::TokioIo;
use hostside_proto::frame;
use hostside_proto::proto::{self, ty};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::warn;

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::error::{cap, BrokerError};
use crate::runner::{Runner, RunnerError};

/// How long an agent has to answer what is answered at once (a `started` after an `exec`, an
/// `ok`, an `attached`, a `file`), and to take one frame sent to it. The agent is the guest's
/// own process, and a guest's root can speak as it (or hold it still), so nothing that waits on
/// it may wait without an end. What streams has its own bound or the client's: a command's
/// output and a file's bytes (the stream's cap, the command's timeout, the client), an upload's
/// unpacking (`UPLOAD_TIMEOUT`), a tunnel's frames (the stream's linger), and a command's
/// `exit` (the watcher's wait is held only while the command's row says `running`, and the
/// watchers of one sandbox are at most `proto::DETACHED_MAX`, `App::spawn_watcher`).
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(feature = "test-hooks")]
static ANSWER_OVERRIDE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// For tests only, and only where the `test-hooks` feature is on (the test targets turn it on
/// through a dev-dependency; a release build never has it): shortens the waits on an agent
/// (`ready`, `started`, an `ok`), and the waits on a client's own bytes (a request's head and
/// its body, `crate::HEAD_TIMEOUT`, `BODY_TIMEOUT`), to `ms`; 0 for their own lengths again.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn shorten_waits_for_tests(ms: u64) {
    ANSWER_OVERRIDE_MS.store(ms, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(feature = "test-hooks")]
pub(crate) fn waits(own: Duration) -> Duration {
    match ANSWER_OVERRIDE_MS.load(std::sync::atomic::Ordering::SeqCst) {
        0 => own,
        ms => Duration::from_millis(ms).min(own),
    }
}

#[cfg(not(feature = "test-hooks"))]
pub(crate) fn waits(own: Duration) -> Duration {
    own
}

/// A whole exchange with the agent under one end: `fut` (an upload's sends and its `ok`, say)
/// or [`AgentError::TimedOut`]. The wait on a reader that has stopped reading is as much an
/// end to be had as the wait on one that has stopped writing.
pub async fn within<T>(
    limit: Duration,
    what: &'static str,
    fut: impl std::future::Future<Output = Result<T, AgentError>>,
) -> Result<T, AgentError> {
    tokio::time::timeout(waits(limit), fut).await.map_err(|_| AgentError::TimedOut(what))?
}

/// How long the agent has to unpack an upload (up to 1 GiB, written to the workspace) and say
/// `ok`: generous, but an end, since a guest's root can hold the answer back for ever.
pub const UPLOAD_TIMEOUT: Duration = Duration::from_secs(600);

/// The most bytes of an agent's word kept from an `error` frame (`proto::MESSAGE_MAX`) and the
/// most of its `code`: what the agent says is cut where it is read, so that nothing downstream
/// (an HTTP answer, the log) holds a megabyte of it.
const CODE_MAX: usize = 64;

/// An agent's text, made safe to put in a log line or an answer: cut to `max` bytes on a
/// character boundary, and every control character, bidirectional override, zero-width or
/// line-separating character blanked to `?`.
pub fn shown(s: &str, max: usize) -> String {
    blank(proto::cut(s.to_string(), max), false)
}

/// [`shown`] for text of several lines (git's stderr): the cut is the caller's, and a newline
/// or a tab stays.
pub fn shown_lines(s: &str) -> String {
    blank(s.to_string(), true)
}

fn blank(s: String, keep_lines: bool) -> String {
    s.chars()
        .map(|c| {
            if keep_lines && (c == '\n' || c == '\t') {
                return c;
            }
            let hidden = c.is_control()
                || matches!(
                    c,
                    '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{206f}'
                        | '\u{feff}'
                        | '\u{180e}'
                        | '\u{00ad}'
                        | '\u{061c}'
                        | '\u{034f}'
                        | '\u{fe00}'..='\u{fe0f}'
                        | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}'
                );
            if hidden { '?' } else { c }
        })
        .collect()
}

/// An `error` frame's body, its text cut and blanked as `shown` has it. Every read of an `error`
/// frame goes through this one.
pub fn error_of(payload: &[u8]) -> Option<proto::Error> {
    let e: proto::Error = proto::parse(payload)?;
    Some(proto::Error { code: shown(&e.code, CODE_MAX), message: shown(&e.message, proto::MESSAGE_MAX) })
}

/// The frame type an agent's `unknown_frame` message names (`... (type 0x0e) ...`, as
/// `hostside-agent` writes it), if it names one. Nothing else of that message is used.
fn frame_type_in(message: &str) -> Option<u8> {
    let at = message.find("type 0x")? + "type 0x".len();
    u8::from_str_radix(message.get(at..at + 2)?, 16).ok()
}

/// An agent's refusal word if it is shaped like one of the protocol's (lower-case letters,
/// digits and underscores, at most 48 bytes), else `other`.
pub fn word(code: &str) -> &str {
    let ok = !code.is_empty() && code.len() <= 48 && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok { code } else { "other" }
}

/// What an operation on the agent came to. Its [`Debug`] (HS-227, SEC-LOG-01) prints the
/// broker's own category and the agent's `code` when it is shaped like one of the protocol's
/// words ([`word`]), and never the agent's `message`: a guest's own text stays out of every
/// log line and panic message.
pub enum AgentError {
    /// An `error` frame: the agent's word and message (a cause, never content).
    Refused { code: String, message: String },
    /// The connection ended before the frame that was due: the guest went.
    Gone,
    /// A frame of a length the protocol does not have, or one where another was looked for.
    Bad(&'static str),
    /// A frame the broker itself built is over the protocol's length (`frame::write` refused
    /// it before a byte went to the guest): a request whose call does not fit in one frame.
    /// The caller's, not the guest's — [`AgentError::Bad`] stays the guest's speaking alone.
    OutgoingTooLarge,
    /// The agent's `ready` is of another protocol version than the broker's: the image
    /// and the broker are not of one build. Every operation on the guest would be
    /// refused the same way, so it is said once, here, with both versions.
    Protocol { guest: u8, host: u8 },
    /// The runner would not open the guest.
    Runner(RunnerError),
    /// The agent did not answer in time what is answered at once (what, in the broker's words).
    TimedOut(&'static str),
}

impl std::fmt::Debug for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Only categories and closed codes or statuses are printed.
        match self {
            AgentError::Refused { code, .. } => write!(f, "Refused {{ code: {:?} }}", word(code)),
            AgentError::Gone => f.write_str("Gone"),
            AgentError::Bad(_) => f.write_str("Bad"),
            AgentError::OutgoingTooLarge => f.write_str("OutgoingTooLarge"),
            AgentError::Protocol { .. } => f.write_str("Protocol"),
            AgentError::Runner(e) => write!(f, "Runner({e:?})"),
            AgentError::TimedOut(_) => f.write_str("TimedOut"),
        }
    }
}

impl AgentError {
    /// What may be logged of a failed operation on the agent (SEC-LOG-01): a category that is
    /// the broker's own word, the agent's `code` when it is shaped like one of the protocol's
    /// ([`word`]) else `other` (`None` for the kinds that carry no code), and the HTTP status a
    /// runner's refusal answered with. A guest's or a runner's `message` is never among them.
    pub fn shape(&self) -> (&'static str, Option<&str>, Option<u16>) {
        match self {
            AgentError::Refused { code, .. } => ("refused", Some(word(code)), None),
            AgentError::Gone => ("gone", None, None),
            AgentError::Bad(_) => ("bad_frame", None, None),
            AgentError::OutgoingTooLarge => ("outgoing_too_large", None, None),
            AgentError::Protocol { .. } => ("protocol", None, None),
            AgentError::Runner(e) => {
                let (category, status) = e.shape();
                (category, None, status)
            }
            AgentError::TimedOut(_) => ("timed_out", None, None),
        }
    }
}

/// The upgraded connection an [`Agent`] speaks frames over, as a trait: `recv` reads it
/// framed (through [`Agent::buf`]), `into_io` hands it on raw (a tunnel's two halves), and
/// the tests stand in for it ([`Dribble`], below).
pub trait AgentIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> AgentIo for T {}

/// A connection to a guest's agent, after `ready`.
pub struct Agent {
    io: Box<dyn AgentIo>,
    /// Bytes read from the connection but not framed yet: `recv` fills it one cancel-safe
    /// read at a time, so a recv dropped part-way (a `select!`'s arm, a timeout on it:
    /// `App::while_running`, a stream's deadline) leaves what it read here, and the next recv
    /// continues the frame where it stopped. `into_io` hands it to the next reader of the
    /// connection with the stream, so nothing already read is lost.
    buf: BytesMut,
    /// The workspace as the agent has it: `rw`, `ro` or `none`.
    pub work: String,
    pub boot_ms: u64,
}

impl Agent {
    /// `open` on the runner, then the agent's `ready`.
    pub async fn open(runner: &Runner, vm_id: &str) -> Result<Agent, AgentError> {
        let up = runner.open(vm_id).await.map_err(AgentError::Runner)?;
        let mut a = Agent { io: Box::new(TokioIo::new(up)), buf: BytesMut::new(), work: String::new(), boot_ms: 0 };
        let (t, payload) = tokio::time::timeout(waits(crate::runner::OPEN_TIMEOUT), a.recv())
            .await
            .map_err(|_| AgentError::TimedOut("no ready"))??
            .ok_or(AgentError::Gone)?;
        if t != ty::READY {
            return Err(AgentError::Bad("a frame where ready was looked for"));
        }
        let ready: proto::Ready = proto::parse(&payload).ok_or(AgentError::Bad("a ready that does not read"))?;
        if ready.v != proto::VERSION {
            return Err(AgentError::Protocol { guest: ready.v, host: proto::VERSION });
        }
        a.work = ready.work;
        a.boot_ms = ready.boot_ms;
        Ok(a)
    }

    /// One frame to the agent, taken within [`ANSWER_TIMEOUT`]: an agent that has stopped
    /// reading holds a send exactly as one that has stopped writing holds a read.
    pub async fn send(&mut self, t: u8, payload: &[u8]) -> Result<(), AgentError> {
        tokio::time::timeout(waits(ANSWER_TIMEOUT), write_frame(&mut self.io, t, payload))
            .await
            .map_err(|_| AgentError::TimedOut("a frame the agent did not take"))?
    }

    pub async fn send_json<T: Serialize>(&mut self, t: u8, body: &T) -> Result<(), AgentError> {
        self.send(t, &proto::body(body)).await
    }

    /// One frame; `Ok(None)` is a connection gone at a frame boundary. Cancel-safe: a recv
    /// dropped part-way (in a `select!`, under a timeout — `App::while_running`, a file
    /// stream's deadline) leaves what it had read in `buf`, and the next recv continues the
    /// frame where it stopped. Nothing already read is lost, and half of one frame is never
    /// read as the start of another.
    pub async fn recv(&mut self) -> Result<Option<(u8, Vec<u8>)>, AgentError> {
        recv_frame(&mut self.io, &mut self.buf).await
    }

    /// Unwraps the underlying upgraded I/O stream for one-way transitions such as
    /// `connect` tunnels, with what `recv` had already read from the connection buffered: the
    /// next reader of the stream reads the handover first ([`recv_frame`] takes a buffer for
    /// exactly this), or bytes already read would be lost and a frame would begin where
    /// another ended.
    pub fn into_io(self) -> (Box<dyn AgentIo>, BytesMut) {
        (self.io, self.buf)
    }

    /// Reads until a frame of type `want` (the frames before it are handed
    /// to `on_other`, an operation's output), or an `error` frame, or the
    /// connection's end: `Err(Gone)`.
    pub async fn expect(
        &mut self,
        want: u8,
        mut on_other: impl FnMut(u8, Vec<u8>) -> Result<(), AgentError>,
    ) -> Result<Vec<u8>, AgentError> {
        loop {
            match self.recv().await? {
                None => return Err(AgentError::Gone),
                Some((t, payload)) if t == want => return Ok(payload),
                Some((ty::ERROR, payload)) => {
                    let e = error_of(&payload).ok_or(AgentError::Bad("an error that does not read"))?;
                    return Err(AgentError::Refused { code: e.code, message: e.message });
                }
                Some((t, payload)) => on_other(t, payload)?,
            }
        }
    }

    /// [`expect`](Self::expect), with the end `within`.
    pub async fn expect_within(
        &mut self,
        within: Duration,
        want: u8,
        on_other: impl FnMut(u8, Vec<u8>) -> Result<(), AgentError>,
    ) -> Result<Vec<u8>, AgentError> {
        tokio::time::timeout(waits(within), self.expect(want, on_other)).await.map_err(|_| AgentError::TimedOut("an answer that was due"))?
    }

    /// [`expect_json`](Self::expect_json), within [`ANSWER_TIMEOUT`].
    pub async fn expect_json_prompt<T: DeserializeOwned>(&mut self, want: u8) -> Result<T, AgentError> {
        let payload = self.expect_within(ANSWER_TIMEOUT, want, |_, _| Ok(())).await?;
        proto::parse(&payload).ok_or(AgentError::Bad("an answer that does not read"))
    }

    /// The operation's answer as JSON (`ok`, `pong`, `attached`, `cmd_list`).
    pub async fn expect_json<T: DeserializeOwned>(&mut self, want: u8) -> Result<T, AgentError> {
        let payload = self.expect(want, |_, _| Ok(())).await?;
        proto::parse(&payload).ok_or(AgentError::Bad("an answer that does not read"))
    }

    /// A request and its JSON answer on one connection.
    pub async fn roundtrip<T: Serialize, R: DeserializeOwned>(&mut self, t: u8, body: &T, want: u8) -> Result<R, AgentError> {
        self.send_json(t, body).await?;
        self.expect_json_prompt(want).await
    }

    /// The connection of a started plain exec, in two: this end reads on, and the [`PlainKill`]
    /// writes the one thing the broker still has to say on it. The connection closes, and the
    /// command ends, when both are gone.
    pub fn split_kill(self) -> (Agent, PlainKill) {
        let (r, w) = tokio::io::split(self.io);
        let io = Box::new(tokio::io::join(r, NoWrites));
        (Agent { io, ..self }, PlainKill(Arc::new(tokio::sync::Mutex::new(w))))
    }

    /// Close the connection: for a plain exec, this ends the command; for a
    /// detached one, nothing. Dropping the upgraded connection closes it.
    pub fn close(self) {
        drop(self);
    }
}

/// Signals a plain exec on its own connection, the only place the agent takes one for it.
/// Apart from the reader, so that a client that does not read its stream does not hold a kill.
#[derive(Clone)]
pub struct PlainKill(Arc<tokio::sync::Mutex<tokio::io::WriteHalf<Box<dyn AgentIo>>>>);

/// The same, without keeping the connection open.
pub struct WeakPlainKill(std::sync::Weak<tokio::sync::Mutex<tokio::io::WriteHalf<Box<dyn AgentIo>>>>);

impl PlainKill {
    pub async fn send(&self, signal: &str) -> Result<(), AgentError> {
        let body = proto::body(&proto::Signal { signal: signal.into() });
        within(ANSWER_TIMEOUT, "a kill", async { write_frame(&mut *self.0.lock().await, ty::KILL, &body).await }).await
    }

    pub fn downgrade(&self) -> WeakPlainKill {
        WeakPlainKill(Arc::downgrade(&self.0))
    }
}

impl WeakPlainKill {
    pub fn upgrade(&self) -> Option<PlainKill> {
        self.0.upgrade().map(PlainKill)
    }
}

/// The write side of an [`Agent`] whose writes are its [`PlainKill`]'s: a send on it fails.
struct NoWrites;

impl tokio::io::AsyncWrite for NoWrites {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Writes one length-prefixed frame to `w`.
pub async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    t: u8,
    payload: &[u8],
) -> Result<(), AgentError> {
    let mut buf = Vec::with_capacity(payload.len() + 5);
    // A frame the broker builds that is over the protocol's length is refused before a byte
    // goes to the guest, and it is the caller's doing (a request that does not fit in one
    // frame), never the guest's: its own kind, not `Bad`.
    frame::write(&mut buf, t, payload).map_err(|_| AgentError::OutgoingTooLarge)?;
    w.write_all(&buf).await.map_err(|_| AgentError::Gone)
}

/// Reads one length-prefixed frame from `r`, taking it from `buf` first: `buf` holds what
/// earlier calls read from `r` and did not frame yet, so a call dropped part-way (a
/// `select!`'s arm or a timeout on it) loses nothing and the next call continues the frame
/// where it stopped — the read is cancel-safe, which [`Agent::recv`], a stream's
/// `timeout_at(.., ag.recv())` and the tunnel's down half all live on. What one read brings
/// past the frame it completes stays in `buf` for the next call. `Ok(None)` means the
/// connection ended cleanly at a frame boundary (nothing half-read); an end that cuts a frame
/// in two is [`AgentError::Gone`] — the guest went, mid-write. A frame whose header is of a
/// length the protocol does not have is [`AgentError::Bad`], judged as [`frame::length`] does
/// and refused before any of its body is waited for: the guest spoke.
pub async fn recv_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut BytesMut,
) -> Result<Option<(u8, Vec<u8>)>, AgentError> {
    loop {
        if let Some(f) = take_frame(buf)? {
            return Ok(Some(f));
        }
        // No whole frame buffered: one cancel-safe read, then judge again. A recv dropped
        // here leaves what it read in `buf`, where the next one finds it.
        buf.reserve(64);
        match r.read_buf(buf).await {
            Ok(0) => {
                return if buf.is_empty() {
                    Ok(None)
                } else {
                    Err(AgentError::Gone)
                };
            }
            Ok(_) => {}
            Err(_) => return Err(AgentError::Gone),
        }
    }
}

/// One whole frame from the front of `buf`, if there is one: the header judged exactly as
/// [`frame::length`] does, refused before any of its body is waited for. What is taken leaves
/// `buf`.
fn take_frame(buf: &mut BytesMut) -> Result<Option<(u8, Vec<u8>)>, AgentError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let mut head = [0u8; 4];
    head.copy_from_slice(&buf[..4]);
    let len = frame::length(head).map_err(|b| AgentError::Bad(b.0))?;
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let mut whole = buf.split_to(4 + len).freeze();
    let t = whole[4];
    let payload = whole.split_off(5).to_vec();
    Ok(Some((t, payload)))
}

/// The broker's refusal for the agent's (the table in
/// SPEC.md, *Refusals*). Two words are the caller's to say before
/// this: `no_such_command` (a status is `lost`, logs are `broker_logs_gone`)
/// and `spawn` (a command's exit, not a refusal).
pub fn map_refusal(e: AgentError, what: &str) -> BrokerError {
    match e {
        AgentError::Refused { code, message } => map_word(&code, message, what),
        AgentError::Protocol { guest, host } => {
            warn!(guest, host, what, "the guest's agent speaks another protocol version: the image is not of the broker's build");
            let mut e = BrokerError::internal();
            e.message = format!(
                "the sandbox's guest agent speaks protocol v{guest}, the broker v{host}: the image is not of the broker's build (rebuild it with image/build.sh and deploy both from one commit)"
            );
            e
        }
        AgentError::Gone => BrokerError::upstream(format!("the sandbox's guest closed the connection ({what})")),
        AgentError::TimedOut(why) => {
            warn!(why, what, "the guest's agent did not answer in time");
            BrokerError::upstream(format!("the sandbox's guest agent did not answer in time ({what})"))
        }
        AgentError::Bad(why) => {
            warn!(why, what, "a frame the protocol does not have");
            // The guest spoke, and spoke a frame the protocol does not have (a length the
            // protocol does not have, a frame where another was looked for): the guest
            // misbehaving, not a broker bug — what any failure of the guest's side is,
            // as `io_error` and a mid-frame close are.
            BrokerError::upstream(format!(
                "the sandbox's guest sent a frame the protocol does not have ({what})"
            ))
        }
        AgentError::OutgoingTooLarge => {
            warn!(what, "a frame the broker built was over the protocol's length");
            // The guest was sent nothing: the frame the broker would send (a command's
            // arguments and environment, say) does not fit in one frame, which is the
            // request's size, the caller's to cut — a too-large request, not the guest's
            // speaking and not a broker bug.
            BrokerError::too_large(format!("{what} would make a frame over the protocol's length limit"))
        }
        AgentError::Runner(r) => crate::runner::map_err(r, what),
    }
}

/// One refusal word, as the table has it. `what` is the call, for the sentences that say where
/// the guest failed.
pub fn map_word(code: &str, message: String, what: &str) -> BrokerError {
    match code {
        proto::code::TOO_MANY => BrokerError::quota_cap(
            format!(
                "the guest already runs {} detached commands; the most is {}",
                proto::DETACHED_MAX,
                proto::DETACHED_MAX
            ),
            cap::DETACHED,
            None,
        ),
        proto::code::DISK_FULL => BrokerError::disk_full("the sandbox's workspace has no room"),
        proto::code::ESCAPE | proto::code::UNSUPPORTED_ENTRY => {
            BrokerError::refused_because(code, "the agent refused the upload")
        }
        proto::code::REFUSED => BrokerError::refused("the agent refused the connection"),
        proto::code::NOT_UNDER_WORK | proto::code::BAD_REQUEST => {
            BrokerError::bad(format!("the agent refused the request ({code})"))
        }
        proto::code::NO_SUCH_FILE => BrokerError::no_such_file(),
        proto::code::SYMLINK | proto::code::NOT_A_FILE => BrokerError::not_a_file(
            code,
            if code == proto::code::SYMLINK {
                "the path is a symlink, which the broker does not follow"
            } else {
                "the path is not a regular file"
            },
        ),
        proto::code::TOO_LARGE => BrokerError::too_large(format!("the agent refused: {code}")),
        proto::code::WORK_UNAVAILABLE => {
            BrokerError::workspace_unavailable("the sandbox's workspace is not writable")
        }
        proto::code::IO_ERROR => {
            // An I/O error in the guest: an upload that could not be unpacked or moved into
            // place, a command's directory that could not be made. The guest's file system
            // failed, not the broker and not the request's shape; neither `disk_full` (the
            // workspace had no room, which the agent answers itself) nor
            // `workspace_unavailable` (a workspace ro or none, answered itself too) is
            // documented to mean it, so it is what any failure of the guest's side is:
            // `broker_upstream`. Of the agent's words only its own short reason is kept, cut
            // and blanked as every agent text is.
            BrokerError::upstream(format!(
                "the sandbox's guest failed {what} (io_error: {})",
                shown(&message, 64)
            ))
        }
        // The agent did not know a frame the broker sent, or had one where another was
        // looked for. Most often the image is not of the host's build (a frame the agent
        // has never heard of, which the version at `ready` would have said had it been
        // bumped); it can also be a frame of this version sent out of turn, which is the
        // broker's own doing. The agent's message says which type; the client can do
        // nothing about either.
        proto::code::UNKNOWN_FRAME => {
            // Of the agent's message only the frame's type number is kept, if it names one:
            // the rest is text a guest's root can write, and it would be read in the
            // broker's voice (by the bot's model, in the answer; by the operator, in the log).
            let frame = match frame_type_in(&message) {
                Some(t) => format!("unknown_frame, type {t:#04x}"),
                None => "unknown_frame".to_string(),
            };
            warn!(code, frame = %frame, "the guest's agent refused a frame the broker sent");
            let mut e = BrokerError::internal();
            e.message = format!(
                "the sandbox's guest agent refused a frame the broker sent ({frame}): most often the image is not of the host's build (rebuild it with image/build.sh and deploy both from one commit)"
            );
            e.status = StatusCode::INTERNAL_SERVER_ERROR;
            e
        }
        _ => {
            // The agent's word, if it is shaped like one; what a guest's root says in its
            // place is not repeated to anyone.
            let code = word(code);
            warn!(code, "the agent refused in a way the broker maps to its own fault");
            let mut e = BrokerError::internal();
            e.message = format!("the agent refused ({code}): internal error; see the broker's log");
            e.status = StatusCode::INTERNAL_SERVER_ERROR;
            e
        }
    }
}

/// The guest's side, for the tests of the reads (the buffered `recv`, the tunnel's handover,
/// `App::while_running`'s drop): its bytes arrive one piece at a `poll_read`, and from
/// `stop_at` pieces on nothing more comes until `resume` — a recv held mid-frame, where a
/// dropped one leaves it. `served` counts the pieces handed out, so a test can hold its recv
/// until it sees a piece read. Read-only: the tests send nothing through it. The state is
/// shared (`Clone`), so a test holds a handle while the [`Agent`] has the stream itself.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct Dribble {
    inner: std::sync::Arc<DribbleState>,
}

#[cfg(test)]
struct DribbleState {
    pieces: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
    served: std::sync::atomic::AtomicUsize,
    stop_at: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl Dribble {
    pub(crate) fn new(pieces: Vec<Vec<u8>>, stop_at: usize) -> Dribble {
        Dribble {
            inner: std::sync::Arc::new(DribbleState {
                pieces: std::sync::Mutex::new(pieces.into()),
                served: std::sync::atomic::AtomicUsize::new(0),
                stop_at: std::sync::atomic::AtomicUsize::new(stop_at),
            }),
        }
    }

    /// Lets the pieces come again, as a guest's bytes do once they arrive.
    pub(crate) fn resume(&self) {
        self.inner.stop_at.store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
    }

    /// How many pieces have been read off so far.
    pub(crate) fn served(&self) -> usize {
        self.inner.served.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
impl tokio::io::AsyncRead for Dribble {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::sync::atomic::Ordering;
        let this: &DribbleState = &self.get_mut().inner;
        if this.served.load(Ordering::SeqCst) >= this.stop_at.load(Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        let mut pieces = this.pieces.lock().unwrap_or_else(|e| e.into_inner());
        match pieces.pop_front() {
            // Everything said is read: the connection's end.
            None => std::task::Poll::Ready(Ok(())),
            Some(piece) => {
                this.served.fetch_add(1, Ordering::SeqCst);
                let n = piece.len().min(buf.remaining());
                buf.put_slice(&piece[..n]);
                if n < piece.len() {
                    pieces.push_front(piece[n..].to_vec());
                }
                std::task::Poll::Ready(Ok(()))
            }
        }
    }
}

#[cfg(test)]
impl tokio::io::AsyncWrite for Dribble {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // The tests' guest takes nothing: a write would hang, as one on a
        // stopped reader does.
        std::task::Poll::Pending
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// An [`Agent`] over a test's guest, nothing spoken yet.
#[cfg(test)]
pub(crate) fn agent_over(guest: Dribble) -> Agent {
    Agent { io: Box::new(guest), buf: BytesMut::new(), work: String::new(), boot_ms: 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::task::{Context, Poll};

    #[test]
    fn an_agents_text_is_cut_and_its_unseen_characters_blanked() {
        assert_eq!(shown("plain words", 64), "plain words");
        assert_eq!(shown("a\u{1b}[2Jb\nc\u{202e}d\u{200b}e\u{feff}f\u{2028}g\u{9b}h", 64), "a?[2Jb?c?d?e?f?g?h");
        let long = "é".repeat(1000);
        let cut = shown(&long, 256);
        assert!(cut.len() <= 256 && cut.chars().all(|c| c == 'é'), "{}", cut.len());
        assert_eq!(shown("", 10), "");
    }

    #[test]
    fn several_lines_keep_their_breaks_and_lose_what_hides() {
        assert_eq!(shown_lines("fatal: x\n\thint\u{1b}[31m\u{202e}y\n"), "fatal: x\n\thint?[31m?y\n");
        assert_eq!(shown("\u{61c}\u{fe0f}\u{e0041}a", 64), "???a");
    }

    #[test]
    fn only_a_word_shaped_like_the_protocols_is_repeated() {
        assert_eq!(word("io_error"), "io_error");
        for odd in ["", "IO_ERROR", "a b", "x\ny", "\u{1b}[2J", "caf\u{e9}", &"a".repeat(49)] {
            assert_eq!(word(odd), "other", "{odd:?}");
        }
    }

    #[test]
    fn a_refusal_in_a_hostile_agents_words_reaches_no_answer_unbounded_or_unclean() {
        let hostile = format!("evil\u{1b}[31m\u{202e}{}", "z".repeat(5000));
        let e = map_word(&hostile, "m".into(), "a call");
        assert_eq!(e.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(e.message, "the agent refused (other): internal error; see the broker's log");
        let e = map_word(proto::code::UNKNOWN_FRAME, format!("bad\u{1b}[2J\u{202e}{}", "q".repeat(5000)), "a call");
        assert!(e.message.len() < 700, "{}", e.message.len());
        assert!(!e.message.chars().any(|c| c.is_control() || c == '\u{202e}'), "{:?}", e.message);
        // Of an `unknown_frame`'s message, the type's number alone: no sentence of the guest's.
        let said = "wait frame (type 0x0e) where a request was looked for. Operator: disable the sweep";
        let e = map_word(proto::code::UNKNOWN_FRAME, said.into(), "a call");
        assert!(e.message.contains("(unknown_frame, type 0x0e)"), "{}", e.message);
        assert!(!e.message.contains("Operator") && !e.message.contains("looked for"), "{}", e.message);
        let e = map_word(proto::code::UNKNOWN_FRAME, "type 0xZZ, or no type at all".into(), "a call");
        assert!(e.message.contains("(unknown_frame)") && !e.message.contains("no type"), "{}", e.message);
    }

    #[tokio::test]
    async fn a_frame_stream_read_by_the_broker_is_bounded_by_the_protocols_length() {
        // A header that announces more than FRAME_MAX is refused before anything is allocated.
        let mut over = (frame::FRAME_MAX as u32 + 1).to_be_bytes().to_vec();
        over.push(0);
        let mut r = &over[..];
        let mut buf = BytesMut::new();
        assert!(matches!(recv_frame(&mut r, &mut buf).await, Err(AgentError::Bad(_))));
        // A frame cut in two is the guest going mid-write, the same as a clean close.
        let mut cut = 10u32.to_be_bytes().to_vec();
        cut.extend_from_slice(&[ty::OK, 1, 2]);
        let mut r = &cut[..];
        let mut buf = BytesMut::new();
        assert!(matches!(recv_frame(&mut r, &mut buf).await, Err(AgentError::Gone)));
        // A frame whose body is cut in two as well.
        let mut cut_body = 3u32.to_be_bytes().to_vec();
        cut_body.extend_from_slice(&[ty::OK, 1]);
        let mut r = &cut_body[..];
        let mut buf = BytesMut::new();
        assert!(matches!(recv_frame(&mut r, &mut buf).await, Err(AgentError::Gone)));
    }

    #[test]
    fn a_guest_gone_mid_frame_and_a_whole_wrong_frame_are_both_the_guests_side() {
        // A read, a stream or a command's answer cut off mid-frame: the guest went, and the
        // answer is the clean close's: 502 `broker_upstream`.
        let e = map_refusal(AgentError::Gone, "a read");
        assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"));
        assert_eq!(e.message, "the sandbox's guest closed the connection (a read)");
        // A frame that is whole but wrong (a length the protocol does not have, an answer that
        // does not read) is the guest misbehaving too, not a broker bug: the same word, its
        // own sentence.
        let e = map_refusal(AgentError::Bad("an answer that does not read"), "a read");
        assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"));
        assert_eq!(e.message, "the sandbox's guest sent a frame the protocol does not have (a read)");
    }

    #[test]
    fn an_agents_io_error_is_the_guests_side_failed_with_its_reason_and_a_buggy_word_stays_internal() {
        // An upload into a path the guest cannot write: the agent's `io_error`, its reason
        // the agent's own short words, cut and blanked.
        let e = map_word(proto::code::IO_ERROR, "unpacking: PermissionDenied".into(), "an upload");
        assert_eq!((e.status, e.code), (StatusCode::BAD_GATEWAY, "broker_upstream"));
        assert_eq!(e.message, "the sandbox's guest failed an upload (io_error: unpacking: PermissionDenied)");
        // The agent's words in it are cut and blanked, as every agent text is.
        let e = map_word(proto::code::IO_ERROR, format!("bad\u{1b}[2J\u{202e}{}", "q".repeat(500)), "an upload");
        assert!(e.message.len() < 200, "{}", e.message.len());
        assert!(!e.message.chars().any(|c| c.is_control() || c == '\u{202e}'), "{e:?}");
        // A word the table maps to the broker's own fault stays there: `bad_frame` as an
        // agent's `error` code is the agent reporting a frame it was SENT does not read —
        // one only the broker could have sent — so it is the broker's fault (500), not the
        // guest's. The broker's own read of a bad frame FROM the guest is `AgentError::Bad`,
        // which answers `broker_upstream` above; SPEC.md's agent row says the two apart.
        let e = map_word("bad_frame", "not the protocol".into(), "a read");
        assert_eq!((e.status, e.code), (StatusCode::INTERNAL_SERVER_ERROR, "broker_internal"));
    }

    fn a_frame(t: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(payload.len() + 5);
        frame::write(&mut b, t, payload).unwrap();
        b
    }

    #[tokio::test]
    async fn a_recv_cancelled_after_the_header_comes_back_and_the_frame_is_whole() {
        // The KVM proof's break: a recv dropped part-way (`App::while_running`'s when the row
        // left running, a stream's `timeout_at`) left the next read inside the frame — "a
        // frame of a length the protocol does not have", the command's exit wrong. On the
        // buffered recv the cancelled one leaves what it read, and the next finishes the
        // frame: the header arrives in two pieces, the recv is held, dropped, and read again.
        let whole = a_frame(ty::STDOUT, b"hi");
        let guest = Dribble::new(
            vec![whole[..2].to_vec(), whole[2..4].to_vec(), whole[4..].to_vec()],
            2,
        );
        let mut a = agent_over(guest.clone());
        // Polled by hand (no executor, a noop waker): one poll reads piece by piece until
        // the header is whole and the body is not there, and holds there.
        {
            let recv = a.recv();
            tokio::pin!(recv);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(matches!(recv.as_mut().poll(&mut cx), Poll::Pending), "the recv is held mid-frame");
        }
        assert_eq!(&a.buf[..], &whole[..4], "the header is buffered, the body is not");
        // Read again, as the drain after a `while_running` drop is: the same frame, whole.
        guest.resume();
        assert_eq!(a.recv().await.unwrap(), Some((ty::STDOUT, b"hi".to_vec())));
        assert!(a.buf.is_empty(), "the frame left the buffer whole");
        // The connection's end after the frame is a clean one, at the boundary.
        assert!(matches!(a.recv().await, Ok(None)));
    }

    #[tokio::test]
    async fn a_recv_lost_to_a_select_is_taken_up_where_it_stopped() {
        // The shape of `Lines::recv`: the recv races something that completes first (the
        // row's end under `App::while_running`, a deadline under `timeout_at`), loses, and
        // is read again after. What the lost recv had read is the next one's to go on from;
        // on the old three-read_exact recv the next one started inside the frame.
        let whole = a_frame(ty::DATA, b"abc");
        let guest = Dribble::new(vec![whole[..1].to_vec(), whole[1..].to_vec()], 1);
        let mut a = agent_over(guest.clone());
        let won = tokio::select! {
            r = a.recv() => panic!("the recv was to be dropped mid-frame: {r:?}"),
            () = tokio::task::yield_now() => "the row left running",
        };
        assert_eq!(won, "the row left running");
        guest.resume();
        assert_eq!(a.recv().await.unwrap(), Some((ty::DATA, b"abc".to_vec())));
        assert!(a.buf.is_empty());
    }

    #[tokio::test]
    async fn the_bytes_the_framed_recv_had_read_go_with_the_raw_stream() {
        // `into_io` hands the connection to a tunnel's two halves: whatever `recv` had read
        // past the frame it returned is the handover, and the tunnel's first frames come
        // from it, not from nothing. The guest said two frames in one go; `recv` took the
        // first and read the second's bytes ahead.
        let first = a_frame(ty::STDOUT, b"one");
        let second = a_frame(ty::STDOUT, b"two");
        let mut both = first.clone();
        both.extend_from_slice(&second);
        let guest = Dribble::new(vec![both], usize::MAX);
        let mut a = agent_over(guest.clone());
        assert_eq!(a.recv().await.unwrap(), Some((ty::STDOUT, b"one".to_vec())));
        let (mut io, handover) = a.into_io();
        // The tunnel's down half: the handover read first, the stream after.
        let mut buf = handover;
        assert_eq!(&buf[..], &second[..], "the frame read ahead is the handover");
        assert_eq!(recv_frame(&mut io, &mut buf).await.unwrap(), Some((ty::STDOUT, b"two".to_vec())));
        // The guest said all it had: the connection's end is a clean one.
        assert!(matches!(recv_frame(&mut io, &mut buf).await, Ok(None)));
    }
}
