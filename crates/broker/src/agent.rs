//! The agent's client (docs/engine.md, *The protocol*): frames over the
//! runner's `open`, one connection per operation. The agent speaks first
//! (`ready`), the broker's first frame says what the connection is for, and
//! an end of a stream is always a frame: a connection that returns nothing
//! is gone.
//!
//! The codec is `sb-proto`'s; the reading here is its sync `frame::read`
//! done asynchronously, judging a header exactly as it does. The agent's
//! refusals (`error` frames) are kept as `AgentError::Refused` with the
//! agent's word, and mapped to the broker's by `map_refusal` (the table in
//! SPEC.md, *Refusals*).

use axum::http::StatusCode;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use sb_proto::frame;
use sb_proto::proto::{self, ty};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::warn;

use crate::error::{cap, BrokerError};
use crate::runner::{Runner, RunnerError};

/// What an operation on the agent came to.
#[derive(Debug)]
pub enum AgentError {
    /// An `error` frame: the agent's word and message (a cause, never content).
    Refused { code: String, message: String },
    /// The connection ended before the frame that was due: the guest went.
    Gone,
    /// A frame of a length the protocol does not have, or cut in two.
    Bad(&'static str),
    /// The agent's `ready` is of another protocol version than the broker's: the image
    /// and the broker are not of one build. Every operation on the guest would be
    /// refused the same way, so it is said once, here, with both versions.
    Protocol { guest: u8, host: u8 },
    /// The runner would not open the guest.
    Runner(RunnerError),
}

/// A connection to a guest's agent, after `ready`.
pub struct Agent {
    io: TokioIo<Upgraded>,
    /// The workspace as the agent has it: `rw`, `ro` or `none`.
    pub work: String,
    pub boot_ms: u64,
}

impl Agent {
    /// `open` on the runner, then the agent's `ready`.
    pub async fn open(runner: &Runner, vm_id: &str) -> Result<Agent, AgentError> {
        let up = runner.open(vm_id).await.map_err(AgentError::Runner)?;
        let mut a = Agent { io: TokioIo::new(up), work: String::new(), boot_ms: 0 };
        let (t, payload) = a.recv().await?.ok_or(AgentError::Gone)?;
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

    pub async fn send(&mut self, t: u8, payload: &[u8]) -> Result<(), AgentError> {
        write_frame(&mut self.io, t, payload).await
    }

    pub async fn send_json<T: Serialize>(&mut self, t: u8, body: &T) -> Result<(), AgentError> {
        self.send(t, &proto::body(body)).await
    }

    /// One frame; `Ok(None)` is a connection gone at a frame boundary.
    pub async fn recv(&mut self) -> Result<Option<(u8, Vec<u8>)>, AgentError> {
        recv_frame(&mut self.io).await
    }

    /// Unwraps the underlying upgraded I/O stream for one-way transitions such as
    /// `connect` tunnels.
    pub fn into_io(self) -> TokioIo<Upgraded> {
        self.io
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
                    let e: proto::Error = proto::parse(&payload).ok_or(AgentError::Bad("an error that does not read"))?;
                    return Err(AgentError::Refused { code: e.code, message: e.message });
                }
                Some((t, payload)) => on_other(t, payload)?,
            }
        }
    }

    /// The operation's answer as JSON (`ok`, `pong`, `attached`, `cmd_list`).
    pub async fn expect_json<T: DeserializeOwned>(&mut self, want: u8) -> Result<T, AgentError> {
        let payload = self.expect(want, |_, _| Ok(())).await?;
        proto::parse(&payload).ok_or(AgentError::Bad("an answer that does not read"))
    }

    /// A request and its JSON answer on one connection.
    pub async fn roundtrip<T: Serialize, R: DeserializeOwned>(&mut self, t: u8, body: &T, want: u8) -> Result<R, AgentError> {
        self.send_json(t, body).await?;
        self.expect_json(want).await
    }

    /// Close the connection: for a plain exec, this ends the command; for a
    /// detached one, nothing. Dropping the upgraded connection closes it.
    pub fn close(self) {
        drop(self);
    }
}

/// Writes one length-prefixed frame to `w`.
pub async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    t: u8,
    payload: &[u8],
) -> Result<(), AgentError> {
    let mut buf = Vec::with_capacity(payload.len() + 5);
    frame::write(&mut buf, t, payload)
        .map_err(|_| AgentError::Bad("a frame over the protocol's length"))?;
    w.write_all(&buf).await.map_err(|_| AgentError::Gone)
}

/// Reads one length-prefixed frame from `r`; `Ok(None)` means clean EOF at a frame boundary.
pub async fn recv_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<(u8, Vec<u8>)>, AgentError> {
    let mut head = [0u8; 4];
    match r.read_exact(&mut head).await {
        Ok(_) => {}
        Err(_) => return Ok(None),
    }
    let len = frame::length(head).map_err(|b| AgentError::Bad(b.0))?;
    let mut ty_buf = [0u8; 1];
    r.read_exact(&mut ty_buf)
        .await
        .map_err(|_| AgentError::Bad("a frame cut in two"))?;
    let mut body = vec![0u8; len - 1];
    if !body.is_empty() {
        r.read_exact(&mut body)
            .await
            .map_err(|_| AgentError::Bad("a frame cut in two"))?;
    }
    Ok(Some((ty_buf[0], body)))
}

/// The broker's refusal for the agent's (the table in
/// SPEC.md, *Refusals*). Two words are the caller's to say before
/// this: `no_such_command` (a status is `lost`, logs are `broker_logs_gone`)
/// and `spawn` (a command's exit, not a refusal).
pub fn map_refusal(e: AgentError, what: &str) -> BrokerError {
    match e {
        AgentError::Refused { code, message } => map_word(&code, message),
        AgentError::Protocol { guest, host } => {
            warn!(guest, host, what, "the guest's agent speaks another protocol version: the image is not of the broker's build");
            let mut e = BrokerError::internal();
            e.message = format!(
                "the sandbox's guest agent speaks protocol v{guest}, the broker v{host}: the image is not of the broker's build (rebuild it with image/build.sh and deploy both from one commit)"
            );
            e
        }
        AgentError::Gone => BrokerError::upstream(format!("the sandbox's guest closed the connection ({what})")),
        AgentError::Bad(why) => {
            warn!(why, what, "a frame the protocol does not have");
            BrokerError::internal()
        }
        AgentError::Runner(r) => crate::runner::map_err(r, what),
    }
}

/// One refusal word, as the table has it.
pub fn map_word(code: &str, message: String) -> BrokerError {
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
        // The agent did not know a frame the broker sent, or had one where another was
        // looked for. Most often the image is not of the host's build (a frame the agent
        // has never heard of, which the version at `ready` would have said had it been
        // bumped); it can also be a frame of this version sent out of turn, which is the
        // broker's own doing. The agent's message says which type; the client can do
        // nothing about either.
        proto::code::UNKNOWN_FRAME => {
            warn!(code, message = %message, "the guest's agent refused a frame the broker sent");
            let mut e = BrokerError::internal();
            e.message = format!(
                "the sandbox's guest agent refused a frame the broker sent (unknown_frame: {message}): most often the image is not of the host's build (rebuild it with image/build.sh and deploy both from one commit)"
            );
            e.status = StatusCode::INTERNAL_SERVER_ERROR;
            e
        }
        _ => {
            warn!(code, "the agent refused in a way the broker maps to its own fault");
            let mut e = BrokerError::internal();
            e.message = format!("the agent refused ({code}): internal error; see the broker's log");
            e.status = StatusCode::INTERNAL_SERVER_ERROR;
            e
        }
    }
}
