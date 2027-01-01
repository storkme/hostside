//! A command's output as the broker's lines: an attached command's stream and a logs read.

use super::command::exit_line;
use super::{streamed, Ctx, Finish, LOG};
use crate::agent::{self, Agent, AgentError};
use crate::db::{CommandEnd, Row};
use crate::error::BrokerError;
use crate::App;
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use hostside_proto::proto::{self, ty};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;
use tracing::warn;

/// What a `Lines` stream is: an attached command's (`plain` on a guest whose
/// workspace cannot keep a detached command's log), or a logs read (`follow`,
/// as the request asked it — the guest's `attached.running` is no proof of it).
#[derive(Clone, Copy)]
pub(super) enum Kind {
    Cmd { plain: bool },
    Logs { follow: bool },
}

/// How many bytes at the end of `b` are the start of a UTF-8 sequence that
/// the next frame may finish: a lead byte (and its continuation bytes so
/// far) short of its length. Anything else is decoded now.
fn incomplete_tail(b: &[u8]) -> usize {
    for back in 1..=b.len().min(3) {
        let c = b[b.len() - back];
        if c & 0xC0 == 0x80 {
            continue; // a continuation byte: its lead is further back
        }
        let need = match c {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return 0,
        };
        return if back < need { back } else { 0 };
    }
    0
}

/// A stream's next frame as text: the bytes carried from its frame before,
/// then this one's, decoded as UTF-8 up to an incomplete sequence at the end,
/// which is carried to the next frame (so a line never splits a character).
/// Invalid bytes become U+FFFD. Empty when the frame held only a part of a
/// character.
pub(super) fn take_text(carry: &mut Vec<u8>, payload: &[u8]) -> String {
    carry.extend_from_slice(payload);
    let cut = carry.len() - incomplete_tail(carry);
    let text = String::from_utf8_lossy(&carry[..cut]).into_owned();
    carry.drain(..cut);
    text
}

/// Translates the agent's output frames into the broker's lines: one
/// `{"stream","data"}` per frame, then a last `{"exit_code","duration_ms"}`
/// or `{"error"}`. The bytes are decoded as UTF-8 with an incomplete sequence
/// at a frame's end carried to that stream's next frame, so a line never
/// splits a character; invalid bytes become U+FFFD. A line may still split an
/// escape sequence or a text line (a client joins lines before it strips).
/// Only the envelope is made here; the data passes through unread.
struct Lines {
    agent: Agent,
    /// The sandbox and the command, for timeouts and the record.
    app: Arc<App>,
    client_name: Arc<str>,
    client: String,
    sandbox: String,
    cid: String,
    /// The bytes of an unfinished character, per stream (stdout, stderr).
    carry: [Vec<u8>; 2],
    out: VecDeque<Bytes>,
    done: bool,
    /// The next line would pass the cap.
    pending_cap: bool,
    stream_capped: bool,
    cap: u64,
    started: Instant,
    fin: Finish,
    /// Idle deadline for draining output after a command finishes or following the daemon log.
    end_read_deadline: Option<tokio::time::Instant>,
    kind: Kind,
    /// A snapshot of a running command's log (`follow=false`): the output bytes still to come
    /// before the stream ends with `{"running": true}`. `None`: a follow.
    snapshot_left: Option<u64>,
}

fn nd(v: &Value) -> Bytes {
    Bytes::from(format!("{v}\n"))
}

impl Lines {
    fn last(&mut self, v: Value) {
        let line = nd(&v);
        self.fin.sent += line.len() as u64;
        self.out.push_back(line);
        self.done = true;
    }

    fn fail(&mut self, e: BrokerError) {
        self.last(e.body());
    }

    /// One frame of output: one line, with an incomplete character carried
    /// to the stream's next frame. A line that would pass the cap is not
    /// sent: the stream is cut there.
    fn output(&mut self, stream: &'static str, payload: &[u8]) {
        if self.pending_cap || self.stream_capped || self.done {
            return;
        }
        let i = usize::from(stream == "stderr");
        let text = take_text(&mut self.carry[i], payload);
        self.line(stream, &text);
        if let Some(left) = self.snapshot_left.as_mut() {
            *left = left.saturating_sub(payload.len() as u64);
        }
        self.snapshot_end();
    }

    /// A snapshot of a running command has all it was to have: the stream ends, with the one
    /// line that says the command did not (`{"running": true}`).
    fn snapshot_end(&mut self) {
        if self.snapshot_left == Some(0) && !self.done && !self.pending_cap {
            self.flush_carry();
            if !self.pending_cap {
                self.last(json!({"running": true}));
            }
        }
    }

    fn line(&mut self, stream: &str, text: &str) {
        if text.is_empty() || self.pending_cap || self.stream_capped {
            return;
        }
        let l = nd(&json!({"stream": stream, "data": text}));
        if self.fin.sent + l.len() as u64 > self.cap {
            self.pending_cap = true;
            return;
        }
        self.fin.sent += l.len() as u64;
        self.out.push_back(l);
    }

    /// A character left unfinished at the stream's end: U+FFFD, a line of
    /// its own, before the last line.
    fn flush_carry(&mut self) {
        for (i, stream) in ["stdout", "stderr"].into_iter().enumerate() {
            let rest = std::mem::take(&mut self.carry[i]);
            if !rest.is_empty() {
                let text = String::from_utf8_lossy(&rest).into_owned();
                self.line(stream, &text);
            }
        }
    }

    /// A logs read ends at the cap; a command stream keeps draining until exit.
    fn capped(&mut self) {
        let l = [("client", &*self.client_name), ("op", self.fin.op)];
        self.app.metrics.inc("hostside_stream_truncated_total", &l);
        if matches!(self.kind, Kind::Logs { .. }) {
            let who = if self.cid == proto::DAEMON_ID { "the daemon" } else { "the command" };
            warn!(target: LOG, client = %self.client, sandbox = %self.sandbox, cap = self.cap, "a logs read was cut at the byte cap");
            let msg = format!("output cut at {} bytes; the read ended ({who} was not touched)", self.cap);
            self.last(json!({"error": {"code": "broker_stream_cap", "message": msg}}));
        } else {
            warn!(target: LOG, client = %self.client, sandbox = %self.sandbox, cap = self.cap, "command output stopped at the byte cap; the command continues");
            self.stream_capped = true;
        }
    }

    fn plain(&self) -> bool {
        matches!(self.kind, Kind::Cmd { plain: true })
    }

    /// The agent's next frame. A detached-backed command's is read for as long as its row says
    /// `running` (`App::while_running`): `None` once it does not, its end written by another
    /// hand (the watcher's `lost` after a SIGKILL, a stop), so a stream never hangs on a guest
    /// that will not speak past its command's end (SEC-BOUND-01). A plain exec's row ends by
    /// another hand only as `lost` (a stop, its owner's SIGKILL or its
    /// timeout's): what its connection still has is drained, for `KILL_END_WAIT` in all, and
    /// the stream's end closes it.
    async fn recv(&mut self) -> Option<Result<Option<(u8, Vec<u8>)>, AgentError>> {
        let is_logs = matches!(self.kind, Kind::Logs { .. });
        let follow = matches!(self.kind, Kind::Logs { follow: true });
        // Only a follow of the daemon log is the client's own open-ended call on a service
        // that may stay quiet for hours: no idle deadline, as before (the client ends it).
        // A `follow=false` read of it is a snapshot like any other.
        if follow && self.cid == proto::DAEMON_ID {
            return Some(self.agent.recv().await);
        }
        if self.end_read_deadline.is_none() {
            // Any non-follow logs read is its idle deadline's, not the row's `running` and
            // not the guest's `attached.running` (root in the guest can say either): a
            // snapshot of a command that runs, one the guest claims has ended, and a daemon
            // log's snapshot are all bounded, and a read that keeps receiving non-empty
            // frames resets the deadline as it drains (SEC-BOUND-01).
            let snapshot = matches!(self.kind, Kind::Logs { follow: false });
            if !snapshot {
                if let Some(frame) = self.app.while_running(&self.cid, self.fin.row_id, self.agent.recv()).await {
                    return Some(frame);
                }
                let row = self.app.db().command_on(&self.cid, self.fin.row_id).ok().flatten();
                let finished = if is_logs {
                    // Historical logs drain with an idle deadline, including untracked logs.
                    row.as_ref().is_none_or(|c| c.status == "finished")
                } else {
                    row.is_some_and(|c| c.status == "finished")
                };
                if !finished && !self.plain() {
                    return None;
                }
            }
            self.end_read_deadline = Some(tokio::time::Instant::now() + crate::agent::waits(crate::KILL_END_WAIT));
        }
        let deadline = self.end_read_deadline?;
        let why = if is_logs { "logs output" } else { "command output after its end" };
        if tokio::time::Instant::now() >= deadline {
            return Some(Err(AgentError::TimedOut(why)));
        }
        match tokio::time::timeout_at(deadline, self.agent.recv()).await {
            Ok(frame) => {
                if !self.stream_capped
                    && !self.plain()
                    && !self.pending_cap
                    && matches!(&frame, Ok(Some((ty::STDOUT | ty::STDERR, payload))) if !payload.is_empty())
                {
                    self.end_read_deadline = Some(tokio::time::Instant::now() + crate::agent::waits(crate::KILL_END_WAIT));
                }
                Some(frame)
            }
            Err(_) => Some(Err(AgentError::TimedOut(why))),
        }
    }

    /// A detached-backed command whose row ended while this stream read it: the table's exit
    /// if there is one, else an error line. Nothing is read from the agent after it.
    async fn ended_elsewhere(&mut self) {
        self.flush_carry();
        if self.pending_cap {
            self.pending_cap = false;
            self.capped();
            if self.done { return; }
        }
        let c = self.app.db().command_on(&self.cid, self.fin.row_id).ok().flatten();
        match c {
            Some(c) if c.status == "finished" => {
                let d = c.ended_ms.zip(c.started_ms).map(|(e, s)| e - s);
                self.agent_capped(c.capped);
                self.fin.exit = c.exit_code;
                let mut line = exit_line(Some(&c), c.exit_code, d);
                if self.stream_capped || c.capped { line["capped"] = json!(true); }
                self.last(line);
            }
            _ => self.fail(BrokerError::upstream("the command ended before its end was read; it is lost")),
        }
    }

    /// Count an agent log cut once for a command stream, unless its own cap already did.
    fn agent_capped(&self, capped: bool) {
        if capped && !self.stream_capped && matches!(self.kind, Kind::Cmd { .. }) {
            let l = [("client", &*self.client_name), ("op", self.fin.op)];
            self.app.metrics.inc("hostside_stream_truncated_total", &l);
        }
    }

    /// The agent's `exit`: the last line, and the record.
    async fn exited(&mut self, payload: &[u8]) {
        self.flush_carry();
        let e = proto::parse::<proto::Exit>(payload).unwrap_or_default();
        let end = crate::command_end(&e);
        let (code, capped) = (end.code(), end.capped());
        // The daemon is no row of the table: its end is the guest's word, said as it is.
        if self.cid == proto::DAEMON_ID {
            self.fin.exit = code;
            return self.last(json!({"exit_code": code, "duration_ms": null, "timed_out": false}));
        }
        if self.app.end_command(&self.cid, &end) {
            self.app.touch(self.fin.row_id);
        } else if matches!(self.kind, Kind::Cmd { .. })
            && self.app.db().command_on(&self.cid, self.fin.row_id).ok().flatten().is_some_and(|c| c.status == "lost")
        {
            // Said too late: the record has it lost, and the stream says what the record does.
            return self.ended_elsewhere().await;
        }
        if self.pending_cap {
            self.pending_cap = false;
            self.capped();
            if self.done { return; }
        }
        self.agent_capped(capped);
        // A command's stream: the time it was followed; a logs read: the
        // command's own, as the table has it.
        let c = self.app.db().command_on(&self.cid, self.fin.row_id).ok().flatten();
        let d = match self.kind {
            Kind::Cmd { .. } => Some(self.started.elapsed().as_millis() as i64),
            Kind::Logs { .. } => c.as_ref().and_then(|c| Some(c.ended_ms? - c.started_ms?)),
        };
        self.fin.exit = code;
        let mut line = exit_line(c.as_ref(), code, d);
        if self.stream_capped || capped { line["capped"] = json!(true); }
        self.last(line);
    }

    /// The connection ended without an `exit`: a plain exec's command died
    /// with it (lost); a detached one is the agent's, and its watcher has the
    /// last word, so the stream ends with the table's exit if there is one,
    /// or an error line.
    async fn gone(&mut self) {
            self.flush_carry();
        if self.pending_cap {
            self.pending_cap = false;
            self.capped();
            if self.done { return; }
        }
        if self.plain() {
            self.app.end_command(&self.cid, &CommandEnd::Lost);
            return self.fail(BrokerError::upstream("the sandbox's guest closed the connection before the command ended"));
        }
        let c = self.app.db().command_on(&self.cid, self.fin.row_id).ok().flatten();
        match c {
            Some(c) if c.status == "finished" => {
                let d = c.ended_ms.zip(c.started_ms).map(|(e, s)| e - s);
                self.agent_capped(c.capped);
                self.fin.exit = c.exit_code;
                let mut line = exit_line(Some(&c), c.exit_code, d);
                if self.stream_capped || c.capped { line["capped"] = json!(true); }
                self.last(line);
            }
            _ => self.fail(BrokerError::upstream(
                "the sandbox's guest closed the connection before the command ended",
            )),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lines(
    ctx: &Ctx,
    row: &Row,
    cid: &str,
    agent: Agent,
    bytes_in: u64,
    slot: crate::places::Place,
    kind: Kind,
    snapshot: Option<u64>,
) -> Response {
    let op = match kind {
        Kind::Cmd { .. } => "cmd",
        Kind::Logs { .. } => "logs",
    };
    let mut fin = Finish::new(ctx, op, row, bytes_in, slot);
    let agent = if matches!(kind, Kind::Cmd { plain: true }) {
        let (agent, kill) = agent.split_kill();
        fin.plain = Some(crate::PlainExec::new(&ctx.app, row.id, cid, kill));
        agent
    } else {
        agent
    };
    let st = Lines {
        agent,
        app: ctx.app.clone(),
        client_name: ctx.client.clone(),
        client: row.client.clone(),
        sandbox: row.name.clone(),
        cid: cid.to_string(),
        carry: [Vec::new(), Vec::new()],
        out: VecDeque::new(),
        done: false,
        pending_cap: false,
        stream_capped: false,
        // The stream's cap, for the whole of it: judged as it begins.
        cap: ctx.app.cfg().limits.stream_byte_cap,
        started: Instant::now(),
        fin,
        end_read_deadline: None,
        kind,
        snapshot_left: snapshot,
    };
    let s = futures_util::stream::unfold(st, |mut st| async move {
        // A snapshot with nothing to come (a running command with no output so far).
        st.snapshot_end();
        loop {
            if let Some(b) = st.out.pop_front() {
                return Some((Ok::<Bytes, std::io::Error>(b), st));
            }
            if st.done {
                return None;
            }
            if st.pending_cap {
                st.pending_cap = false;
                st.capped();
                continue;
            }
            match st.recv().await {
                None => st.ended_elsewhere().await,
                Some(Ok(Some((ty::STDOUT, p)))) => st.output("stdout", &p),
                Some(Ok(Some((ty::STDERR, p)))) => st.output("stderr", &p),
                Some(Ok(Some((ty::EXIT, p)))) => st.exited(&p).await,
                Some(Ok(Some((ty::ERROR, p)))) => {
                    // An `error` frame whose body does not read is a frame the protocol
                    // does not have, the guest speaking it: the same answer a bad frame
                    // the broker reads itself takes (`Agent::expect`'s), not the
                    // broker's own fault.
                    let e = agent::error_of(&p)
                        .map(|e| agent::map_word(&e.code, e.message, "a command's stream"))
                        .unwrap_or_else(|| {
                            agent::map_refusal(AgentError::Bad("an error that does not read"), "a command's stream")
                        });
                    st.fail(e);
                }
                Some(Ok(Some(_))) => {}
                // A frame cut in two is the guest going mid-write: the same end a clean
                // close takes (the carry flushed, a plain command lost, a detached one's
                // table the last word). A whole-but-wrong frame is the guest speaking:
                // the arm below.
                Some(Ok(None)) | Some(Err(AgentError::Gone)) => st.gone().await,
                Some(Err(e)) => st.fail(agent::map_refusal(e, "a command's stream")),
            }
        }
    });
    streamed(Body::from_stream(s), "application/x-ndjson")
}

#[cfg(test)]
mod tests {
    use super::take_text;

    #[test]
    fn a_line_never_splits_a_character() {
        let mut carry = vec![];
        // "é\n" as [0xC3] and [0xA9, 0x0A]: the first frame holds no whole
        // character, and the second completes it.
        assert_eq!(take_text(&mut carry, &[0xC3]), "");
        assert_eq!(carry, vec![0xC3]);
        assert_eq!(take_text(&mut carry, &[0xA9, 0x0A]), "é\n");
        assert!(carry.is_empty());
        // A frame is a line whatever its newlines: nothing else is held back.
        assert_eq!(take_text(&mut carry, b"out"), "out");
        assert_eq!(take_text(&mut carry, b"\nerr\npartial"), "\nerr\npartial");
        assert!(carry.is_empty());
        // Three- and four-byte characters cut anywhere.
        let euro = "€".as_bytes();
        assert_eq!(take_text(&mut carry, &[b'a', euro[0], euro[1]]), "a");
        assert_eq!(take_text(&mut carry, &euro[2..]), "€");
        let crab = "🦀".as_bytes();
        assert_eq!(take_text(&mut carry, &crab[..1]), "");
        assert_eq!(take_text(&mut carry, &crab[1..3]), "");
        assert_eq!(take_text(&mut carry, &crab[3..]), "🦀");
        // Invalid bytes become U+FFFD at once, and are never carried.
        assert_eq!(take_text(&mut carry, &[0xFF, b'x']), "\u{FFFD}x");
        assert_eq!(take_text(&mut carry, &[b'x', 0x80]), "x\u{FFFD}");
        assert!(carry.is_empty());
        // A lead byte followed by a byte that cannot continue it: U+FFFD, then the byte.
        assert_eq!(take_text(&mut carry, &[0xE2]), "");
        assert_eq!(take_text(&mut carry, b"z"), "\u{FFFD}z");
        // A character cut at a frame's end and never finished stays carried
        // (the stream's end flushes it as U+FFFD).
        assert_eq!(take_text(&mut carry, &[0xE2, 0x82]), "");
        assert_eq!(String::from_utf8_lossy(&carry), "\u{FFFD}");
    }
}
