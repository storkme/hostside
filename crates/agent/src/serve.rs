//! The listener's loop: who may speak, and what the first frame of a
//! connection makes it.
//!
//! Only the host speaks: a connection from any CID but the one the kernel's
//! command line names is closed at once, nothing read. Every connection the
//! host makes begins with a `ready` frame from the agent, which is how the
//! runner knows the guest is up (a connection that is closed after `ready`
//! is that probe and nothing else). Then the host's first frame:
//!
//! | frame | what the connection becomes |
//! |---|---|
//! | `exec` | the command's, to its `exit`; a detached one's output, to its `exit`, and the host's going ends nothing |
//! | `attach` | a detached command's output from the offset asked for, to its `exit` |
//! | `wait` | answered a detached command's `exit` when it ends; no output |
//! | `ping` | answered `pong`; the host's to close |
//! | `files_put`, `files_get` | answered `ok`, or `error`; the host's to close |
//! | `cmds`, `cmd_kill`, `cmd_forget` | answered `cmd_list` or `ok`, or `error`; the host's to close |
//! | `connect` | answered `ok` or `error`, then one-way into framed tunnel relay |
//! | `halt` | answered `halting`; the guest ends |
//! | anything else | `error unknown_frame`; closed |

use std::sync::Arc;

use hostside_proto::proto::{self, code, parse, ty, Pong, Ready};

use crate::cmd;
use crate::conn::{read_frame, Conn};
use crate::connect;
use crate::exec;
use crate::files;
use crate::state::State;
use crate::vsock::{Listener, Stream};

/// The most connections held at once, from the host alone.
pub const CONNECTIONS: usize = 256;

pub fn serve(listener: Listener, state: Arc<State>) -> ! {
    let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    loop {
        match listener.accept() {
            Ok((stream, cid)) => {
                if cid != state.cfg.host_cid {
                    crate::log!("a connection from cid {cid} closed unread");
                    continue;
                }
                if live.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= CONNECTIONS {
                    live.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    crate::log!("a connection closed at the cap ({CONNECTIONS})");
                    continue;
                }
                let state = Arc::clone(&state);
                let held = Arc::clone(&live);
                let spawned = std::thread::Builder::new().spawn(move || {
                    handle(stream, state);
                    held.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                });
                if spawned.is_err() {
                    live.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            Err(e) => {
                crate::log!("accept: {}", e.kind());
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

fn handle(stream: Stream, state: Arc<State>) {
    let Ok((conn, mut reader)) = Conn::new(stream) else {
        return;
    };
    let ready = Ready {
        v: proto::VERSION,
        // compat(HS-36): switch to "hostside-agent" when compat goes (a runner of the last release may compare it)
        agent: "sb-agent".to_string(),
        build: crate::BUILD.map(str::to_owned),
        work: state.work().as_str().to_string(),
        boot_ms: state.boot_ms as u64,
    };
    if conn.send_json(ty::READY, &ready).is_err() {
        return;
    }
    let frame = match read_frame(&mut reader) {
        Ok(Some(frame)) => frame,
        Ok(None) => return, // the runner's probe: ready, and closed
        Err(()) => return,
    };
    match frame {
        (t, payload) if t == ty::EXEC => match parse::<proto::Exec>(&payload) {
            Some(req) => match exec::check(req, state.bridge_url().as_deref(), state.cap_sock()) {
                Ok(checked) if checked.detach => cmd::spawn(conn, reader, &checked, &state),
                Ok(checked) => exec::run(conn, reader, checked),
                Err(why) => conn.refuse(code::BAD_REQUEST, why),
            },
            None => conn.refuse(code::BAD_REQUEST, "the exec request does not read"),
        },
        (t, payload) if t == ty::ATTACH => match parse::<proto::Attach>(&payload) {
            Some(req) => cmd::attach(&conn, reader, req, &state),
            None => conn.refuse(code::BAD_REQUEST, "the attach request does not read"),
        },
        (t, payload) if t == ty::WAIT => match parse::<proto::Wait>(&payload) {
            Some(req) => cmd::wait(&conn, reader, req, &state),
            None => conn.refuse(code::BAD_REQUEST, "the wait request does not read"),
        },
        (t, _) if t == ty::CMDS => cmd::list(&conn, &state),
        (t, payload) if t == ty::CMD_KILL => match parse::<proto::CmdKill>(&payload) {
            Some(req) => cmd::kill(&conn, req, &state),
            None => conn.refuse(code::BAD_REQUEST, "the cmd_kill request does not read"),
        },
        (t, payload) if t == ty::CMD_FORGET => match parse::<proto::CmdForget>(&payload) {
            Some(req) => cmd::forget(&conn, req, &state),
            None => conn.refuse(code::BAD_REQUEST, "the cmd_forget request does not read"),
        },
        (t, _) if t == ty::PING => {
            let (work_size_bytes, work_free_bytes) = if state.work() == crate::state::Work::None {
                (None, None)
            } else {
                match work_bytes() {
                    Some((size, free)) => (Some(size), Some(free)),
                    None => (None, None),
                }
            };
            let (mem_total_bytes, mem_available_bytes) = match meminfo() {
                Some((total, available)) => (Some(total), Some(available)),
                None => (None, None),
            };
            let pong = Pong {
                v: proto::VERSION,
                uptime_ms: state.uptime_ms() as u64,
                work: state.work().as_str().to_string(),
                work_size_bytes,
                work_free_bytes,
                orphans: crate::exec::orphans(),
                mem_total_bytes,
                mem_available_bytes,
                daemon_alive: crate::exec::daemon_alive(),
            };
            let _ = conn.send_json(ty::PONG, &pong);
        }
        (t, payload) if t == ty::FILES_PUT => match parse::<proto::FilesPut>(&payload) {
            Some(req) => files::put(&conn, &mut reader, req, &state),
            None => conn.refuse(code::BAD_REQUEST, "the files_put request does not read"),
        },
        (t, payload) if t == ty::FILES_GET => match parse::<proto::FilesGet>(&payload) {
            Some(req) => files::get(&conn, &mut reader, req, &state),
            None => conn.refuse(code::BAD_REQUEST, "the files_get request does not read"),
        },
        (t, payload) if t == ty::CONNECT => match parse::<proto::Connect>(&payload) {
            Some(req) => connect::handle(&conn, reader, req, &state),
            None => conn.refuse(code::BAD_REQUEST, "the connect request does not read"),
        },
        (t, _) if t == ty::HALT => {
            let _ = conn.send_json(ty::HALTING, &serde_json::json!({}));
            crate::log!("halt");
            cmd::halting();
            crate::halt::reboot()
        }
        (t, _) => conn.refuse(code::UNKNOWN_FRAME, unknown_frame(t)),
    }
}

/// The agent's word for a frame it does not know, or one sent where another was looked
/// for: the type's name and its number, so the host's log says which. A number the agent
/// does not know is a frame younger than this agent: the image is older than the host.
fn unknown_frame(t: u8) -> String {
    format!("{} frame (type {t:#04x}) where a request was looked for", ty::name(t))
}

/// The guest's total and available memory in bytes, from `/proc/meminfo`.
fn meminfo() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    meminfo_of(&text)
}

/// [`meminfo`] over the text of a `/proc/meminfo`: its `MemTotal` and
/// `MemAvailable`, in kB there, in bytes here.
fn meminfo_of(text: &str) -> Option<(u64, u64)> {
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        let Some(kb) = fields.next().and_then(|v| v.parse::<u64>().ok()) else { continue };
        match name {
            "MemTotal:" => total = Some(kb * 1024),
            "MemAvailable:" => available = Some(kb * 1024),
            _ => {}
        }
    }
    Some((total?, available?))
}

/// The workspace's size and free bytes, when it is mounted.
fn work_bytes() -> Option<(u64, u64)> {
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c"/work".as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    Some((st.f_blocks as u64 * st.f_frsize as u64, st.f_bavail as u64 * st.f_frsize as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_of_a_meminfo() {
        let text = "MemTotal:        1023724 kB\nMemFree:          701236 kB\nMemAvailable:    793804 kB\nBuffers:           13824 kB\n";
        assert_eq!(meminfo_of(text), Some((1023724 * 1024, 793804 * 1024)));
        assert_eq!(meminfo_of("MemTotal: 1 kB\n"), None, "no MemAvailable");
        assert_eq!(meminfo_of(""), None);
        assert_eq!(meminfo_of("MemTotal: x kB\nMemAvailable: 1 kB\n"), None);
        assert!(meminfo().map(|(t, a)| t > 0 && a > 0 && a <= t).unwrap_or(true), "this host's own");
    }

    /// The refusal names the type and its number: a number this agent does not know is
    /// a frame younger than the agent (an image older than its host), and the host's log
    /// must be able to say which.
    #[test]
    fn an_unknown_frame_is_named_by_its_number() {
        assert_eq!(unknown_frame(ty::WAIT), "wait frame (type 0x1e) where a request was looked for");
        assert_eq!(unknown_frame(0x7f), "unknown frame (type 0x7f) where a request was looked for");
    }
}
